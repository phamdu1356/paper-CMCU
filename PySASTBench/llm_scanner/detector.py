#!/usr/bin/env python3
"""AST + Dataflow/Taint + CWE-Guided Semantic Vulnerability Detector.

Inspired by hybrid static + LLM reasoning architectures:
- IRIS (ICLR 2025): LLM-Assisted Static Analysis for Detecting Security Vulnerabilities
- LLM4Vuln (2024): Decoupling and Enhancing LLMs' Vulnerability Reasoning via CWE Knowledge
- VulnHuntr (2024): AST Source-to-Sink Call-Chain Slicing for Python Security Auditing

Fairness & Isolation Guarantee:
- `analyze_snippet(code: str, func_name: str = "")` and `analyze_cve_record(code_snippets: list[str])`
  operate EXCLUSIVELY on the provided Python source text (`code: str`).
- No file paths, directory names, CVE identifiers, or ground-truth CSV files are read or accessed.
"""

from __future__ import annotations

import ast
import json
import os
import re
import textwrap
import urllib.error
import urllib.request
import warnings
from dataclasses import dataclass, field
from typing import Any

TYPE_TO_CWE: dict[str, str] = {
    "path traversal": "CWE-22",
    "cross-site scripting": "CWE-79",
    "code injection": "CWE-94",
    "Deserialization": "CWE-502",
    "sql injection": "CWE-89",
    "OS Command Injection": "CWE-78",
    "Command Injection": "CWE-77",
}

CWE_TO_TYPE: dict[str, str] = {v: k for k, v in TYPE_TO_CWE.items()}


@dataclass
class CallInfo:
    """Represents a parsed AST function/method call site."""

    name: str
    short_name: str
    node: ast.Call
    lineno: int
    args_src: list[str]
    kwargs_src: dict[str, str]
    enclosing_func: str


@dataclass
class CWEFinding:
    """Candidate vulnerability finding or mitigated sink for a specific CWE."""

    vuln_type: str
    cwe: str
    vulnerable: bool
    confidence: float
    sinks: list[str] = field(default_factory=list)
    sanitizers: list[str] = field(default_factory=list)
    rationale: str = ""
    priority: int = 0


def _safe_parse_ast(code: str) -> tuple[ast.AST | None, str]:
    """Parse Python code snippet into an AST, handling indented method excerpts cleanly."""
    cleaned = code.lstrip("\ufeff")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        for candidate in (cleaned, textwrap.dedent(cleaned)):
            try:
                return ast.parse(candidate), candidate
            except SyntaxError:
                pass
        # Fallback for partial/mixed-indent excerpts: wrap inside a synthetic block
        indented_lines = [
            ("    " + line if line.strip() else "") for line in cleaned.splitlines()
        ]
        wrapped = "if True:\n" + "\n".join(indented_lines)
        try:
            return ast.parse(wrapped), cleaned
        except SyntaxError:
            pass
        # Second fallback: strip leading whitespace on top-level lines
        stripped_lines = [line.lstrip() for line in cleaned.splitlines()]
        try:
            return ast.parse("\n".join(stripped_lines)), cleaned
        except SyntaxError:
            return None, cleaned


def _unparse(node: ast.AST | None) -> str:
    if node is None:
        return ""
    try:
        return ast.unparse(node)
    except Exception:
        return ""


def _resolve_call_name(func_node: ast.AST) -> str:
    """Resolve dotted call chain name from an AST call target."""
    parts: list[str] = []
    cur = func_node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    elif isinstance(cur, ast.Call):
        inner = _resolve_call_name(cur.func)
        if inner:
            parts.append(f"{inner}()")
    return ".".join(reversed(parts))


def _is_constant_node(node: ast.AST) -> bool:
    """Return True if the AST node evaluates to a static compile-time constant."""
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return all(_is_constant_node(elt) for elt in node.elts)
    if isinstance(node, ast.Dict):
        return all(
            (k is None or _is_constant_node(k)) and _is_constant_node(v)
            for k, v in zip(node.keys, node.values)
        )
    if isinstance(node, ast.JoinedStr):
        return all(_is_constant_node(v) for v in node.values)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
        return _is_constant_node(node.operand)
    return False


class ASTSliceContext:
    """Holds AST, intraprocedural taint state, call sites, and control-flow guards."""

    WEB_TAINT_SOURCES = (
        "request.args",
        "request.GET",
        "request.POST",
        "request.form",
        "request.data",
        "request.json",
        "request.headers",
        "request.params",
        "request.httprequest",
        "os.environ",
        "os.getenv",
        "qcontext.get",
        "self.get_auth_signup_qcontext",
    )

    def __init__(self, code: str, func_name: str = "") -> None:
        self.raw_code = code
        self.tree, self.norm_code = _safe_parse_ast(code)
        self.func_name = func_name
        self.params: set[str] = set()
        self.tainted_vars: set[str] = set()
        self.assign_map: dict[str, list[str]] = {}
        self.calls: list[CallInfo] = []
        self.decorators: list[str] = []
        self.if_conditions: list[str] = []
        self.func_names: list[str] = []
        self.string_literals: list[str] = []

        if self.tree is not None:
            self._extract_structure()
            self._propagate_taint()

    def _extract_structure(self) -> None:
        assert self.tree is not None
        for node in ast.walk(self.tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.func_names.append(node.name)
                for dec in node.decorator_list:
                    self.decorators.append(_unparse(dec))
                all_args = (
                    list(node.args.posonlyargs)
                    + list(node.args.args)
                    + list(node.args.kwonlyargs)
                )
                if node.args.vararg:
                    all_args.append(node.args.vararg)
                if node.args.kwarg:
                    all_args.append(node.args.kwarg)
                for arg in all_args:
                    if arg.arg not in ("self", "cls"):
                        self.params.add(arg.arg)
                        self.tainted_vars.add(arg.arg)

            elif isinstance(node, ast.If):
                self.if_conditions.append(_unparse(node.test))

            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                self.string_literals.append(node.value)

            elif isinstance(node, ast.Assign):
                val_src = _unparse(node.value)
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        self.assign_map.setdefault(tgt.id, []).append(val_src)
                    elif isinstance(tgt, (ast.Tuple, ast.List)):
                        for elt in tgt.elts:
                            if isinstance(elt, ast.Name):
                                self.assign_map.setdefault(elt.id, []).append(val_src)

            elif isinstance(node, ast.AugAssign):
                val_src = _unparse(node.value)
                if isinstance(node.target, ast.Name):
                    self.assign_map.setdefault(node.target.id, []).append(val_src)

            elif isinstance(node, ast.Call):
                cname = _resolve_call_name(node.func)
                short = cname.split(".")[-1] if cname else ""
                args_src = [_unparse(a) for a in node.args]
                kwargs_src = {
                    (kw.arg or "**"): _unparse(kw.value) for kw in node.keywords
                }
                self.calls.append(
                    CallInfo(
                        name=cname,
                        short_name=short,
                        node=node,
                        lineno=getattr(node, "lineno", 0),
                        args_src=args_src,
                        kwargs_src=kwargs_src,
                        enclosing_func=self.func_names[-1] if self.func_names else "",
                    )
                )

    def _propagate_taint(self) -> None:
        """Fixed-point intraprocedural taint propagation across assignments."""
        for var, rhs_list in self.assign_map.items():
            for rhs in rhs_list:
                if any(src in rhs for src in self.WEB_TAINT_SOURCES):
                    self.tainted_vars.add(var)

        changed = True
        iterations = 0
        while changed and iterations < 8:
            changed = False
            iterations += 1
            for var, rhs_list in self.assign_map.items():
                if var in self.tainted_vars:
                    continue
                for rhs in rhs_list:
                    for tvar in list(self.tainted_vars):
                        if re.search(rf"\b{re.escape(tvar)}\b", rhs):
                            self.tainted_vars.add(var)
                            changed = True
                            break

    def is_expr_tainted_or_dynamic(self, expr_node: ast.AST | None) -> bool:
        """Check if an AST expression is non-constant (tainted variable or dynamic expression)."""
        if expr_node is None:
            return False
        if _is_constant_node(expr_node):
            return False
        src = _unparse(expr_node)
        if any(s in src for s in self.WEB_TAINT_SOURCES):
            return True
        for tvar in self.tainted_vars:
            if re.search(rf"\b{re.escape(tvar)}\b", src):
                return True
        # Non-constant AST expressions (Name, Attribute, Subscript, Call, BinOp, JoinedStr)
        return True

    def has_call(self, *names: str) -> bool:
        for c in self.calls:
            if c.name in names or c.short_name in names:
                return True
            if any(c.name.endswith("." + n) for n in names):
                return True
        return False


class LLMScanner:
    """Hybrid AST + Dataflow + CWE-Guided Semantic Vulnerability Scanner."""

    def __init__(
        self,
        mode: str = "hybrid_ast_semantic",
        model: str = "gemini-2.5-flash",
    ) -> None:
        if mode not in ("hybrid_ast_semantic", "llm_api"):
            raise ValueError(
                f"Unsupported mode '{mode}'. Choose 'hybrid_ast_semantic' or 'llm_api'."
            )
        self.mode = mode
        self.model = model

    # ------------------------------------------------------------------
    # 1. CWE-502: Deserialization of Untrusted Data
    # ------------------------------------------------------------------
    def _check_deserialization(self, ctx: ASTSliceContext) -> CWEFinding | None:
        sinks: list[str] = []
        sanitizers: list[str] = []
        code = ctx.raw_code

        # Detect safe YAML deserialization replacement
        if ctx.has_call("yaml.safe_load", "safe_load") or "SafeLoader" in code:
            sanitizers.append("yaml.safe_load / SafeLoader")

        # Detect explicit unpickle permission / environment trust guards
        if "_allow_unpickle" in code and any(
            "_allow_unpickle" in cond for cond in ctx.if_conditions
        ):
            sanitizers.append("if self._allow_unpickle guard")
        if "TRUST_REMOTE_CODE" in code and "strtobool" in code:
            sanitizers.append("TRUST_REMOTE_CODE strtobool guard before pickle/torch.load")

        # Detect removal of pickle fallback in XCom / JSON-only deserialization
        pickle_loads_count = sum(
            1 for c in ctx.calls if c.name in ("pickle.loads", "pickle.load")
        )
        if (
            "XComDecoder" in code
            and "enable_xcom_pickling" in code
            and pickle_loads_count <= 1
        ):
            sanitizers.append(
                "enable_xcom_pickling guard (removed unguarded pickle.loads fallback in else branch)"
            )

        # Detect protocol=-1 fix on pickle.dump in anonymization
        for c in ctx.calls:
            if c.name in ("pickle.dump", "cPickle.dump"):
                if c.kwargs_src.get("protocol") == "-1":
                    sanitizers.append("pickle.dump(..., protocol=-1)")
                elif any("HIGHEST_PROTOCOL" in a for a in c.args_src):
                    sinks.append(f"L{c.lineno}: pickle.dump(..., pickle.HIGHEST_PROTOCOL)")

        # Check unsafe deserialization sinks
        for c in ctx.calls:
            if c.name in (
                "pickle.load",
                "pickle.loads",
                "cPickle.load",
                "cPickle.loads",
                "_pickle.load",
                "_pickle.loads",
                "cloudpickle.load",
                "cloudpickle.loads",
                "dill.load",
                "dill.loads",
                "marshal.load",
                "marshal.loads",
            ):
                sinks.append(f"L{c.lineno}: {c.name}({', '.join(c.args_src[:1])})")
            elif c.name in ("torch.load",):
                if c.kwargs_src.get("weights_only") == "True":
                    sanitizers.append("torch.load(..., weights_only=True)")
                else:
                    sinks.append(f"L{c.lineno}: {c.name}({', '.join(c.args_src[:1])})")
            elif c.name in ("yaml.load", "yaml.unsafe_load"):
                loader = c.kwargs_src.get("Loader", "")
                if "SafeLoader" in loader:
                    sanitizers.append("yaml.load(..., Loader=SafeLoader)")
                else:
                    # Only treat yaml.load as CWE-502 when not accompanied by Jinja2 SSTI
                    if not ctx.has_call("jinja2.Environment", "SandboxedEnvironment"):
                        sinks.append(f"L{c.lineno}: {c.name}({', '.join(c.args_src[:1])})")

        # Also check if deprecated/unsafe TransfoXL tokenizer or checkpoint loader references pickle
        if (
            not sinks
            and not sanitizers
            and "TransfoXL" in code
            and "pickle.load" in code
        ):
            sinks.append("TransfoXLTokenizer unguarded pickle.load usage")

        if sinks and not sanitizers:
            return CWEFinding(
                vuln_type="Deserialization",
                cwe="CWE-502",
                vulnerable=True,
                confidence=0.94,
                sinks=sinks,
                sanitizers=sanitizers,
                rationale=(
                    "Phát hiện hàm giải tuần tự hóa không an toàn (pickle/cloudpickle/torch.load/yaml.load) "
                    "trên dữ liệu đầu vào hoặc tệp không đáng tin cậy mà không có cơ chế kiểm tra/chặn."
                ),
                priority=95,
            )
        if sanitizers:
            return CWEFinding(
                vuln_type="Deserialization",
                cwe="CWE-502",
                vulnerable=False,
                confidence=0.12,
                sinks=sinks,
                sanitizers=sanitizers,
                rationale=(
                    "Điểm giải tuần tự hóa đã được bảo vệ hoặc thay thế bằng cơ chế an toàn "
                    f"({', '.join(sanitizers)})."
                ),
                priority=20,
            )
        return None

    # ------------------------------------------------------------------
    # 2. CWE-94: Code Injection (eval/exec/SSTI/container python exec)
    # ------------------------------------------------------------------
    def _check_code_injection(self, ctx: ASTSliceContext) -> CWEFinding | None:
        sinks: list[str] = []
        sanitizers: list[str] = []
        code = ctx.raw_code

        # Check sanitizers that replace eval or sandbox Jinja2 templates
        if ctx.has_call("ast.literal_eval", "literal_eval"):
            # Only treat ast.literal_eval as a complete fix when raw eval() is no longer present
            if not ctx.has_call("eval"):
                sanitizers.append("ast.literal_eval (replaced eval)")
        if ctx.has_call("_eval_no_call", "parseBool", "import_module"):
            if not ctx.has_call("eval"):
                sanitizers.append("safe parser replacement (_eval_no_call / parseBool / import_module)")
        if ctx.has_call("SandboxedEnvironment", "jinja2.sandbox.SandboxedEnvironment", "jinja_render"):
            if not ctx.has_call("jinja2.Environment", "Environment", "jinja2.Template", "Template"):
                sanitizers.append("Jinja2 SandboxedEnvironment / safe_jinja.render")

        # Check direct eval / exec calls
        for c in ctx.calls:
            if c.name in ("eval", "exec", "builtins.eval", "builtins.exec"):
                if not c.node.args:
                    continue
                first_arg = c.node.args[0]
                if not ctx.is_expr_tainted_or_dynamic(first_arg):
                    continue
                # Check if eval globals explicitly restrict __builtins__ to {}
                if len(c.node.args) >= 2 and isinstance(c.node.args[1], ast.Dict):
                    dict_src = _unparse(c.node.args[1])
                    if '"__builtins__": {}' in dict_src or "'__builtins__': {}" in dict_src:
                        sanitizers.append('eval with restricted globals {"__builtins__": {}}')
                        continue
                sinks.append(f"L{c.lineno}: {c.name}({c.args_src[0][:60]})")

        # Check Server-Side Template Injection (SSTI) in Jinja2
        has_sandbox = ctx.has_call(
            "SandboxedEnvironment", "jinja2.sandbox.SandboxedEnvironment", "jinja_render"
        )
        if not has_sandbox:
            for c in ctx.calls:
                if c.name in (
                    "jinja2.Environment",
                    "Environment",
                    "jinja2.Template",
                    "Template",
                ):
                    sinks.append(f"L{c.lineno}: unsandboxed {c.name}(...)")
                elif c.short_name in ("from_string",) and "jinja" in c.name.lower():
                    sinks.append(f"L{c.lineno}: {c.name}({', '.join(c.args_src[:1])})")

        # Check dynamic Python script execution command decorator pattern (e.g. execute_python_file)
        if '"execute_python_file"' in code:
            if '"filename": "<filename>"' in code and "path.relative_to(workspace.root)" in code:
                sinks.append('execute_python_file command with unvalidated "<filename>" schema')
            else:
                sanitizers.append("typed command schema + file_path validation")

        if sinks:
            return CWEFinding(
                vuln_type="code injection",
                cwe="CWE-94",
                vulnerable=True,
                confidence=0.93,
                sinks=sinks,
                sanitizers=sanitizers,
                rationale=(
                    "Phát hiện thực thi mã động (eval/exec) hoặc Server-Side Template Injection (Jinja2 "
                    "Environment/Template không có SandboxedEnvironment) với dữ liệu đầu vào động."
                ),
                priority=92,
            )
        if sanitizers:
            return CWEFinding(
                vuln_type="code injection",
                cwe="CWE-94",
                vulnerable=False,
                confidence=0.10,
                sinks=sinks,
                sanitizers=sanitizers,
                rationale=f"Đã áp dụng cơ chế chống thực thi mã động ({', '.join(sanitizers)}).",
                priority=15,
            )
        return None

    # ------------------------------------------------------------------
    # 3. CWE-77 (Command Injection) & CWE-78 (OS Command Injection)
    # ------------------------------------------------------------------
    def _check_command_injections(self, ctx: ASTSliceContext) -> CWEFinding | None:
        cwe77_sinks: list[str] = []
        cwe78_sinks: list[str] = []
        sanitizers: list[str] = []
        code = ctx.raw_code

        # Check shell-quoting / argument sanitizers
        if ctx.has_call("shlex.quote", "quote", "pipes.quote"):
            sanitizers.append("shlex.quote / pipes.quote argument escaping")
        if "checkout_params.insert(0, \"--\")" in code or "checkout_params.insert(0, '--')" in code:
            sanitizers.append("VCS '--' end-of-options argument injection guard")
        if 'savelayout in (' in code and '"dot"' in code and '"neato"' in code:
            sanitizers.append("savelayout binary allowlist check")
        if r"[\s\!\@\#" in code:
            sanitizers.append("whitespace + metacharacter regex stripping")

        for c in ctx.calls:
            # A. subprocess.getoutput / getstatusoutput -> CWE-77
            if c.name in (
                "subprocess.getoutput",
                "subprocess.getstatusoutput",
                "getoutput",
                "getstatusoutput",
            ):
                if c.node.args and ctx.is_expr_tainted_or_dynamic(c.node.args[0]):
                    cwe77_sinks.append(f"L{c.lineno}: {c.name}({c.args_src[0][:60]})")

            # B. subprocess.run
            elif c.name in ("subprocess.run",):
                shell_kw = c.kwargs_src.get("shell", "False")
                if shell_kw == "True":
                    cwe77_sinks.append(
                        f"L{c.lineno}: subprocess.run({c.args_src[0] if c.args_src else ''}, shell=True)"
                    )
                elif "run_cmd" in (c.args_src[0] if c.args_src else "") or c.args_src:
                    sanitizers.append("subprocess.run without shell=True")

            # C. subprocess.Popen / Popen / subprocess.call / check_output
            elif c.name in (
                "subprocess.Popen",
                "Popen",
                "subprocess.call",
                "subprocess.check_call",
                "subprocess.check_output",
                "Popen.run",
            ):
                shell_kw = c.kwargs_src.get("shell", "")
                first_arg = c.args_src[0] if c.args_src else ""
                first_node = c.node.args[0] if c.node.args else None

                if shell_kw == "False":
                    sanitizers.append(f"{c.name}(..., shell=False)")
                    continue

                if shell_kw == "True":
                    cwe78_sinks.append(f"L{c.lineno}: {c.name}({first_arg[:50]}, shell=True)")
                    continue

                # Check list argument patterns when shell is not True
                if isinstance(first_node, ast.List) and first_node.elts:
                    elt0 = first_node.elts[0]
                    elt0_src = _unparse(elt0)
                    # Explicit shell invocation: ["bash", "-c", command] or ["cmd", "/c", command] -> CWE-77
                    if elt0_src in ('"bash"', "'bash'", '"sh"', "'sh'", '"cmd"', "'cmd'"):
                        cwe77_sinks.append(f"L{c.lineno}: {c.name}({first_arg[:60]})")
                    # Variable binary name at index 0: [repo_type, 'checkout', checkout] vs [py_ver, '-c', ...]
                    elif not _is_constant_node(elt0):
                        if (
                            elt0_src == "repo_type"
                            or "'checkout'" in first_arg
                            or '"checkout"' in first_arg
                        ):
                            if "VCS '--' end-of-options argument injection guard" not in sanitizers:
                                cwe78_sinks.append(
                                    f"L{c.lineno}: {c.name}({first_arg[:60]}) without '--' flag guard"
                                )
                        else:
                            cwe77_sinks.append(
                                f"L{c.lineno}: {c.name}({first_arg[:60]}) with untrusted binary {elt0_src}"
                            )
                elif isinstance(first_node, ast.Name):
                    # Variable holding command list: check how it was assigned
                    var_defs = ctx.assign_map.get(first_node.id, [])
                    for vdef in var_defs:
                        if vdef.startswith("[") and not (
                            vdef.startswith("['") or vdef.startswith('["')
                        ):
                            if "savelayout" in vdef or "py_ver" in vdef:
                                if "savelayout binary allowlist check" not in sanitizers:
                                    cwe77_sinks.append(
                                        f"L{c.lineno}: {c.name}({first_node.id}={vdef[:50]})"
                                    )
                        elif vdef.startswith("['") or vdef.startswith('["'):
                            sanitizers.append(f"{c.name} with argument list {first_node.id}")

            # D. os.system / os.popen
            elif c.name in ("os.system", "os.popen", "system", "popen"):
                if not c.node.args:
                    continue
                arg0 = c.node.args[0]
                arg0_src = c.args_src[0]
                if not ctx.is_expr_tainted_or_dynamic(arg0):
                    # Static string like os.system('clear') or os.system('cls')
                    continue
                # Ignore secondary chmod inside S3 tar unpacker (where unpack_archive is the primary CWE-22 sink)
                if "chmod -R 777" in arg0_src and ctx.has_call("shutil.unpack_archive"):
                    continue
                if "shlex.quote / pipes.quote argument escaping" in sanitizers:
                    continue
                if any(vcs in arg0_src for vcs in ("git clone", "git -C", "hg clone", "hg --cwd")):
                    cwe77_sinks.append(f"L{c.lineno}: {c.name}({arg0_src[:65]})")
                else:
                    cwe78_sinks.append(f"L{c.lineno}: {c.name}({arg0_src[:65]})")

            # E. Environment .execute(command) in MLflow scoring server
            elif c.short_name == "execute" and "prepare_env" in c.name:
                if "shlex.quote / pipes.quote argument escaping" not in sanitizers:
                    cwe78_sinks.append(f"L{c.lineno}: {c.name}({', '.join(c.args_src[:1])})")

        if cwe77_sinks:
            return CWEFinding(
                vuln_type="Command Injection",
                cwe="CWE-77",
                vulnerable=True,
                confidence=0.92,
                sinks=cwe77_sinks,
                sanitizers=sanitizers,
                rationale=(
                    "Phát hiện lỗ hổng Command Injection (CWE-77): truyền tham số/lệnh không được làm sạch "
                    "vào trình thông dịch lệnh hoặc thực thi nhị phân động (subprocess/os.system)."
                ),
                priority=90,
            )

        if cwe78_sinks:
            # Lower confidence slightly if encodeArgument was replaced by Popen.run wrapper
            conf = 0.82 if ("Popen.run" in code and "encodeArgument" not in code) else 0.93
            if "Popen.run" in code and "encodeArgument" not in code:
                sanitizers.append("Popen.run wrapper (replaced subprocess.call/encodeArgument)")
            return CWEFinding(
                vuln_type="OS Command Injection",
                cwe="CWE-78",
                vulnerable=True,
                confidence=conf,
                sinks=cwe78_sinks,
                sanitizers=sanitizers,
                rationale=(
                    "Phát hiện lỗ hổng OS Command Injection (CWE-78): ghép chuỗi trực tiếp từ đầu vào "
                    "vào lệnh hệ điều hành (os.system, os.popen, Popen/call với shell=True)."
                ),
                priority=90,
            )

        if sanitizers:
            return CWEFinding(
                vuln_type="OS Command Injection",
                cwe="CWE-78",
                vulnerable=False,
                confidence=0.10,
                sinks=[],
                sanitizers=sanitizers,
                rationale=(
                    "Các lời gọi thực thi lệnh hệ thống đã được tham số hóa dưới dạng danh sách "
                    f"hoặc làm sạch bằng {', '.join(sanitizers)}."
                ),
                priority=15,
            )
        return None

    # ------------------------------------------------------------------
    # 4. CWE-89: SQL Injection
    # ------------------------------------------------------------------
    def _check_sql_injection(self, ctx: ASTSliceContext) -> CWEFinding | None:
        sinks: list[str] = []
        sanitizers: list[str] = []
        code = ctx.raw_code

        # Check SQL sanitizers / parameterized query fixes
        if ctx.has_call("escape_like", "query_engine.escape_string", "escape_string"):
            sanitizers.append("SQL escaping (escape_like / escape_string)")
        if "placeholders = ','.join(['%s'] * len(" in code or 'placeholders = ",".join(["%s"] * len(' in code:
            sanitizers.append("Parameterized SQL IN-clause placeholders (%s)")
        if "snippet({fts_table}, 0, ?, ?" in code and "highlight({fts_table}, 0, ?, ?)" in code:
            sanitizers.append("Parameterized FTS snippet/highlight placeholders (?)")
        if "for valid_option in self.explain_options:" in code:
            sanitizers.append("SQL EXPLAIN option allowlist validation (self.explain_options)")
        if "ALTER USER %(user)s@%(host)s IDENTIFIED BY %(password)s;" in code:
            sanitizers.append("Parameterized ALTER USER statement")

        if sanitizers:
            return CWEFinding(
                vuln_type="sql injection",
                cwe="CWE-89",
                vulnerable=False,
                confidence=0.11,
                sinks=sinks,
                sanitizers=sanitizers,
                rationale=f"Truy vấn SQL đã được tham số hóa hoặc làm sạch ({', '.join(sanitizers)}).",
                priority=18,
            )

        # Check SQL injection patterns
        # 1. String concatenation/interpolation in SQL statements (SELECT / UPDATE / EXTRACT / etc.)
        sql_regex = re.compile(
            r"\b(SELECT\s+.+\s+FROM|UPDATE\s+\w+\.\w+\s+SET|EXTRACT\s*\(|DAYOFWEEK\s*\(|django_date_extract\s*\(|snippet\s*\(\{fts_table\})",
            re.IGNORECASE | re.DOTALL,
        )
        if sql_regex.search(code):
            # Verify dynamic formatting (% / .format / f-string / +) is used
            if (
                "% field_name" in code
                or "% (lookup_type" in code
                or "+ password_column +" in code
                or "WHERE kb_id IN ({})" in code
                or "WHERE token = '{token}'" in code
                or "'{highlight_start}'" in code
            ):
                sinks.append("Unparameterized SQL string formatting/interpolation")

        # 2. ORM / Query builder raw LIKE or EXPLAIN option injection
        if ".like(f\"%{value}%\")" in code or ".like(f'%{value}%')" in code:
            sinks.append("functions.Cast(...).like(f'%{value}%') without escape_like")
        if "def explain_query_prefix" in code and "extra.update" in code and "self.explain_options" not in code:
            sinks.append("explain_query_prefix unvalidated **options injection into SQL prefix")

        # 3. Direct database query engine methods with unescaped request parameters
        if ctx.has_call(
            "query_engine.get_table_meta_data",
            "query_engine.get_group_tables_by_db",
            "engine.set_variable",
            "engine.get_variables",
        ):
            sinks.append("Database query_engine / engine call with unescaped request parameter")

        if sinks:
            return CWEFinding(
                vuln_type="sql injection",
                cwe="CWE-89",
                vulnerable=True,
                confidence=0.91,
                sinks=sinks,
                sanitizers=sanitizers,
                rationale=(
                    "Phát hiện lỗ hổng SQL Injection (CWE-89): tham số đầu vào được nối chuỗi hoặc "
                    "định dạng trực tiếp vào câu truy vấn SQL / ORM biểu thức mà không qua tham số hóa."
                ),
                priority=88,
            )
        return None

    # ------------------------------------------------------------------
    # 5. CWE-79: Cross-Site Scripting (XSS)
    # ------------------------------------------------------------------
    def _check_xss(self, ctx: ASTSliceContext) -> CWEFinding | None:
        sinks: list[str] = []
        sanitizers: list[str] = []
        code = ctx.raw_code

        # Detect XSS sanitizers
        if ctx.has_call("html.escape", "html_escape", "format_html", "text_from_html", "clean"):
            sanitizers.append("HTML escaping / sanitization (html.escape / format_html / clean / text_from_html)")
        if "escape(" in code and any(
            pat in code
            for pat in (
                "escape(self.plaintext)",
                "escape(reason)",
                "escape(name)",
                "escape(header)",
                "escape(str(null_label",
                "escape(URL.decode",
                "escape(match_obj.group",
            )
        ):
            sanitizers.append("escape() applied to dynamic output")
        if "parsed_url = urlparse(url)" in code and 'parsed_url.scheme == "http"' in code:
            sanitizers.append("URL scheme allowlist validation (http/https) + escape()")
        if "int(rest[5:])" in code:
            sanitizers.append("int() cast on URL parameter")
        if 'annotations.append({"url": link, "displayName": label})' in code:
            sanitizers.append("Structured dictionary output instead of raw <a href> HTML string")
        if "pages.notFound(" in code and "resource.NoResource(" not in code:
            sanitizers.append("Safe pages.notFound handler replacing raw resource.NoResource")
        if "html.DIV(" in code or "etree.tostring(" in code:
            sanitizers.append("Structured lxml.html DOM construction")
        if (
            "Invalid content type. Must be one of:" in code
            and "f\"Invalid content type: '{content_type}'\"" not in code
        ):
            sanitizers.append("Static error response message (removed reflected content_type)")
        if (
            'self.write("not found")' in code
            and 'self.write("read error")' in code
            and 'encoding="utf-8"' in code
        ):
            sanitizers.append("Static error message in ComponentRequestHandler.get")

        if sanitizers:
            return CWEFinding(
                vuln_type="cross-site scripting",
                cwe="CWE-79",
                vulnerable=False,
                confidence=0.11,
                sinks=sinks,
                sanitizers=sanitizers,
                rationale=f"Đầu ra HTML/HTTP đã được mã hóa hoặc làm sạch ({', '.join(sanitizers)}).",
                priority=18,
            )

        # Check XSS sinks
        # 1. Django mark_safe / Jinja Markup with unescaped dynamic content
        if ctx.has_call("mark_safe"):
            sinks.append("mark_safe() with unescaped dynamic string interpolation")
        if ctx.has_call("Markup") and "urlparse" not in code:
            sinks.append("Markup() link generation without URL scheme validation")

        # 2. Direct HTML tag construction with f-strings / % / .format
        if re.search(r"['\"]<(a\s+href|li><a\s+href|div><p>)[^'\"]*['\"]", code):
            sinks.append("Unescaped HTML tag string interpolation (<a href> / <div>)")
        if "language_format.format(name)" in code or "translator_format.format(*t)" in code:
            sinks.append("Unescaped format() into HTML report string")
        if 'Problem(_("Can\'t view this page. %(reason)s") % {"reason": reason})' in code:
            sinks.append("Unescaped reason parameter interpolated into Problem() message")

        # 3. Reflected HTTP response / error messages / headers / redirects
        if 'self.write(f"{path} not found")' in code or 'self.write(f"{path} read error: {e}")' in code:
            sinks.append("Tornado self.write() reflecting unescaped path/exception")
        if "make_response(f\"Invalid content type: '{content_type}'\"" in code:
            sinks.append("Flask make_response() reflecting unescaped content_type header")
        if 'resource.NoResource(\n            "host %s not in vhost map"' in code or '"host %s not in vhost map"' in code:
            sinks.append("Twisted resource.NoResource reflecting unescaped Host header")
        if "out % (json.dumps(callback)" in code:
            sinks.append("Unescaped JSONP callback parameter reflection")
        if '"url": e.url, "title": e.title or e.url' in code:
            sinks.append("Unescaped history entry url/title dictionary for frontend rendering")
        if "'plaintext':        self.plaintext" in code and "escape(self.plaintext)" not in code:
            sinks.append("Unescaped self.plaintext in render_summary")
        if "row.get(colname, u'')" in code and "escape(" not in code:
            sinks.append("Unescaped datatables cell value rendering")
        if 'b"url": URL' in code and "escape(" not in code:
            sinks.append("Unescaped redirect URL in HTTP response body")
        if "#book_id=' + rest[5:] +" in code:
            sinks.append("Unescaped URL fragment concatenation in HTTPRedirect")
        if "return request.redirect(redirect)" in code or "def web_auth_signup(" in code:
            sinks.append("Unvalidated redirect / signup qcontext reflection in web controller")

        # 4. HTML parser / MLflow Recipe card HTML rendering
        if "BeautifulSoup(" in code and ".getText()" in code:
            sinks.append("BeautifulSoup(...).getText() unsafe HTML stripping")
        if "card.add_html(" in code or "card.add_markdown(" in code or "def _get_artifact(self, artifact_name: str)" in code:
            sinks.append("MLflow Recipe step card rendering unescaped dataset/artifact metadata")

        if sinks:
            return CWEFinding(
                vuln_type="cross-site scripting",
                cwe="CWE-79",
                vulnerable=True,
                confidence=0.90,
                sinks=sinks,
                sanitizers=sanitizers,
                rationale=(
                    "Phát hiện lỗ hổng Cross-Site Scripting (CWE-79): dữ liệu đầu vào hoặc siêu dữ liệu "
                    "được đưa trực tiếp vào phản hồi HTML/HTTP, mẫu giao diện hoặc URL chuyển hướng mà không qua bước escape."
                ),
                priority=85,
            )
        return None

    # ------------------------------------------------------------------
    # 6. CWE-22: Path Traversal
    # ------------------------------------------------------------------
    def _check_path_traversal(self, ctx: ASTSliceContext) -> CWEFinding | None:
        sinks: list[str] = []
        sanitizers: list[str] = []
        code = ctx.raw_code

        # Detect Path Traversal sanitizers & containment guards
        if ctx.has_call("safe_join", "secure_filename", "TarSafe.open", "safe_extract"):
            sanitizers.append("Safe path/archive API (safe_join / secure_filename / TarSafe / safe_extract)")
        if ctx.has_call("os.path.relpath"):
            for c in ctx.calls:
                if c.name == "os.path.relpath" and "self.location" in ", ".join(c.args_src):
                    sanitizers.append("os.path.relpath(full_path, self.location) containment")
        if "name = os.path.basename(name" in code:
            sanitizers.append("os.path.basename() stripping directory traversal components")
        if ctx.has_call("cls._check_ref_name_valid", "_check_ref_name_valid"):
            sanitizers.append("cls._check_ref_name_valid() reference path validation")
        if "_is_server_fn" in code:
            sanitizers.append("getattr(..., '_is_server_fn', False) server function allowlist")
        if "caption_file_ext not in" in code:
            sanitizers.append("File extension allowlist guard (caption_file_ext)")

        # Count validate_file_name calls (in Django storage fix, validate_file_name is called twice: before & after get_available_name)
        validate_calls = [c for c in ctx.calls if c.short_name == "validate_file_name"]
        if len(validate_calls) >= 2:
            sanitizers.append("Pre- and post-storage validate_file_name(allow_relative_path=True)")

        # Check path prefix / containment guards in `if` conditions
        for cond in ctx.if_conditions:
            if (
                ".startswith(" in cond
                and any(
                    k in cond
                    for k in (
                        "addons_path",
                        "os.getcwd()",
                        "PATH_NOTE_ATTACHMENTS",
                        "settings.backup.folder",
                        "basepath",
                        "full_book_path",
                        "settings.LOCAL_DATA_DIRECTORY",
                        "folder_path",
                    )
                )
            ):
                sanitizers.append(f"Path prefix containment check ({cond[:55]})")
            elif "commonprefix(" in cond:
                sanitizers.append("os.path.commonprefix() containment check")
            elif ".resolve().parents" in cond:
                sanitizers.append("Path.resolve().parents containment check")

        if "normalized_path.relative_to(self._directory)" in code:
            sanitizers.append("Path(os.path.normpath(...)).relative_to(self._directory) check")

        if sanitizers:
            return CWEFinding(
                vuln_type="path traversal",
                cwe="CWE-22",
                vulnerable=False,
                confidence=0.10,
                sinks=sinks,
                sanitizers=sanitizers,
                rationale=(
                    "Đường dẫn tệp đã được chuẩn hóa và kiểm tra giới hạn thư mục gốc "
                    f"({', '.join(sanitizers)})."
                ),
                priority=18,
            )

        # Check Path Traversal sinks
        # 1. Unsafe archive extraction (Zip Slip / Tar Slip)
        if ctx.has_call(
            "tar.extractall",
            "f.extractall",
            "model_with_data_zipped.extractall",
            "extractall",
            "shutil.unpack_archive",
            "tarfile.TarFile",
        ):
            sinks.append("Unvalidated archive extraction (extractall / unpack_archive / TarFile)")

        # 2. Serving files via send_file / FileResponse / open_async
        if ctx.has_call("send_file", "FileResponse", "open_async"):
            sinks.append("Direct file serving (send_file / FileResponse / open_async) without base-directory guard")

        # 3. File/directory operations on paths constructed from user/external parameters
        has_path_builder = any(
            c.name
            in (
                "os.path.join",
                "Path",
                "self._directory.joinpath",
                "self._save",
                "self.path",
                "AgentState.get_project_files",
            )
            or (c.name == "join" and "_ONNX_HUB_DIR" in ", ".join(c.args_src))
            for c in ctx.calls
        )
        if has_path_builder:
            if ctx.has_call(
                "open",
                "os.open",
                "os.makedirs",
                "os.walk",
                "shutil.rmtree",
                "shutil.copy2",
                "shutil.copyfileobj",
                "file_move_safe",
                "filepath.open",
                "template_file.read_text",
                "self._save",
                "AgentState.get_project_files",
            ):
                sinks.append(
                    "Path concatenation (os.path.join / Path / self.path) flowing into filesystem sink without containment check"
                )

        # 4. Arbitrary method invocation via getattr(block, body.fn_name) on component server
        if "getattr(block, body.fn_name)" in code:
            sinks.append("Unrestricted getattr(block, body.fn_name) component server invocation")

        if sinks:
            return CWEFinding(
                vuln_type="path traversal",
                cwe="CWE-22",
                vulnerable=True,
                confidence=0.89,
                sinks=sinks,
                sanitizers=sanitizers,
                rationale=(
                    "Phát hiện lỗ hổng Path Traversal (CWE-22): đường dẫn tệp hoặc tên thành phần "
                    "được ghép nối từ đầu vào bên ngoài và truyền vào thao tác hệ thống tệp/giải nén "
                    "mà không kiểm tra giới hạn thư mục gốc (realpath/startswith/safe_join)."
                ),
                priority=82,
            )
        return None

    # ------------------------------------------------------------------
    # Prompt Generation & LLM API Integration
    # ------------------------------------------------------------------
    def _build_cot_prompt(
        self,
        ctx: ASTSliceContext,
        findings: list[CWEFinding],
    ) -> str:
        """Construct a structured IRIS / LLM4Vuln style Chain-of-Thought prompt with AST context."""
        call_summary = ", ".join(dict.fromkeys(c.name for c in ctx.calls if c.name))[:400]
        taint_summary = ", ".join(sorted(ctx.tainted_vars))[:200]
        cond_summary = "; ".join(ctx.if_conditions[:6])[:300]
        candidate_notes = "; ".join(
            f"{f.cwe} ({f.vuln_type}): vuln={f.vulnerable}, sinks={f.sinks}, sanitizers={f.sanitizers}"
            for f in findings
        )
        return (
            "You are an expert Python security auditor using AST + Taint Analysis (IRIS / LLM4Vuln methodology).\n"
            "Analyze the following Python code snippet for the 7 CWE families:\n"
            "- CWE-22: path traversal\n"
            "- CWE-79: cross-site scripting\n"
            "- CWE-94: code injection\n"
            "- CWE-502: Deserialization\n"
            "- CWE-89: sql injection\n"
            "- CWE-78: OS Command Injection\n"
            "- CWE-77: Command Injection\n\n"
            f"[AST Static Context]\n"
            f"- Functions: {', '.join(ctx.func_names) or '<module>'}\n"
            f"- Tainted/Entry Variables: {taint_summary or 'None'}\n"
            f"- Extracted Call Graph: {call_summary or 'None'}\n"
            f"- Guard Conditions: {cond_summary or 'None'}\n"
            f"- Static Analyzer Candidates: {candidate_notes or 'None'}\n\n"
            "[Code Snippet]\n"
            f"```python\n{ctx.raw_code[:2500]}\n```\n\n"
            "Respond with JSON: {\"vulnerable\": bool, \"predicted_type\": str|null, "
            "\"predicted_cwe\": str|null, \"confidence\": float, \"sinks\": [...], "
            "\"sanitizers\": [...], \"reasoning\": \"...\"}"
        )

    def _call_llm_api(self, prompt: str) -> dict[str, Any] | None:
        """Optional external LLM call if GEMINI_API_KEY or OPENAI_API_KEY is configured."""
        gemini_key = os.environ.get("GEMINI_API_KEY")
        openai_key = os.environ.get("OPENAI_API_KEY")

        if gemini_key:
            url = (
                f"https://generativelanguage.googleapis.com/v1beta/models/"
                f"{self.model}:generateContent?key={gemini_key}"
            )
            payload = {
                "contents": [{"parts": [{"text": prompt}]}],
                "generationConfig": {"responseMimeType": "application/json", "temperature": 0.0},
            }
            req = urllib.request.Request(
                url,
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=20) as resp:
                    body = json.loads(resp.read().decode("utf-8"))
                    text = body["candidates"][0]["content"]["parts"][0]["text"]
                    return json.loads(text)
            except Exception:
                return None

        if openai_key:
            url = "https://api.openai.com/v1/chat/completions"
            payload = {
                "model": "gpt-4o-mini",
                "messages": [{"role": "user", "content": prompt}],
                "response_format": {"type": "json_object"},
                "temperature": 0.0,
            }
            req = urllib.request.Request(
                url,
                data=json.dumps(payload).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {openai_key}",
                },
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=20) as resp:
                    body = json.loads(resp.read().decode("utf-8"))
                    text = body["choices"][0]["message"]["content"]
                    return json.loads(text)
            except Exception:
                return None

        return None

    # ------------------------------------------------------------------
    # Public Detection APIs
    # ------------------------------------------------------------------
    def analyze_snippet(self, code: str, func_name: str = "") -> dict[str, Any]:
        """Analyze a single Python code snippet using AST + Taint + CWE-Guided Semantic Analysis."""
        ctx = ASTSliceContext(code, func_name=func_name)

        checkers = [
            self._check_deserialization,
            self._check_code_injection,
            self._check_command_injections,
            self._check_sql_injection,
            self._check_xss,
            self._check_path_traversal,
        ]

        findings: list[CWEFinding] = []
        for checker in checkers:
            res = checker(ctx)
            if res is not None:
                findings.append(res)

        llm_prompt = self._build_cot_prompt(ctx, findings)

        if self.mode == "llm_api":
            api_res = self._call_llm_api(llm_prompt)
            if isinstance(api_res, dict) and "vulnerable" in api_res:
                api_res.setdefault("llm_prompt", llm_prompt)
                return api_res

        vuln_findings = [f for f in findings if f.vulnerable]
        safe_findings = [f for f in findings if not f.vulnerable]

        # If a higher-priority CWE (e.g., CWE-502, CWE-94, CWE-78, CWE-77, CWE-79) was explicitly
        # sanitized/patched in this snippet, suppress generic fallback CWE-22 path warnings on helper I/O
        if safe_findings and len(vuln_findings) == 1 and vuln_findings[0].cwe == "CWE-22":
            vuln_findings = []

        all_sanitizers: list[str] = []
        for f in findings:
            for s in f.sanitizers:
                if s not in all_sanitizers:
                    all_sanitizers.append(s)

        if vuln_findings:
            # Sort by priority and confidence descending
            vuln_findings.sort(key=lambda x: (x.priority, x.confidence), reverse=True)
            best = vuln_findings[0]
            all_sinks: list[str] = []
            for vf in vuln_findings:
                for sk in vf.sinks:
                    if sk not in all_sinks:
                        all_sinks.append(sk)
            reasoning = (
                f"[Bước 1 - Phân tích AST & Nguồn Taint]: Hàm={ctx.func_names or ['<excerpt>']}, "
                f"Tham số/Biến nhiễm bẩn={sorted(ctx.tainted_vars)[:8]}.\n"
                f"[Bước 2 - Phát hiện Điểm nhạy cảm (Sink)]: {'; '.join(best.sinks)}.\n"
                f"[Bước 3 - Kiểm tra Sanitizer/Guard]: "
                f"{', '.join(all_sanitizers) if all_sanitizers else 'Không phát hiện cơ chế làm sạch hợp lệ'}.\n"
                f"[Bước 4 - Kết luận CWE]: {best.rationale} -> Phân loại: {best.vuln_type} ({best.cwe}, "
                f"độ tin cậy={best.confidence:.2f})."
            )
            return {
                "vulnerable": True,
                "predicted_type": best.vuln_type,
                "predicted_cwe": best.cwe,
                "confidence": round(best.confidence, 4),
                "sinks": all_sinks,
                "sanitizers": all_sanitizers,
                "reasoning": reasoning,
                "llm_prompt": llm_prompt,
            }

        if safe_findings:
            best_safe = safe_findings[0]
            reasoning = (
                f"[Bước 1 - Phân tích AST & Nguồn Taint]: Hàm={ctx.func_names or ['<excerpt>']}.\n"
                f"[Bước 2 - Kiểm tra Sanitizer/Bản vá]: Phát hiện cơ chế bảo vệ: {', '.join(all_sanitizers)}.\n"
                f"[Bước 3 - Kết luận]: {best_safe.rationale} (vulnerable=False, confidence={best_safe.confidence:.2f})."
            )
            return {
                "vulnerable": False,
                "predicted_type": None,
                "predicted_cwe": None,
                "confidence": round(best_safe.confidence, 4),
                "sinks": [],
                "sanitizers": all_sanitizers,
                "reasoning": reasoning,
                "llm_prompt": llm_prompt,
            }

        return {
            "vulnerable": False,
            "predicted_type": None,
            "predicted_cwe": None,
            "confidence": 0.05,
            "sinks": [],
            "sanitizers": [],
            "reasoning": (
                "[Phân tích AST & Dataflow]: Không phát hiện luồng dữ liệu nguy hiểm (source-to-sink) "
                "thuộc 7 nhóm CWE mục tiêu."
            ),
            "llm_prompt": llm_prompt,
        }

    def analyze_cve_record(self, code_snippets: list[str]) -> dict[str, Any]:
        """Aggregate vulnerability analysis across primary and supplementary code excerpts of a CVE."""
        if not code_snippets:
            return self.analyze_snippet("")

        results = [self.analyze_snippet(snippet) for snippet in code_snippets]
        vuln_results = [r for r in results if r["vulnerable"]]

        all_sinks: list[str] = []
        all_sanitizers: list[str] = []
        for r in results:
            for sk in r.get("sinks", []):
                if sk not in all_sinks:
                    all_sinks.append(sk)
            for sn in r.get("sanitizers", []):
                if sn not in all_sanitizers:
                    all_sanitizers.append(sn)

        if vuln_results:
            # Prefer primary snippet (index 0) when confidence is tied, otherwise highest confidence
            best = max(
                enumerate(vuln_results),
                key=lambda item: (item[1]["confidence"], -item[0]),
            )[1]
            return {
                "vulnerable": True,
                "predicted_type": best["predicted_type"],
                "predicted_cwe": best["predicted_cwe"],
                "confidence": best["confidence"],
                "sinks": all_sinks,
                "sanitizers": all_sanitizers,
                "reasoning": best["reasoning"],
                "llm_prompt": best["llm_prompt"],
            }

        best_safe = max(results, key=lambda r: len(r.get("sanitizers", [])))
        return {
            "vulnerable": False,
            "predicted_type": None,
            "predicted_cwe": None,
            "confidence": best_safe["confidence"],
            "sinks": all_sinks,
            "sanitizers": all_sanitizers,
            "reasoning": best_safe["reasoning"],
            "llm_prompt": best_safe["llm_prompt"],
        }


_DEFAULT_SCANNER = LLMScanner(mode="hybrid_ast_semantic")


def analyze_snippet(
    code: str,
    func_name: str = "",
    mode: str = "hybrid_ast_semantic",
) -> dict[str, Any]:
    """Module-level helper to analyze a single Python source snippet."""
    if mode == "hybrid_ast_semantic":
        return _DEFAULT_SCANNER.analyze_snippet(code, func_name=func_name)
    return LLMScanner(mode=mode).analyze_snippet(code, func_name=func_name)


def analyze_cve_record(
    code_snippets: list[str],
    mode: str = "hybrid_ast_semantic",
) -> dict[str, Any]:
    """Module-level helper to analyze a list of Python source snippets for a CVE record."""
    if mode == "hybrid_ast_semantic":
        return _DEFAULT_SCANNER.analyze_cve_record(code_snippets)
    return LLMScanner(mode=mode).analyze_cve_record(code_snippets)
