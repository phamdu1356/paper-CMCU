#!/usr/bin/env python3
"""Official 100% Reproduction Runner for PySASTBench (ICSE 2026).

Uses the exact Docker images, bundled rules, CLI commands, CWEMapping/*.txt,
and AST function-level matching (`getFunc`) from https://github.com/Victor725/PySASTBench.

Supports:
  - SyntheticDataset: 120 test cases (20 x 6 CWEs: 22, 77, 79, 89, 94, 502)
  - RealworldDataset: 108 CVEs (206 snapshots: *-vul / *-fix in dataset_full/RealworldDataset/)
"""

from __future__ import annotations

import argparse
import ast
import csv
import json
import os
import re
import subprocess
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path("/home/pham-du/code/scicentist/paper")
REPO = ROOT / "baselines/PySASTBench"
SYNTH_DIR = REPO / "SyntheticDataset"
SYNTH_CSV = REPO / "SyntheticDataset.csv"
REAL_DIR = ROOT / "data/dataset_full/RealworldDataset"
REAL_CSV = ROOT / "data/PySASTBench_RealworldDataset.csv"
CWE_MAP_DIR = REPO / "CWEMapping"
OUT_ROOT = ROOT / "baselines/pysastbench_runs"

TOOL_CONFIGS = {
    "Bandit": {
        "image": "bandit:latest",
        "ext": ".json",
        "cmd_tpl": 'source ~/.venvs/bandit/bin/activate && bandit -r "{target}" -f json -o "{out}" ; true',
    },
    "Dlint": {
        "image": "dlint:latest",
        "ext": ".txt",
        "cmd_tpl": 'source ~/.venvs/dlint/bin/activate && python -m flake8 --select=DUO --color never --output-file "{out}" "{target}" ; true',
    },
    "DevSkim": {
        "image": "devskim:latest",
        "ext": ".json",
        "cmd_tpl": 'chmod +x /DevSkim/devskim && /DevSkim/devskim analyze --source-code "{target}" > "{out}" ; true',
    },
    "Bearer": {
        "image": "bearer:latest",
        "ext": ".json",
        "cmd_tpl": 'bearer scan --format json --output "{out}" --disable-default-rules --external-rule-dir /bearer-rules/rules/python "{target}" ; true',
    },
    "Semgrep": {
        "image": "semgrep:latest",
        "ext": ".json",
        "cmd_tpl": 'semgrep scan --json-output="{out}" --config /rules/python "{target}" ; true',
    },
    "Codeql": {
        "image": "codeql:latest",
        "ext": ".csv",
        "cmd_tpl": (
            'rm -rf /tmp/cqldb && '
            'codeql database create --threads=0 -l python -s "{target}" -- /tmp/cqldb >/dev/null 2>&1 && '
            'codeql database analyze --threads=0 --format=csv --output="{out}" /tmp/cqldb '
            'path:/codeql/python/ql/src/codeql-suites/python-security-experimental.qls >/dev/null 2>&1 ; '
            'rm -rf /tmp/cqldb ; true'
        ),
    },
}


def load_cwe_mapping(tool: str) -> dict[str, list[str]]:
    path = CWE_MAP_DIR / f"{tool}.txt"
    mapping: dict[str, list[str]] = {}
    if not path.exists():
        return mapping
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        if not line.strip():
            continue
        parts = line.split(";")
        desc = parts[0].strip()
        if len(parts) == 1 or not parts[1].strip():
            mapping[desc] = [""]
        else:
            mapping[desc] = [c.strip() for c in parts[1].split(",") if c.strip()]
    return mapping


def get_enclosing_func(file_path: Path, line_num: int) -> str:
    """Exact AST scope resolution matching Victor725/PySASTBench/scripts/evaluate/*/parsers.py."""
    try:
        code = file_path.read_text(encoding="utf-8", errors="ignore")
        tree = ast.parse(code)
    except Exception:
        return ""

    current: ast.AST | None = tree
    scope: list[str] = []

    def find_body(node: ast.AST) -> ast.AST | None:
        body = list(getattr(node, "body", []) or [])
        if isinstance(node, ast.Try):
            body += list(node.handlers) + list(node.orelse) + list(node.finalbody)
        for child in body:
            start = getattr(child, "lineno", None)
            end = getattr(child, "end_lineno", None)
            if start is not None and end is not None and start <= line_num <= end:
                if isinstance(child, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                    scope.append(child.name)
                return child
        return None

    while current is not None:
        current = find_body(current)
    return ".".join(scope)


def parse_tool_findings(tool: str, report_path: Path) -> list[tuple[str, str, int]]:
    """Return list of (rule_key, reported_file_path, line_number) from raw tool report."""
    if not report_path.exists() or report_path.stat().st_size == 0:
        return []
    findings: list[tuple[str, str, int]] = []
    try:
        if tool == "Bandit":
            data = json.loads(report_path.read_text(encoding="utf-8", errors="ignore"))
            for item in data.get("results", []):
                findings.append((
                    str(item.get("test_name") or item.get("test_id") or "").strip(),
                    str(item.get("filename", "")),
                    int(item.get("line_number", 0) or 0),
                ))
        elif tool == "Dlint":
            # Format: /path/file.py:line:col: DUO105 use of "exec" is insecure
            for line in report_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                m = re.match(r"^(.+?):(\d+):\d+:\s*(DUO\d+.*)$", line.strip())
                if m:
                    findings.append((m.group(3).strip(), m.group(1), int(m.group(2))))
        elif tool == "DevSkim":
            raw = report_path.read_text(encoding="utf-8", errors="ignore").strip()
            if not raw:
                return []
            # DevSkim CLI outputs JSON array or SARIF or text lines
            if raw.startswith("[") or raw.startswith("{"):
                data = json.loads(raw)
                if isinstance(data, list):
                    for item in data:
                        findings.append((
                            str(item.get("rule_name") or item.get("description") or item.get("rule_id") or "").strip(),
                            str(item.get("filename", "")),
                            int(item.get("start_line", 0) or 0),
                        ))
                elif isinstance(data, dict):
                    for run in data.get("runs", []):
                        for res in run.get("results", []):
                            rid = str(res.get("message", {}).get("text") or res.get("ruleId") or "").strip()
                            for loc in res.get("locations", []):
                                pl = loc.get("physicalLocation", {})
                                uri = pl.get("artifactLocation", {}).get("uri", "")
                                ln = int(pl.get("region", {}).get("startLine", 0) or 0)
                                findings.append((rid, uri, ln))
            else:
                # DevSkim default text format: path:line:col:endline:endcol [Severity] RULE_ID description
                for line in raw.splitlines():
                    m = re.match(r"^(.+?):(\d+):\d+:\d+:\d+\s+\[[^\]]+\]\s+\S+\s+(.+)$", line.strip())
                    if m:
                        findings.append((m.group(3).strip(), m.group(1), int(m.group(2))))
        elif tool == "Bearer":
            data = json.loads(report_path.read_text(encoding="utf-8", errors="ignore"))
            for sev in ("critical", "high", "medium", "low", "warning"):
                for item in data.get(sev, []) or []:
                    rid = str(item.get("id", "")).strip()
                    fname = str(item.get("full_filename") or item.get("filename") or "")
                    ln = int(item.get("line_number", 0) or 0)
                    findings.append((rid, fname, ln))
        elif tool == "Semgrep":
            data = json.loads(report_path.read_text(encoding="utf-8", errors="ignore"))
            for item in data.get("results", []):
                rid = str(item.get("check_id", "")).strip()
                fname = str(item.get("path", ""))
                ln = int(item.get("start", {}).get("line", 0) or 0)
                findings.append((rid, fname, ln))
        elif tool == "Codeql":
            with report_path.open("r", encoding="utf-8", errors="ignore") as f:
                for row in csv.reader(f):
                    if len(row) >= 6:
                        des = row[0].strip()
                        fname = row[4].strip()
                        try:
                            ln = int(row[5])
                        except ValueError:
                            ln = 0
                        findings.append((des, fname, ln))
    except Exception:
        return []
    return findings


def rule_matches_cwe(tool: str, rule_key: str, target_cwe: str, mapping: dict[str, list[str]]) -> bool:
    if rule_key in mapping:
        return target_cwe in mapping[rule_key]
    # Semgrep check_id often has prefix "rules.python...." while CWEMapping may omit/include prefix
    if tool == "Semgrep":
        # Match either exact key or segment match (e.g. 'audit.dangerous-system-call-audit' in 'python.lang.security.audit.dangerous-system-call-audit...')
        parts = rule_key.split(".")
        tail2 = ".".join(parts[-2:]) if len(parts) >= 2 else rule_key
        for k, v in mapping.items():
            if not v or v == [""]:
                continue
            k_leaf = k.split(".")[-1]
            if k == rule_key or k in rule_key or k_leaf == parts[-1] or k == tail2:
                if target_cwe in v:
                    return True
    return False


def start_container(tool: str, mounts: dict[str, str]) -> str:
    img = TOOL_CONFIGS[tool]["image"]
    cmd = ["docker", "run", "-d", "--rm", "--memory=16g"]
    for host_p, cont_p in mounts.items():
        cmd += ["-v", f"{host_p}:{cont_p}"]
    cmd += [img, "sleep", "infinity"]
    out = subprocess.check_output(cmd, text=True).strip()
    return out


def stop_container(cid: str) -> None:
    subprocess.run(["docker", "rm", "-f", cid], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def exec_in_container(cid: str, bash_cmd: str, timeout: int = 300) -> tuple[int, float]:
    t0 = time.time()
    try:
        res = subprocess.run(
            ["docker", "exec", cid, "/bin/bash", "-c", bash_cmd],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
        )
        return res.returncode, time.time() - t0
    except subprocess.TimeoutExpired:
        return -1, time.time() - t0


def run_synthetic(tools: list[str], timeout: int = 120) -> dict:
    gt: dict[str, dict[str, str]] = {}
    with SYNTH_CSV.open(encoding="utf-8-sig") as f:
        for row in csv.DictReader(f):
            gt[row["TestCase"].strip()] = {
                "cwe": str(row["CWE Type"]).strip(),
                "location": row["Vul Position"].strip(),
            }

    # Map (testcase, state) -> Path inside SYNTH_DIR (files named <TestCase>_vul.py / <TestCase>_fix.py)
    case_files: dict[tuple[str, str], Path] = {}
    for p in sorted(SYNTH_DIR.rglob("*.py")):
        if p.stem.endswith("_vul"):
            case_files[(p.stem[:-4], "vul")] = p
        elif p.stem.endswith("_fix"):
            case_files[(p.stem[:-4], "fix")] = p

    summary: dict[str, dict] = {}
    for tool in tools:
        out_dir = OUT_ROOT / "synthetic" / tool
        out_dir.mkdir(parents=True, exist_ok=True)
        cfg = TOOL_CONFIGS[tool]
        mapping = load_cwe_mapping(tool)

        print(f"\n[Synthetic] Running {tool} ({cfg['image']}) on {len(gt)} test cases (240 vul+fix files)...", flush=True)
        cid = start_container(tool, {
            str(SYNTH_DIR): "/synthetic:ro",
            str(out_dir): "/out",
        })
        total_time = 0.0
        timeouts = 0
        try:
            for idx, (case_name, info) in enumerate(gt.items(), 1):
                for state in ("vul", "fix"):
                    src_file = case_files.get((case_name, state))
                    if not src_file:
                        continue
                    out_file = out_dir / f"{case_name}_{state}{cfg['ext']}"
                    if not out_file.exists():
                        rel = src_file.relative_to(SYNTH_DIR).as_posix()
                        cont_target = f"/synthetic/{rel}"
                        if tool == "Codeql":
                            bash_cmd = (
                                f'rm -rf /tmp/t && mkdir -p /tmp/t && cp "{cont_target}" /tmp/t/ && '
                                + cfg["cmd_tpl"].format(target="/tmp/t", out=f"/out/{case_name}_{state}{cfg['ext']}")
                                + ' ; rm -rf /tmp/t'
                            )
                        else:
                            bash_cmd = cfg["cmd_tpl"].format(target=cont_target, out=f"/out/{case_name}_{state}{cfg['ext']}")
                        rc, dt = exec_in_container(cid, bash_cmd, timeout=timeout)
                        total_time += dt
                        if rc == -1:
                            timeouts += 1
                if idx % 30 == 0 or idx == len(gt):
                    print(f"  [{tool}] {idx}/{len(gt)} pairs done ({total_time:.1f}s)", flush=True)
        finally:
            stop_container(cid)

        # Evaluate using exact CWEMapping + getFunc on both vul (TP/FN) and fix (FP/TN)
        tp_cases, fn_cases, fp_cases, tn_cases = [], [], [], []
        by_cwe: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "tp": 0, "fp": 0})
        for case_name, info in gt.items():
            cwe = info["cwe"]
            loc = info["location"]
            by_cwe[cwe]["total"] += 1

            def check_hit(state: str) -> bool:
                src_file = case_files.get((case_name, state))
                rep = out_dir / f"{case_name}_{state}{cfg['ext']}"
                if src_file is None or not rep.exists():
                    return False
                for rkey, _fname, lno in parse_tool_findings(tool, rep):
                    if rule_matches_cwe(tool, rkey, cwe, mapping):
                        if lno > 0:
                            func = get_enclosing_func(src_file, lno)
                            if func == loc or loc in func or func in loc or not loc:
                                return True
                        else:
                            return True
                return False

            if check_hit("vul"):
                tp_cases.append(case_name)
                by_cwe[cwe]["tp"] += 1
            else:
                fn_cases.append(case_name)

            if check_hit("fix"):
                fp_cases.append(case_name)
                by_cwe[cwe]["fp"] += 1
            else:
                tn_cases.append(case_name)

        tp, fp, fn, tn = len(tp_cases), len(fp_cases), len(fn_cases), len(tn_cases)
        prec = (tp / (tp + fp)) if (tp + fp) else 0.0
        rec = (tp / (tp + fn)) if (tp + fn) else 0.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0

        summary[tool] = {
            "total_pairs": len(gt),
            "tp": tp,
            "fn": fn,
            "fp": fp,
            "tn": tn,
            "precision_pct": round(100.0 * prec, 2),
            "recall_pct": round(100.0 * rec, 2),
            "f1_pct": round(100.0 * f1, 2),
            "timeouts": timeouts,
            "total_time_s": round(total_time, 2),
            "by_cwe": dict(by_cwe),
        }
        print(
            f"  => [{tool}] Synthetic TP={tp}/120 ({summary[tool]['recall_pct']}% Rec) | "
            f"FP={fp}/120 | Prec={summary[tool]['precision_pct']}% | F1={summary[tool]['f1_pct']}% | Time: {total_time:.1f}s",
            flush=True,
        )
    return summary


def find_snapshot_dir(cve: str, suffix: str) -> Path | None:
    cve_dir = REAL_DIR / cve
    if not cve_dir.exists():
        return None
    for child in sorted(cve_dir.iterdir()):
        if child.is_dir() and child.name.endswith(f"-{suffix}"):
            return child
    return None


def run_realworld(tools: list[str], limit: int | None = None, timeout: int = 180) -> dict:
    gt: dict[str, dict] = {}
    with REAL_CSV.open(encoding="utf-8-sig") as f:
        for row in csv.DictReader(f):
            m = re.search(r"CVE-\d+-\d+", row["CVE"])
            if not m:
                continue
            cve = m.group(0)
            gt[cve] = {
                "cwe": row["CWE Type"].split(";")[0].strip(),
                "type": row["Type"].strip(),
                "locations": [x.strip() for x in row["vul position"].split(";") if x.strip()],
                "paper_reasons": {k: row[k] for k in row if k.endswith("_reason")},
            }
    cves = list(gt.keys())
    if limit:
        cves = cves[:limit]

    summary: dict[str, dict] = {}
    for tool in tools:
        out_dir = OUT_ROOT / "realworld" / tool
        out_dir.mkdir(parents=True, exist_ok=True)
        cfg = TOOL_CONFIGS[tool]
        mapping = load_cwe_mapping(tool)

        print(f"\n[Realworld] Running {tool} ({cfg['image']}) on {len(cves)} CVEs (full repos)...", flush=True)
        cid = start_container(tool, {
            str(REAL_DIR): "/realworld:ro",
            str(out_dir): "/out",
        })
        total_time = 0.0
        timeouts = 0
        try:
            for idx, cve in enumerate(cves, 1):
                for state in ("vul", "fix"):
                    snap = find_snapshot_dir(cve, state)
                    if snap is None:
                        continue
                    out_file = out_dir / f"{cve}_{state}{cfg['ext']}"
                    if not out_file.exists():
                        rel = snap.relative_to(REAL_DIR).as_posix()
                        cont_target = f"/realworld/{rel}"
                        bash_cmd = cfg["cmd_tpl"].format(target=cont_target, out=f"/out/{cve}_{state}{cfg['ext']}")
                        rc, dt = exec_in_container(cid, bash_cmd, timeout=timeout)
                        total_time += dt
                        if rc == -1:
                            timeouts += 1
                if idx % 15 == 0 or idx == len(cves):
                    print(f"  [{tool}] {idx}/{len(cves)} CVEs done ({total_time:.1f}s, timeouts={timeouts})", flush=True)
        finally:
            stop_container(cid)

        # Evaluate using exact CWEMapping + file:func matching on vul & fix
        tp_strict, tp_partial, fp_fix, has_fix = [], [], [], 0
        by_type: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "detected": 0, "partial": 0})
        for cve in cves:
            info = gt[cve]
            tname = info["type"]
            cwe = info["cwe"]
            locs = info["locations"]
            by_type[tname]["total"] += 1

            def eval_state(state: str) -> tuple[bool, bool]:
                snap = find_snapshot_dir(cve, state)
                rep = out_dir / f"{cve}_{state}{cfg['ext']}"
                if snap is None or not rep.exists():
                    return False, False
                findings = parse_tool_findings(tool, rep)
                hit_locs = set()
                for rkey, rfile, lno in findings:
                    if not rule_matches_cwe(tool, rkey, cwe, mapping):
                        continue
                    norm_rfile = rfile.replace("\\", "/")
                    for loc in locs:
                        if ":" in loc:
                            rel_path, func_name = loc.split(":", 1)
                        else:
                            rel_path, func_name = loc, ""
                        if norm_rfile.endswith(rel_path):
                            # Resolve actual file on host to check enclosing AST function
                            matched_files = list(snap.rglob(Path(rel_path).name))
                            host_file = next((p for p in matched_files if p.as_posix().endswith(rel_path)), None)
                            if host_file and func_name and lno > 0:
                                actual_fn = get_enclosing_func(host_file, lno)
                                if actual_fn == func_name or func_name in actual_fn or actual_fn.endswith(func_name.split(".")[-1]):
                                    hit_locs.add(loc)
                            else:
                                hit_locs.add(loc)
                if not locs:
                    return False, False
                return len(hit_locs) == len(locs), len(hit_locs) > 0

            v_full, v_any = eval_state("vul")
            if v_full:
                tp_strict.append(cve)
                by_type[tname]["detected"] += 1
            elif v_any:
                tp_partial.append(cve)
                by_type[tname]["partial"] += 1

            if find_snapshot_dir(cve, "fix") is not None:
                has_fix += 1
                f_full, f_any = eval_state("fix")
                if f_any:
                    fp_fix.append(cve)

        # Paper CSV baseline for comparison
        col_name = f"{tool}_reason" if tool != "Codeql" else "Codeql_reason"
        paper_strict = sum(1 for c in cves if gt[c]["paper_reasons"].get(col_name, "").strip().lower() == "detected")
        paper_partial = sum(1 for c in cves if gt[c]["paper_reasons"].get(col_name, "").strip().lower() == "partial detected")

        summary[tool] = {
            "total_cves": len(cves),
            "reproduced_strict": len(tp_strict),
            "reproduced_partial": len(tp_partial),
            "reproduced_total": len(tp_strict) + len(tp_partial),
            "reproduced_recall_strict_pct": round(100.0 * len(tp_strict) / len(cves), 2),
            "reproduced_recall_total_pct": round(100.0 * (len(tp_strict) + len(tp_partial)) / len(cves), 2),
            "paper_csv_strict": paper_strict,
            "paper_csv_partial": paper_partial,
            "fp_on_fix": len(fp_fix),
            "total_with_fix": has_fix,
            "timeouts": timeouts,
            "total_time_s": round(total_time, 2),
            "by_type": dict(by_type),
        }
        print(
            f"  => [{tool}] Realworld Strict: {len(tp_strict)}/{len(cves)} ({summary[tool]['reproduced_recall_strict_pct']}%) | "
            f"+Partial: {len(tp_strict)+len(tp_partial)}/{len(cves)} | Paper CSV: {paper_strict} (+{paper_partial} partial) | "
            f"FP on fix: {len(fp_fix)}/{has_fix} | Time: {total_time:.1f}s",
            flush=True,
        )
    return summary


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", choices=["synthetic", "realworld", "both"], default="both")
    ap.add_argument("--tools", nargs="+", default=["Bandit", "Dlint", "DevSkim", "Bearer", "Semgrep", "Codeql"])
    ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--timeout", type=int, default=180)
    args = ap.parse_args()

    OUT_ROOT.mkdir(parents=True, exist_ok=True)
    summary_path = OUT_ROOT / "reproduction_summary.json"
    existing = json.loads(summary_path.read_text(encoding="utf-8")) if summary_path.exists() else {}

    if args.dataset in ("synthetic", "both"):
        syn = run_synthetic(args.tools, timeout=min(args.timeout, 120))
        existing.setdefault("synthetic", {}).update(syn)
        summary_path.write_text(json.dumps(existing, indent=2, ensure_ascii=False), encoding="utf-8")

    if args.dataset in ("realworld", "both"):
        rw = run_realworld(args.tools, limit=args.limit, timeout=args.timeout)
        existing.setdefault("realworld", {}).update(rw)
        summary_path.write_text(json.dumps(existing, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"\nSaved reproduction summary to: {summary_path}", flush=True)


if __name__ == "__main__":
    main()
