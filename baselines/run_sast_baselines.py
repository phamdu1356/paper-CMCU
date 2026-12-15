#!/usr/bin/env python3
"""Benchmark existing Python SAST tools (Bandit, Semgrep, Dlint) on PySASTBench.

Runs each tool via `uvx` on all 108 CVEs (`chua_sua/vulnerable_excerpt.py` and
`chua_sua/additional/*.py`) and all 83 `da_sua/fixed_excerpt.py` files, in both
raw and dedented modes (using temporary copies; never modifying the dataset).
Outputs structured metrics to `baselines/results_sast.json`.
"""

from __future__ import annotations

import ast
import csv
import json
import os
import re
import shutil
import subprocess
import tempfile
import textwrap
import time
import warnings
from collections import defaultdict
from pathlib import Path
from typing import Any

PAPER_DIR = Path("/home/pham-du/code/scicentist/paper")
DATASET_CSV = PAPER_DIR / "data/PySASTBench_RealworldDataset.csv"
DATASET_DIR = PAPER_DIR / "phân loại"
OUTPUT_JSON = PAPER_DIR / "baselines" / "results_sast.json"

CVE_RE = re.compile(r"CVE-\d{4}-\d+")
DLINT_RE = re.compile(r"^(.+?):(\d+):(\d+):\s+(DUO\d+)\s+(.+)$")


def smart_dedent(src: str) -> tuple[str, bool]:
    """Return (possibly dedented source, ast_parseable)."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        try:
            ast.parse(src)
            return src, True
        except SyntaxError:
            pass

        dedented = textwrap.dedent(src)
        try:
            ast.parse(dedented)
            return dedented, True
        except SyntaxError:
            pass

        # Fallback for method excerpts containing unindented multiline strings:
        # strip the leading indentation of the first non-empty line where present.
        lines = src.splitlines(keepends=True)
        first_indent = ""
        for line in lines:
            stripped = line.lstrip(" \t")
            if stripped and not stripped.startswith("#"):
                first_indent = line[: len(line) - len(stripped)]
                break
        if first_indent:
            adjusted = "".join(
                line[len(first_indent) :] if line.startswith(first_indent) else line
                for line in lines
            )
            try:
                ast.parse(adjusted)
                return adjusted, True
            except SyntaxError:
                pass
        return dedented, False


def load_dataset() -> list[dict[str, Any]]:
    """Load all 108 CVEs from CSV and locate their vulnerable and fixed files."""
    records: list[dict[str, Any]] = []
    with DATASET_CSV.open(newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            m = CVE_RE.search(row["CVE"])
            if not m:
                raise ValueError(f"Cannot extract CVE ID from {row['CVE']!r}")
            cve_id = m.group(0)
            group = row["Type"].strip()
            group_dir = group.replace(" ", "_")
            cve_dir = DATASET_DIR / group_dir / cve_id
            if not cve_dir.is_dir():
                raise FileNotFoundError(f"Missing CVE directory: {cve_dir}")

            vuln_files: list[Path] = []
            excerpt = cve_dir / "chua_sua" / "vulnerable_excerpt.py"
            if excerpt.is_file():
                vuln_files.append(excerpt)
            add_dir = cve_dir / "chua_sua" / "additional"
            if add_dir.is_dir():
                vuln_files.extend(sorted(add_dir.glob("*.py")))
            if not vuln_files:
                raise FileNotFoundError(f"No vulnerable .py files for {cve_id}")

            fixed_file = cve_dir / "da_sua" / "fixed_excerpt.py"
            records.append(
                {
                    "cve_id": cve_id,
                    "group": group,
                    "cwe": row.get("CWE Type", "").strip(),
                    "vuln_files": vuln_files,
                    "fixed_file": fixed_file if fixed_file.is_file() else None,
                }
            )
    return records


def stage_corpus(
    records: list[dict[str, Any]], root: Path, dedent: bool
) -> tuple[Path, Path, dict[str, str], dict[str, str]]:
    """Copy vulnerable and fixed files into temp dirs, mapping relpath -> cve_id."""
    vuln_dir = root / ("dedent_vuln" if dedent else "raw_vuln")
    fixed_dir = root / ("dedent_fixed" if dedent else "raw_fixed")
    vuln_dir.mkdir(parents=True, exist_ok=True)
    fixed_dir.mkdir(parents=True, exist_ok=True)

    vuln_map: dict[str, str] = {}
    fixed_map: dict[str, str] = {}

    for rec in records:
        cve_id = rec["cve_id"]
        group_dir = rec["group"].replace(" ", "_")
        for idx, src_path in enumerate(rec["vuln_files"]):
            rel = Path(group_dir) / cve_id / f"{idx:02d}_{src_path.name}"
            dst = vuln_dir / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            content = src_path.read_text(encoding="utf-8", errors="replace")
            if dedent:
                content, _ = smart_dedent(content)
            dst.write_text(content, encoding="utf-8")
            vuln_map[str(dst.resolve())] = cve_id

        if rec["fixed_file"] is not None:
            src_path = rec["fixed_file"]
            rel = Path(group_dir) / cve_id / src_path.name
            dst = fixed_dir / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            content = src_path.read_text(encoding="utf-8", errors="replace")
            if dedent:
                content, _ = smart_dedent(content)
            dst.write_text(content, encoding="utf-8")
            fixed_map[str(dst.resolve())] = cve_id

    return vuln_dir, fixed_dir, vuln_map, fixed_map


def run_bandit(target_dir: Path, path_to_cve: dict[str, str]) -> dict[str, Any]:
    """Run Bandit on target_dir and aggregate findings per CVE."""
    t0 = time.perf_counter()
    proc = subprocess.run(
        ["uvx", "bandit", "-r", str(target_dir), "-f", "json", "-q"],
        capture_output=True,
        text=True,
    )
    elapsed = time.perf_counter() - t0
    if not proc.stdout.strip():
        raise RuntimeError(f"Bandit produced no stdout (rc={proc.returncode}): {proc.stderr}")
    data = json.loads(proc.stdout)

    findings_by_cve: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for res in data.get("results", []):
        fpath = str(Path(res["filename"]).resolve())
        cve_id = path_to_cve.get(fpath)
        if cve_id:
            findings_by_cve[cve_id].append(
                {
                    "rule_id": res.get("test_id"),
                    "rule_name": res.get("test_name"),
                    "severity": res.get("issue_severity"),
                    "confidence": res.get("issue_confidence"),
                    "line": res.get("line_number"),
                    "file": Path(fpath).name,
                }
            )

    parse_errors = 0
    for err in data.get("errors", []):
        if "syntax error" in err.get("reason", "").lower():
            parse_errors += 1

    return {
        "elapsed_sec": round(elapsed, 3),
        "parse_errors": parse_errors,
        "findings_by_cve": dict(findings_by_cve),
    }


def run_semgrep(target_dir: Path, path_to_cve: dict[str, str]) -> dict[str, Any]:
    """Run Semgrep on target_dir and aggregate findings per CVE."""
    t0 = time.perf_counter()
    proc = subprocess.run(
        [
            "uvx",
            "semgrep",
            "--config",
            "p/python",
            "--config",
            "p/security-audit",
            "--json",
            "--no-git-ignore",
            "--quiet",
            str(target_dir),
        ],
        capture_output=True,
        text=True,
    )
    elapsed = time.perf_counter() - t0
    if not proc.stdout.strip():
        raise RuntimeError(f"Semgrep produced no stdout (rc={proc.returncode}): {proc.stderr}")
    data = json.loads(proc.stdout)

    findings_by_cve: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for res in data.get("results", []):
        fpath = str(Path(res["path"]).resolve())
        cve_id = path_to_cve.get(fpath)
        if cve_id:
            extra = res.get("extra", {})
            findings_by_cve[cve_id].append(
                {
                    "rule_id": res.get("check_id"),
                    "severity": extra.get("severity"),
                    "line": res.get("start", {}).get("line"),
                    "file": Path(fpath).name,
                }
            )

    parse_errors = len(data.get("errors", []))
    return {
        "elapsed_sec": round(elapsed, 3),
        "parse_errors": parse_errors,
        "findings_by_cve": dict(findings_by_cve),
    }


def run_dlint(target_dir: Path, path_to_cve: dict[str, str]) -> dict[str, Any]:
    """Run Dlint (via flake8 --select=DUO) on target_dir."""
    t0 = time.perf_counter()
    proc = subprocess.run(
        ["uvx", "--with", "dlint", "flake8", "--select=DUO", str(target_dir)],
        capture_output=True,
        text=True,
    )
    elapsed = time.perf_counter() - t0

    findings_by_cve: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for line in proc.stdout.splitlines():
        m = DLINT_RE.match(line.strip())
        if not m:
            continue
        fpath = str(Path(m.group(1)).resolve())
        cve_id = path_to_cve.get(fpath)
        if cve_id:
            findings_by_cve[cve_id].append(
                {
                    "rule_id": m.group(4),
                    "message": m.group(5),
                    "line": int(m.group(2)),
                    "file": Path(fpath).name,
                }
            )

    return {
        "elapsed_sec": round(elapsed, 3),
        "parse_errors": None,
        "findings_by_cve": dict(findings_by_cve),
    }


def summarize_tool(
    records: list[dict[str, Any]],
    vuln_detected: set[str],
    fixed_flagged: set[str],
    vuln_time: float,
    fixed_time: float,
    vuln_parse_errors: int | None = None,
    fixed_parse_errors: int | None = None,
) -> dict[str, Any]:
    """Compute recall, per-group breakdown, and fixed-excerpt FPR."""
    total_cves = len(records)
    fixed_records = [r for r in records if r["fixed_file"] is not None]
    total_fixed = len(fixed_records)

    by_group: dict[str, dict[str, Any]] = {}
    groups = sorted({r["group"] for r in records})
    for g in groups:
        g_cves = [r["cve_id"] for r in records if r["group"] == g]
        g_det = [c for c in g_cves if c in vuln_detected]
        g_fixed = [r["cve_id"] for r in fixed_records if r["group"] == g]
        g_fp = [c for c in g_fixed if c in fixed_flagged]
        by_group[g] = {
            "total_cves": len(g_cves),
            "detected_cves": len(g_det),
            "recall": round(len(g_det) / len(g_cves), 4) if g_cves else 0.0,
            "total_fixed": len(g_fixed),
            "fixed_flagged": len(g_fp),
            "fpr": round(len(g_fp) / len(g_fixed), 4) if g_fixed else 0.0,
        }

    return {
        "total_cves": total_cves,
        "detected_cves": len(vuln_detected),
        "binary_detection_recall": round(len(vuln_detected) / total_cves, 4),
        "total_fixed_files": total_fixed,
        "fixed_files_flagged": len(fixed_flagged),
        "false_positive_rate": round(len(fixed_flagged) / total_fixed, 4) if total_fixed else 0.0,
        "execution_time_sec": {
            "vulnerable": round(vuln_time, 3),
            "fixed": round(fixed_time, 3),
            "total": round(vuln_time + fixed_time, 3),
        },
        "parse_errors": {
            "vulnerable": vuln_parse_errors,
            "fixed": fixed_parse_errors,
        },
        "by_group": by_group,
    }


def main() -> None:
    records = load_dataset()
    print(f"Loaded {len(records)} CVEs ({sum(1 for r in records if r['fixed_file'])} with fixed_excerpt.py)")

    versions = {}
    for name, cmd in [
        ("bandit", ["uvx", "bandit", "--version"]),
        ("semgrep", ["uvx", "semgrep", "--version"]),
        ("dlint", ["uvx", "--with", "dlint", "flake8", "--version"]),
    ]:
        p = subprocess.run(cmd, capture_output=True, text=True)
        versions[name] = p.stdout.strip().replace("\n", " | ")

    runners = {
        "bandit": run_bandit,
        "semgrep": run_semgrep,
        "dlint": run_dlint,
    }

    modes_output: dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="sast_bench_") as tmp:
        tmp_path = Path(tmp)
        for mode_name, dedent in [("raw", False), ("dedented", True)]:
            print(f"\n=== Running mode: {mode_name} ===")
            vuln_dir, fixed_dir, vuln_map, fixed_map = stage_corpus(records, tmp_path, dedent=dedent)

            tool_runs: dict[str, Any] = {}
            summary: dict[str, Any] = {}
            for tool_name, runner in runners.items():
                print(f"  Running {tool_name} ({mode_name})...")
                v_res = runner(vuln_dir, vuln_map)
                f_res = runner(fixed_dir, fixed_map)
                tool_runs[tool_name] = {"vulnerable": v_res, "fixed": f_res}
                summary[tool_name] = summarize_tool(
                    records,
                    set(v_res["findings_by_cve"].keys()),
                    set(f_res["findings_by_cve"].keys()),
                    v_res["elapsed_sec"],
                    f_res["elapsed_sec"],
                    v_res["parse_errors"],
                    f_res["parse_errors"],
                )

            # Unions
            for union_name, members in [
                ("union_bandit_semgrep", ["bandit", "semgrep"]),
                ("union_all_tools", ["bandit", "semgrep", "dlint"]),
            ]:
                u_vuln = set().union(*(tool_runs[m]["vulnerable"]["findings_by_cve"].keys() for m in members))
                u_fixed = set().union(*(tool_runs[m]["fixed"]["findings_by_cve"].keys() for m in members))
                u_vtime = sum(tool_runs[m]["vulnerable"]["elapsed_sec"] for m in members)
                u_ftime = sum(tool_runs[m]["fixed"]["elapsed_sec"] for m in members)
                summary[union_name] = summarize_tool(records, u_vuln, u_fixed, u_vtime, u_ftime)

            # Per-CVE compact details
            per_cve: dict[str, Any] = {}
            for rec in records:
                cid = rec["cve_id"]
                per_cve[cid] = {
                    "group": rec["group"],
                    "has_fixed": rec["fixed_file"] is not None,
                    "vulnerable_findings": {
                        t: tool_runs[t]["vulnerable"]["findings_by_cve"].get(cid, [])
                        for t in runners
                    },
                    "fixed_findings": {
                        t: tool_runs[t]["fixed"]["findings_by_cve"].get(cid, [])
                        for t in runners
                    }
                    if rec["fixed_file"] is not None
                    else None,
                }

            modes_output[mode_name] = {
                "summary": summary,
                "per_cve": per_cve,
            }

    output = {
        "dataset": {
            "csv": str(DATASET_CSV),
            "total_cves": len(records),
            "total_fixed_files": sum(1 for r in records if r["fixed_file"] is not None),
            "total_vulnerable_files": sum(len(r["vuln_files"]) for r in records),
        },
        "tool_versions": versions,
        "semgrep_configs": ["p/python", "p/security-audit"],
        "modes": modes_output,
    }

    OUTPUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_JSON.write_text(json.dumps(output, indent=2), encoding="utf-8")
    print(f"\nSaved results to {OUTPUT_JSON}")

    for mode_name in ["raw", "dedented"]:
        print(f"\n--- Summary ({mode_name}) ---")
        for name, s in modes_output[mode_name]["summary"].items():
            print(
                f"{name:22s} | Recall: {s['detected_cves']:3d}/{s['total_cves']} ({s['binary_detection_recall']*100:5.1f}%)"
                f" | Fixed FPR: {s['fixed_files_flagged']:2d}/{s['total_fixed_files']} ({s['false_positive_rate']*100:5.1f}%)"
                f" | Time: {s['execution_time_sec']['total']:6.2f}s"
            )


if __name__ == "__main__":
    main()
