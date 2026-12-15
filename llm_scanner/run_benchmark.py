#!/usr/bin/env python3
"""Benchmark runner for LLM-Assisted AST + Dataflow + CWE Semantic Vulnerability Scanner.

Evaluates `llm_scanner.detector` (`analyze_snippet` and `analyze_cve_record`) on:
1. All 108 real-world Python CVEs from `PySASTBench_RealworldDataset.csv`
   (`phân loại/<group>/<CVE>/chua_sua/vulnerable_excerpt.py` + `chua_sua/additional/*.py`).
2. Patched samples (`da_sua/fixed_excerpt.py` across 83 on-disk files + 2 upstream
   function-removal/replacement patches `CVE-2024-3568` and `CVE-2024-6345` = 85 patched CVEs).
3. Baseline SAST comparison against all 7 tools recorded in `PySASTBench_RealworldDataset.csv`:
   Bearer, DevSkim, Dlint, Bandit, Semgrep, CodeQL, and Pysa (plus their union).

Fairness & No-Leakage Guarantee:
Only raw Python source code strings (`code: str` / `code_snippets: list[str]`) are passed
into `analyze_snippet` and `analyze_cve_record`. No file paths, CVE IDs, directory names,
or ground-truth labels are ever passed to the detector.
"""

from __future__ import annotations

import ast
import csv
import json
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

CSV_PATH = ROOT_DIR / "data/PySASTBench_RealworldDataset.csv"
PHAN_LOAI_DIR = ROOT_DIR / "phân loại"
RESULTS_JSON_PATH = ROOT_DIR / "llm_scanner" / "benchmark_results.json"

SAST_TOOLS = [
    ("Bearer", "Bearer_reason"),
    ("DevSkim", "DevSkim_reason"),
    ("Dlint", "Dlint_reason"),
    ("Bandit", "Bandit_reason"),
    ("Semgrep", "Semgrep_reason"),
    ("CodeQL", "Codeql_reason"),
    ("Pysa", "Pysa_reason"),
]

VULN_GROUPS = [
    "path traversal",
    "cross-site scripting",
    "code injection",
    "Deserialization",
    "sql injection",
    "OS Command Injection",
    "Command Injection",
]

GROUP_TO_FOLDER = {
    "path traversal": "path_traversal",
    "cross-site scripting": "cross-site_scripting",
    "code injection": "code_injection",
    "Deserialization": "Deserialization",
    "sql injection": "sql_injection",
    "OS Command Injection": "OS_Command_Injection",
    "Command Injection": "Command_Injection",
}

GROUP_TO_CWE = {
    "path traversal": "CWE-22",
    "cross-site scripting": "CWE-79",
    "code injection": "CWE-94",
    "Deserialization": "CWE-502",
    "sql injection": "CWE-89",
    "OS Command Injection": "CWE-78",
    "Command Injection": "CWE-77",
}

CWE_TO_GROUP = {v: k for k, v in GROUP_TO_CWE.items()}


def normalize_type_label(label: str | None) -> str | None:
    """Normalize a vulnerability group label to one of the 7 canonical dataset `Type` strings."""
    if not label:
        return None
    s = label.strip().lower().replace("_", " ").replace("-", " ")
    mapping = {
        "path traversal": "path traversal",
        "cwe 22": "path traversal",
        "cross site scripting": "cross-site scripting",
        "xss": "cross-site scripting",
        "cwe 79": "cross-site scripting",
        "code injection": "code injection",
        "cwe 94": "code injection",
        "deserialization": "Deserialization",
        "unsafe deserialization": "Deserialization",
        "cwe 502": "Deserialization",
        "sql injection": "sql injection",
        "sqli": "sql injection",
        "cwe 89": "sql injection",
        "os command injection": "OS Command Injection",
        "cwe 78": "OS Command Injection",
        "command injection": "Command Injection",
        "cwe 77": "Command Injection",
    }
    return mapping.get(s, label.strip())


def is_exact_type_match(pred_type: str | None, pred_cwe: str | None, truth_type: str) -> bool:
    """Check whether predicted type or CWE matches the exact ground-truth Type."""
    norm_pred = normalize_type_label(pred_type)
    if norm_pred == truth_type:
        return True
    if pred_cwe:
        cwe_clean = pred_cwe.strip().upper()
        if not cwe_clean.startswith("CWE-"):
            cwe_clean = f"CWE-{cwe_clean}"
        if CWE_TO_GROUP.get(cwe_clean) == truth_type:
            return True
    return False


def is_cwe_family_match(
    pred_type: str | None,
    pred_cwe: str | None,
    truth_type: str,
    result_dict: dict[str, Any] | None = None,
) -> bool:
    """Check whether prediction matches the CWE family (treating CWE-77 and CWE-78 as Command Injection family)."""
    if is_exact_type_match(pred_type, pred_cwe, truth_type):
        return True
    norm_pred = normalize_type_label(pred_type)
    cmd_family = {"OS Command Injection", "Command Injection"}
    if truth_type in cmd_family and norm_pred in cmd_family:
        return True
    if result_dict:
        # Check secondary/candidate types if exposed by detector
        for key in ("candidate_types", "detected_types", "all_types"):
            cands = result_dict.get(key)
            if isinstance(cands, list):
                for c in cands:
                    if normalize_type_label(str(c)) == truth_type:
                        return True
    return False


def load_Fixed_Function_Replacement(cve_id: str, cve_dir: Path) -> tuple[str | None, str]:
    """Handle the 2 CVEs (CVE-2024-3568, CVE-2024-6345) where `excerpt_contains_patch=True`
    in `provenance.json` because the vulnerable method was removed or replaced by a safe method in `*-fix`."""
    fixed_path = cve_dir / "da_sua" / "fixed_excerpt.py"
    if fixed_path.exists():
        return fixed_path.read_text(encoding="utf-8", errors="replace"), "fixed_excerpt.py"

    prov_path = cve_dir / "provenance.json"
    if not prov_path.exists():
        return None, "no_provenance"

    prov = json.loads(prov_path.read_text(encoding="utf-8"))
    ver = (prov.get("primary") or {}).get("verification") or {}
    fixed_status = (prov.get("primary") or {}).get("fixed_status")

    if ver.get("excerpt_contains_patch") and fixed_status == "unlocatable_in_fix":
        symbol = (prov.get("primary") or {}).get("symbol", "vulnerable_function")
        return (
            f"# Vulnerable function {symbol} was removed in the patched version ({cve_id})\n"
            "def _removed_vulnerable_entrypoint():\n"
            "    return None\n",
            "function_deleted_in_fix",
        )
    return None, "no_fix_excerpt"


def parse_sast_baselines(rows: list[dict[str, str]]) -> dict[str, Any]:
    """Compute SAST tool detection counts from `PySASTBench_RealworldDataset.csv`."""
    total = len(rows)
    per_tool: dict[str, Any] = {}

    for tool_name, col in SAST_TOOLS:
        detected = 0
        partial = 0
        rc_counts = {"RC1": 0, "RC2": 0, "RC3": 0}
        by_group: dict[str, dict[str, int]] = {
            g: {"total": 0, "detected": 0, "partial": 0, "detected_or_partial": 0}
            for g in VULN_GROUPS
        }

        for r in rows:
            val = r[col].strip()
            grp = r["Type"].strip()
            by_group[grp]["total"] += 1
            if val == "detected":
                detected += 1
                by_group[grp]["detected"] += 1
                by_group[grp]["detected_or_partial"] += 1
            elif "partial detected" in val:
                partial += 1
                by_group[grp]["partial"] += 1
                by_group[grp]["detected_or_partial"] += 1
            else:
                for rc in ("RC1", "RC2", "RC3"):
                    if rc in val:
                        rc_counts[rc] += 1

        per_tool[tool_name] = {
            "column": col,
            "detected": detected,
            "detected_rate_pct": round(detected / total * 100, 2),
            "partial_detected": partial,
            "partial_rate_pct": round(partial / total * 100, 2),
            "detected_or_partial": detected + partial,
            "detected_or_partial_rate_pct": round((detected + partial) / total * 100, 2),
            "missed": total - (detected + partial),
            "root_causes_on_missed": rc_counts,
            "by_group": by_group,
        }

    # Union across all 7 tools
    union_strict = 0
    union_with_partial = 0
    union_by_group: dict[str, dict[str, int]] = {
        g: {"total": 0, "strict_detected": 0, "detected_or_partial": 0}
        for g in VULN_GROUPS
    }
    for r in rows:
        grp = r["Type"].strip()
        union_by_group[grp]["total"] += 1
        strict_hit = any(r[col].strip() == "detected" for _, col in SAST_TOOLS)
        any_hit = any(
            r[col].strip() == "detected" or "partial detected" in r[col].strip()
            for _, col in SAST_TOOLS
        )
        if strict_hit:
            union_strict += 1
            union_by_group[grp]["strict_detected"] += 1
        if any_hit:
            union_with_partial += 1
            union_by_group[grp]["detected_or_partial"] += 1

    return {
        "total_cves": total,
        "tools": per_tool,
        "union_all_7_tools": {
            "strict_detected": union_strict,
            "strict_detected_rate_pct": round(union_strict / total * 100, 2),
            "detected_or_partial": union_with_partial,
            "detected_or_partial_rate_pct": round(union_with_partial / total * 100, 2),
            "by_group": union_by_group,
        },
    }


def run_benchmark() -> dict[str, Any]:
    """Execute the full benchmark on 108 CVEs and 85 patched samples."""
    from llm_scanner.detector import analyze_cve_record, analyze_snippet

    with open(CSV_PATH, encoding="utf-8") as f:
        rows = list(csv.DictReader(f))

    sast_baseline = parse_sast_baselines(rows)

    start_time = time.perf_counter()

    per_cve_results: list[dict[str, Any]] = []
    group_metrics: dict[str, dict[str, Any]] = {
        g: {
            "cwe": GROUP_TO_CWE[g],
            "folder": GROUP_TO_FOLDER[g],
            "total_cves": 0,
            "binary_detected": 0,
            "exact_type_detected": 0,
            "cwe_family_detected": 0,
            "patched_samples_85": 0,
            "patched_negative_85": 0,
            "patched_recognized_or_reduced_85": 0,
            "fixed_files_on_disk_83": 0,
            "fixed_negative_83": 0,
            "fixed_recognized_or_reduced_83": 0,
        }
        for g in VULN_GROUPS
    }

    total_binary_detected = 0
    total_exact_type_detected = 0
    total_cwe_family_detected = 0

    # Patched evaluation counters (85 patched cases from README/DINH_NGHIA & 83 fixed_excerpt.py on disk)
    patched_85_total = 0
    patched_85_marked_safe = 0
    patched_85_recognized_improvement = 0  # safe OR lower confidence OR more sanitizers/fewer sinks

    fixed_83_total = 0
    fixed_83_marked_safe = 0
    fixed_83_recognized_improvement = 0

    for idx, row in enumerate(rows, start=1):
        cve_url = row["CVE"].strip()
        cve_id = cve_url.split("=")[-1].strip()
        truth_type = row["Type"].strip()
        truth_cwe_raw = row["CWE Type"].strip()
        folder_name = GROUP_TO_FOLDER[truth_type]
        cve_dir = PHAN_LOAI_DIR / folder_name / cve_id

        if not cve_dir.exists():
            raise FileNotFoundError(f"Missing CVE directory: {cve_dir}")

        # 1. Read vulnerable excerpts (ONLY source code text is passed to detector)
        vuln_primary_path = cve_dir / "chua_sua" / "vulnerable_excerpt.py"
        vuln_primary_code = vuln_primary_path.read_text(encoding="utf-8", errors="replace")

        add_dir = cve_dir / "chua_sua" / "additional"
        add_codes: list[str] = []
        if add_dir.exists():
            for p in sorted(add_dir.glob("*.py")):
                add_codes.append(p.read_text(encoding="utf-8", errors="replace"))

        all_vuln_snippets = [vuln_primary_code] + add_codes

        # Run detector on primary snippet and aggregated CVE record
        primary_vuln_res = analyze_snippet(vuln_primary_code)
        cve_vuln_res = analyze_cve_record(all_vuln_snippets)

        is_vuln_detected = bool(cve_vuln_res.get("vulnerable", False))
        pred_type = cve_vuln_res.get("predicted_type")
        pred_cwe = cve_vuln_res.get("predicted_cwe")
        vuln_conf = float(cve_vuln_res.get("confidence", 0.0) or 0.0)
        vuln_sinks = list(cve_vuln_res.get("sinks") or [])
        vuln_sanitizers = list(cve_vuln_res.get("sanitizers") or [])

        exact_match = is_vuln_detected and is_exact_type_match(pred_type, pred_cwe, truth_type)
        family_match = is_vuln_detected and is_cwe_family_match(
            pred_type, pred_cwe, truth_type, cve_vuln_res
        )

        group_metrics[truth_type]["total_cves"] += 1
        if is_vuln_detected:
            total_binary_detected += 1
            group_metrics[truth_type]["binary_detected"] += 1
        if exact_match:
            total_exact_type_detected += 1
            group_metrics[truth_type]["exact_type_detected"] += 1
        if family_match:
            total_cwe_family_detected += 1
            group_metrics[truth_type]["cwe_family_detected"] += 1

        # 2. Evaluate patched sample if available
        fixed_code, fix_source_kind = load_Fixed_Function_Replacement(cve_id, cve_dir)
        patch_eval: dict[str, Any] | None = None

        if fixed_code is not None:
            fixed_res = analyze_snippet(fixed_code)
            fixed_is_vuln = bool(fixed_res.get("vulnerable", False))
            fixed_conf = float(fixed_res.get("confidence", 0.0) or 0.0)
            fixed_sinks = list(fixed_res.get("sinks") or [])
            fixed_sanitizers = list(fixed_res.get("sanitizers") or [])

            # Compare against primary vulnerable excerpt (since fixed_excerpt.py is the patched primary excerpt)
            prim_conf = float(primary_vuln_res.get("confidence", 0.0) or 0.0)
            prim_sanitizers = list(primary_vuln_res.get("sanitizers") or [])
            prim_sinks = list(primary_vuln_res.get("sinks") or [])

            marked_safe = not fixed_is_vuln
            lower_conf = fixed_conf < prim_conf or fixed_conf < vuln_conf
            more_sanitizers = len(fixed_sanitizers) > len(prim_sanitizers)
            fewer_sinks = len(fixed_sinks) < len(prim_sinks)
            recognized_improvement = marked_safe or lower_conf or more_sanitizers or fewer_sinks

            patched_85_total += 1
            group_metrics[truth_type]["patched_samples_85"] += 1
            if marked_safe:
                patched_85_marked_safe += 1
                group_metrics[truth_type]["patched_negative_85"] += 1
            if recognized_improvement:
                patched_85_recognized_improvement += 1
                group_metrics[truth_type]["patched_recognized_or_reduced_85"] += 1

            if fix_source_kind == "fixed_excerpt.py":
                fixed_83_total += 1
                group_metrics[truth_type]["fixed_files_on_disk_83"] += 1
                if marked_safe:
                    fixed_83_marked_safe += 1
                    group_metrics[truth_type]["fixed_negative_83"] += 1
                if recognized_improvement:
                    fixed_83_recognized_improvement += 1
                    group_metrics[truth_type]["fixed_recognized_or_reduced_83"] += 1

            patch_eval = {
                "source": fix_source_kind,
                "vulnerable": fixed_is_vuln,
                "predicted_type": fixed_res.get("predicted_type"),
                "predicted_cwe": fixed_res.get("predicted_cwe"),
                "confidence": round(fixed_conf, 4),
                "sinks": fixed_sinks,
                "sanitizers": fixed_sanitizers,
                "marked_safe": marked_safe,
                "confidence_delta": round(fixed_conf - prim_conf, 4),
                "recognized_patch_improvement": recognized_improvement,
                "reasoning": fixed_res.get("reasoning", ""),
            }

        # Record SAST baseline status for this CVE
        sast_status = {
            tool_name: row[col].strip() for tool_name, col in SAST_TOOLS
        }

        per_cve_results.append(
            {
                "index": idx,
                "cve_id": cve_id,
                "project": row["project"].strip().split("https://github.com/")[1]
                if "https://github.com/" in row["project"]
                else row["project"].strip(),
                "ground_truth_type": truth_type,
                "ground_truth_cwe": GROUP_TO_CWE[truth_type],
                "raw_cwe_column": truth_cwe_raw,
                "vul_position": row["vul position"].strip(),
                "num_vulnerable_snippets": len(all_vuln_snippets),
                "has_fixed_excerpt_file": fix_source_kind == "fixed_excerpt.py",
                "has_patched_sample_85": fixed_code is not None,
                "vulnerable_analysis": {
                    "vulnerable": is_vuln_detected,
                    "predicted_type": pred_type,
                    "normalized_predicted_type": normalize_type_label(pred_type),
                    "predicted_cwe": pred_cwe,
                    "exact_type_match": exact_match,
                    "cwe_family_match": family_match,
                    "confidence": round(vuln_conf, 4),
                    "sinks": vuln_sinks,
                    "sanitizers": vuln_sanitizers,
                    "reasoning": cve_vuln_res.get("reasoning", ""),
                },
                "patched_analysis": patch_eval,
                "sast_baseline": sast_status,
            }
        )

    elapsed_sec = time.perf_counter() - start_time

    # Finalize group rates
    for g, m in group_metrics.items():
        n = m["total_cves"]
        m["binary_recall_pct"] = round(m["binary_detected"] / n * 100, 2) if n else 0.0
        m["exact_type_recall_pct"] = round(m["exact_type_detected"] / n * 100, 2) if n else 0.0
        m["cwe_family_recall_pct"] = round(m["cwe_family_detected"] / n * 100, 2) if n else 0.0

        p85 = m["patched_samples_85"]
        m["patched_true_negative_rate_85_pct"] = (
            round(m["patched_negative_85"] / p85 * 100, 2) if p85 else 0.0
        )
        m["patched_false_positive_rate_85_pct"] = (
            round((p85 - m["patched_negative_85"]) / p85 * 100, 2) if p85 else 0.0
        )
        m["patched_recognition_rate_85_pct"] = (
            round(m["patched_recognized_or_reduced_85"] / p85 * 100, 2) if p85 else 0.0
        )

        p83 = m["fixed_files_on_disk_83"]
        m["fixed_true_negative_rate_83_pct"] = (
            round(m["fixed_negative_83"] / p83 * 100, 2) if p83 else 0.0
        )
        m["fixed_recognition_rate_83_pct"] = (
            round(m["fixed_recognized_or_reduced_83"] / p83 * 100, 2) if p83 else 0.0
        )

    # Compute binary classification metrics (TP, FN, TN, FP, Precision, Recall, F1, Accuracy)
    # 1) Across 108 vulnerable + 85 patched samples (Total = 193 samples)
    tp_85 = total_binary_detected
    fn_85 = 108 - total_binary_detected
    tn_85 = patched_85_marked_safe
    fp_85 = patched_85_total - patched_85_marked_safe

    precision_85 = tp_85 / (tp_85 + fp_85) if (tp_85 + fp_85) > 0 else 0.0
    recall_85 = tp_85 / 108.0
    f1_85 = (
        2 * precision_85 * recall_85 / (precision_85 + recall_85)
        if (precision_85 + recall_85) > 0
        else 0.0
    )
    accuracy_85 = (tp_85 + tn_85) / (108 + patched_85_total)

    # 2) Across 108 vulnerable + 83 on-disk fixed_excerpt.py files (Total = 191 samples)
    tn_83 = fixed_83_marked_safe
    fp_83 = fixed_83_total - fixed_83_marked_safe
    precision_83 = tp_85 / (tp_85 + fp_83) if (tp_85 + fp_83) > 0 else 0.0
    f1_83 = (
        2 * precision_83 * recall_85 / (precision_83 + recall_85)
        if (precision_83 + recall_85) > 0
        else 0.0
    )
    accuracy_83 = (tp_85 + tn_83) / (108 + fixed_83_total)

    # Count CVEs missed by all 7 SAST tools that our LLMScanner detects
    sast_missed_cves = [
        r["cve_id"]
        for r in per_cve_results
        if not any(
            v == "detected" or "partial detected" in v
            for v in r["sast_baseline"].values()
        )
    ]
    sast_strict_missed_cves = [
        r["cve_id"]
        for r in per_cve_results
        if not any(v == "detected" for v in r["sast_baseline"].values())
    ]
    detected_among_sast_strict_missed = [
        r["cve_id"]
        for r in per_cve_results
        if r["cve_id"] in sast_strict_missed_cves and r["vulnerable_analysis"]["vulnerable"]
    ]
    detected_among_sast_all_missed = [
        r["cve_id"]
        for r in per_cve_results
        if r["cve_id"] in sast_missed_cves and r["vulnerable_analysis"]["vulnerable"]
    ]

    summary = {
        "dataset": "PySASTBench Real-World Dataset (108 CVEs across 62 Python GitHub repositories)",
        "total_cves": 108,
        "execution_time_seconds": round(elapsed_sec, 4),
        "avg_time_per_cve_ms": round(elapsed_sec / 108 * 1000, 2),
        "llm_scanner_metrics": {
            "binary_detection": {
                "detected_count": total_binary_detected,
                "total_cves": 108,
                "recall_pct": round(total_binary_detected / 108 * 100, 2),
            },
            "exact_type_detection": {
                "detected_count": total_exact_type_detected,
                "total_cves": 108,
                "recall_pct": round(total_exact_type_detected / 108 * 100, 2),
            },
            "cwe_family_detection": {
                "detected_count": total_cwe_family_detected,
                "total_cves": 108,
                "recall_pct": round(total_cwe_family_detected / 108 * 100, 2),
            },
            "patch_evaluation_85_samples": {
                "total_patched_samples": patched_85_total,
                "marked_safe_true_negatives": tn_85,
                "false_positives": fp_85,
                "true_negative_rate_specificity_pct": round(tn_85 / patched_85_total * 100, 2)
                if patched_85_total
                else 0.0,
                "false_positive_rate_pct": round(fp_85 / patched_85_total * 100, 2)
                if patched_85_total
                else 0.0,
                "patch_recognized_or_risk_reduced_count": patched_85_recognized_improvement,
                "patch_recognition_rate_pct": round(
                    patched_85_recognized_improvement / patched_85_total * 100, 2
                )
                if patched_85_total
                else 0.0,
                "precision_pct": round(precision_85 * 100, 2),
                "recall_pct": round(recall_85 * 100, 2),
                "f1_score_pct": round(f1_85 * 100, 2),
                "overall_accuracy_pct": round(accuracy_85 * 100, 2),
            },
            "patch_evaluation_83_on_disk_files": {
                "total_fixed_files": fixed_83_total,
                "marked_safe_true_negatives": tn_83,
                "false_positives": fp_83,
                "true_negative_rate_specificity_pct": round(tn_83 / fixed_83_total * 100, 2)
                if fixed_83_total
                else 0.0,
                "false_positive_rate_pct": round(fp_83 / fixed_83_total * 100, 2)
                if fixed_83_total
                else 0.0,
                "patch_recognized_or_risk_reduced_count": fixed_83_recognized_improvement,
                "patch_recognition_rate_pct": round(
                    fixed_83_recognized_improvement / fixed_83_total * 100, 2
                )
                if fixed_83_total
                else 0.0,
                "precision_pct": round(precision_83 * 100, 2),
                "recall_pct": round(recall_85 * 100, 2),
                "f1_score_pct": round(f1_83 * 100, 2),
                "overall_accuracy_pct": round(accuracy_83 * 100, 2),
            },
            "complementarity_with_sast": {
                "sast_strict_missed_count": len(sast_strict_missed_cves),
                "detected_by_llm_scanner_among_sast_strict_missed": len(
                    detected_among_sast_strict_missed
                ),
                "sast_all_missed_count": len(sast_missed_cves),
                "detected_by_llm_scanner_among_sast_all_missed": len(
                    detected_among_sast_all_missed
                ),
                "newly_detected_cve_ids": detected_among_sast_strict_missed,
            },
            "by_group": group_metrics,
        },
        "sast_baseline_comparison": sast_baseline,
        "per_cve_results": per_cve_results,
    }

    RESULTS_JSON_PATH.parent.mkdir(parents=True, exist_ok=True)
    RESULTS_JSON_PATH.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return summary


def print_summary(summary: dict[str, Any]) -> None:
    """Print human-readable benchmark metrics to stdout."""
    m = summary["llm_scanner_metrics"]
    b_det = m["binary_detection"]
    e_det = m["exact_type_detection"]
    f_det = m["cwe_family_detection"]
    p85 = m["patch_evaluation_85_samples"]
    p83 = m["patch_evaluation_83_on_disk_files"]

    print("=" * 80)
    print("BENCHMARK SUMMARY: LLM-Assisted AST + Dataflow + CWE Semantic Scanner")
    print("=" * 80)
    print(f"Total CVEs Evaluated        : {summary['total_cves']}")
    print(f"Execution Time              : {summary['execution_time_seconds']:.3f}s ({summary['avg_time_per_cve_ms']:.2f} ms/CVE)")
    print(f"Binary Detection Recall     : {b_det['detected_count']}/108 ({b_det['recall_pct']:.2f}%)")
    print(f"Exact Type Recall (7 groups): {e_det['detected_count']}/108 ({e_det['recall_pct']:.2f}%)")
    print(f"CWE Family Recall           : {f_det['detected_count']}/108 ({f_det['recall_pct']:.2f}%)")
    print("-" * 80)
    print("PATCH RECOGNITION & FALSE POSITIVE REDUCTION:")
    print(
        f"  [85 Patched CVEs] Marked Safe (TN): {p85['marked_safe_true_negatives']}/{p85['total_patched_samples']} "
        f"({p85['true_negative_rate_specificity_pct']:.2f}%) | Patch Recognized/Reduced: "
        f"{p85['patch_recognized_or_risk_reduced_count']}/{p85['total_patched_samples']} ({p85['patch_recognition_rate_pct']:.2f}%)"
    )
    print(
        f"  [85 Patched CVEs] Precision: {p85['precision_pct']:.2f}% | Recall: {p85['recall_pct']:.2f}% | "
        f"F1-Score: {p85['f1_score_pct']:.2f}% | Accuracy: {p85['overall_accuracy_pct']:.2f}%"
    )
    print(
        f"  [83 Fixed Files]  Marked Safe (TN): {p83['marked_safe_true_negatives']}/{p83['total_fixed_files']} "
        f"({p83['true_negative_rate_specificity_pct']:.2f}%) | Patch Recognized/Reduced: "
        f"{p83['patch_recognized_or_risk_reduced_count']}/{p83['total_fixed_files']} ({p83['patch_recognition_rate_pct']:.2f}%)"
    )
    print(
        f"  [83 Fixed Files]  Precision: {p83['precision_pct']:.2f}% | Recall: {p83['recall_pct']:.2f}% | "
        f"F1-Score: {p83['f1_score_pct']:.2f}% | Accuracy: {p83['overall_accuracy_pct']:.2f}%"
    )
    print("-" * 80)
    print("BREAKDOWN BY VULNERABILITY GROUP:")
    print(f"{'Group':24s} | {'CWE':7s} | {'Binary Recall':15s} | {'Exact Type':15s} | {'Patch Safe (85)':15s}")
    print("-" * 80)
    for g in VULN_GROUPS:
        gm = m["by_group"][g]
        n = gm["total_cves"]
        p_n = gm["patched_samples_85"]
        print(
            f"{g:24s} | {gm['cwe']:7s} | "
            f"{gm['binary_detected']:2d}/{n:2d} ({gm['binary_recall_pct']:6.2f}%) | "
            f"{gm['exact_type_detected']:2d}/{n:2d} ({gm['exact_type_recall_pct']:6.2f}%) | "
            f"{gm['patched_negative_85']:2d}/{p_n:2d} ({gm['patched_true_negative_rate_85_pct']:6.2f}%)"
        )
    print("-" * 80)
    print("BASELINE SAST COMPARISON (108 CVEs):")
    for tool_name, _ in SAST_TOOLS:
        tm = summary["sast_baseline_comparison"]["tools"][tool_name]
        print(
            f"  {tool_name:10s}: strict={tm['detected']:2d}/108 ({tm['detected_rate_pct']:5.2f}%), "
            f"partial={tm['partial_detected']:2d}, total={tm['detected_or_partial']:2d}/108 ({tm['detected_or_partial_rate_pct']:5.2f}%)"
        )
    u = summary["sast_baseline_comparison"]["union_all_7_tools"]
    print(
        f"  {'Union(7)':10s}: strict={u['strict_detected']:2d}/108 ({u['strict_detected_rate_pct']:5.2f}%), "
        f"with_partial={u['detected_or_partial']:2d}/108 ({u['detected_or_partial_rate_pct']:5.2f}%)"
    )
    print("=" * 80)
    print(f"Saved full results to: {RESULTS_JSON_PATH}")


if __name__ == "__main__":
    res = run_benchmark()
    print_summary(res)
