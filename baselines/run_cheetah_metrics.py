#!/usr/bin/env python3
"""ICSE 2026 Cheetah-style syntactic code-metrics baseline on PySASTBench.

Extracts 23 Python AST / lexical equivalents of the 23 syntactic code metrics
(S1-S5, C1-C12, M1-M3, T1-T3) from Weissberg et al. (ICSE 2026,
"LLM-based Vulnerability Discovery through the Lens of Code Metrics") across all
108 vulnerable excerpts and 83 fixed excerpts in `phân loại/`, then evaluates
5-fold CVE-grouped stratified cross-validation with LogisticRegression,
RandomForestClassifier, HistGradientBoostingClassifier, and
GradientBoostingClassifier.
"""

from __future__ import annotations

import ast
import csv
import io
import json
import re
import textwrap
import tokenize
import warnings
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
from sklearn.ensemble import (
    GradientBoostingClassifier,
    HistGradientBoostingClassifier,
    RandomForestClassifier,
)
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

warnings.filterwarnings("ignore", category=SyntaxWarning)

ROOT_DIR = Path(__file__).resolve().parent.parent
DATASET_DIR = ROOT_DIR / "phân loại"
CSV_PATH = ROOT_DIR / "data/PySASTBench_RealworldDataset.csv"
OUTPUT_PATH = Path(__file__).resolve().parent / "results_cheetah_metrics.json"

METRIC_NAMES = [
    # Size / Scale (S1-S5)
    "S1_loc",
    "S2_sloc",
    "S3_char_count",
    "S4_token_count",
    "S5_ast_node_count",
    # Complexity / Control-flow (C1-C12)
    "C1_cyclomatic_complexity",
    "C2_max_nesting_depth",
    "C3_if_count",
    "C4_loop_count",
    "C5_try_except_count",
    "C6_return_raise_count",
    "C7_bool_op_count",
    "C8_compare_op_count",
    "C9_func_def_count",
    "C10_call_count",
    "C11_comprehension_count",
    "C12_with_assert_count",
    # Memory / Variable / Data-flow (M1-M3)
    "M1_param_count",
    "M2_local_var_count",
    "M3_assign_augassign_count",
    # Type / String / Operation (T1-T3)
    "T1_string_fstring_ops",
    "T2_subscript_attr_count",
    "T3_binop_unaryop_count",
]

NESTING_NODES = (
    ast.If,
    ast.For,
    ast.AsyncFor,
    ast.While,
    ast.With,
    ast.AsyncWith,
    ast.Try,
    ast.ExceptHandler,
)
if hasattr(ast, "Match"):
    NESTING_NODES = NESTING_NODES + (ast.Match,)
if hasattr(ast, "TryStar"):
    NESTING_NODES = NESTING_NODES + (ast.TryStar,)

STRING_METHODS = frozenset({
    "format",
    "join",
    "replace",
    "split",
    "rsplit",
    "strip",
    "lstrip",
    "rstrip",
    "encode",
    "decode",
    "startswith",
    "endswith",
    "lower",
    "upper",
})

IGNORED_TOKENS = frozenset({
    tokenize.NL,
    tokenize.NEWLINE,
    tokenize.INDENT,
    tokenize.DEDENT,
    tokenize.COMMENT,
    tokenize.ENCODING,
    tokenize.ENDMARKER,
})


@dataclass(frozen=True)
class ExcerptSample:
    cve_id: str
    category: str
    label: int  # 1 = vulnerable, 0 = fixed
    path: Path


def _max_nesting_depth(node: ast.AST, current_depth: int = 0) -> int:
    next_depth = current_depth + 1 if isinstance(node, NESTING_NODES) else current_depth
    max_d = next_depth
    for child in ast.iter_child_nodes(node):
        child_d = _max_nesting_depth(child, next_depth)
        if child_d > max_d:
            max_d = child_d
    return max_d


def _count_tokens_and_sloc(code: str) -> tuple[int, int]:
    token_count = 0
    code_lines: set[int] = set()
    try:
        tok_gen = tokenize.generate_tokens(io.StringIO(code).readline)
        for tok in tok_gen:
            if tok.type not in IGNORED_TOKENS:
                token_count += 1
                code_lines.add(tok.start[0])
    except tokenize.TokenError:
        # Fallback if excerpt has an unclosed string/bracket at EOF
        lines = [ln for ln in code.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        code_lines = set(range(1, len(lines) + 1))
        token_count = sum(len(ln.split()) for ln in lines)
    return token_count, len(code_lines)


def _parse_python_ast(code: str) -> ast.AST:
    try:
        return ast.parse(code)
    except SyntaxError:
        # Handle legacy Python 2 syntax (e.g. `except Exception, e:`)
        py3_code = re.sub(
            r"^(\s*except\s+[^:\n]+?)\s*,\s*([A-Za-z_]\w*)\s*:",
            r"\1 as \2:",
            code,
            flags=re.MULTILINE,
        )
        return ast.parse(py3_code)


def extract_23_metrics(raw_code: str) -> dict[str, float]:
    """Extract Python AST & lexical equivalents of Cheetah's 23 syntactic metrics."""
    code = textwrap.dedent(raw_code)
    lines = [ln for ln in code.splitlines() if ln.strip()]
    loc = len(lines)
    char_count = len(code)
    token_count, sloc = _count_tokens_and_sloc(code)

    tree = _parse_python_ast(code)

    ast_node_count = 0
    if_count = 0
    loop_count = 0
    try_except_count = 0
    return_raise_count = 0
    bool_op_count = 0
    compare_op_count = 0
    func_def_count = 0
    call_count = 0
    comprehension_count = 0
    with_assert_count = 0
    param_count = 0
    local_vars: set[str] = set()
    assign_count = 0
    string_ops = 0
    subscript_attr_count = 0
    binop_unaryop_count = 0
    cyclomatic = 1

    for node in ast.walk(tree):
        ast_node_count += 1

        if isinstance(node, ast.If):
            if_count += 1
            cyclomatic += 1
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
            loop_count += 1
            cyclomatic += 1
        elif isinstance(node, (ast.Try, ast.ExceptHandler)) or (
            hasattr(ast, "TryStar") and isinstance(node, ast.TryStar)
        ):
            try_except_count += 1
            if isinstance(node, ast.ExceptHandler):
                cyclomatic += 1
        elif isinstance(node, (ast.Return, ast.Raise, ast.Yield, ast.YieldFrom)):
            return_raise_count += 1
        elif isinstance(node, ast.BoolOp):
            edges = max(1, len(node.values) - 1)
            bool_op_count += edges
            cyclomatic += edges
        elif isinstance(node, ast.UnaryOp):
            binop_unaryop_count += 1
            if isinstance(node.op, ast.Not):
                bool_op_count += 1
        elif isinstance(node, ast.Compare):
            compare_op_count += len(node.ops)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            func_def_count += 1
            args = node.args
            all_args = (
                list(args.posonlyargs)
                + list(args.args)
                + list(args.kwonlyargs)
                + ([args.vararg] if args.vararg else [])
                + ([args.kwarg] if args.kwarg else [])
            )
            param_count += len(all_args)
            for a in all_args:
                local_vars.add(a.arg)
        elif isinstance(node, ast.Lambda):
            func_def_count += 1
            args = node.args
            all_args = (
                list(args.posonlyargs)
                + list(args.args)
                + list(args.kwonlyargs)
                + ([args.vararg] if args.vararg else [])
                + ([args.kwarg] if args.kwarg else [])
            )
            param_count += len(all_args)
            for a in all_args:
                local_vars.add(a.arg)
        elif isinstance(node, ast.Call):
            call_count += 1
            if isinstance(node.func, ast.Attribute) and node.func.attr in STRING_METHODS:
                string_ops += 1
        elif isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            comprehension_count += 1
            cyclomatic += len(node.generators)
        elif isinstance(node, (ast.With, ast.AsyncWith, ast.Assert)):
            with_assert_count += 1
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            local_vars.add(node.id)
        elif isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign, ast.NamedExpr)):
            assign_count += 1
        elif isinstance(node, (ast.JoinedStr, ast.FormattedValue)):
            string_ops += 1
        elif isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
            string_ops += 1
        elif isinstance(node, (ast.Subscript, ast.Attribute)):
            subscript_attr_count += 1
        elif isinstance(node, ast.BinOp):
            binop_unaryop_count += 1
            if isinstance(node.op, (ast.Add, ast.Mod)) and (
                isinstance(node.left, (ast.Constant, ast.JoinedStr))
                and isinstance(getattr(node.left, "value", ""), str)
            ):
                string_ops += 1

    max_nesting = _max_nesting_depth(tree)

    return {
        "S1_loc": float(loc),
        "S2_sloc": float(sloc),
        "S3_char_count": float(char_count),
        "S4_token_count": float(token_count),
        "S5_ast_node_count": float(ast_node_count),
        "C1_cyclomatic_complexity": float(cyclomatic),
        "C2_max_nesting_depth": float(max_nesting),
        "C3_if_count": float(if_count),
        "C4_loop_count": float(loop_count),
        "C5_try_except_count": float(try_except_count),
        "C6_return_raise_count": float(return_raise_count),
        "C7_bool_op_count": float(bool_op_count),
        "C8_compare_op_count": float(compare_op_count),
        "C9_func_def_count": float(func_def_count),
        "C10_call_count": float(call_count),
        "C11_comprehension_count": float(comprehension_count),
        "C12_with_assert_count": float(with_assert_count),
        "M1_param_count": float(param_count),
        "M2_local_var_count": float(len(local_vars)),
        "M3_assign_augassign_count": float(assign_count),
        "T1_string_fstring_ops": float(string_ops),
        "T2_subscript_attr_count": float(subscript_attr_count),
        "T3_binop_unaryop_count": float(binop_unaryop_count),
    }


def load_dataset() -> tuple[list[ExcerptSample], dict[str, dict[str, str]]]:
    """Load all 108 vulnerable and 83 fixed excerpts, plus CSV metadata."""
    csv_meta: dict[str, dict[str, str]] = {}
    with open(CSV_PATH, encoding="utf-8") as f:
        for row in csv.DictReader(f):
            cve_url = row.get("CVE", "")
            cve_id = cve_url.split("name=")[-1].strip() if "name=" in cve_url else cve_url.strip()
            csv_meta[cve_id] = row

    samples: list[ExcerptSample] = []
    for p in sorted(DATASET_DIR.rglob("vulnerable_excerpt.py")):
        cve_id = p.parent.parent.name
        category = p.parent.parent.parent.name
        samples.append(ExcerptSample(cve_id=cve_id, category=category, label=1, path=p))

    for p in sorted(DATASET_DIR.rglob("fixed_excerpt.py")):
        cve_id = p.parent.parent.name
        category = p.parent.parent.parent.name
        samples.append(ExcerptSample(cve_id=cve_id, category=category, label=0, path=p))

    return samples, csv_meta


def compute_metrics(y_true: np.ndarray, y_prob: np.ndarray, y_pred: np.ndarray) -> dict[str, float]:
    return {
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "f1_score": float(f1_score(y_true, y_pred, zero_division=0)),
        "roc_auc": float(roc_auc_score(y_true, y_prob)),
        "accuracy": float(accuracy_score(y_true, y_pred)),
    }


def compute_pairwise_metrics(
    samples: list[ExcerptSample], oof_prob: np.ndarray, oof_pred: np.ndarray
) -> dict[str, Any]:
    """Compute pairwise accuracy on matched (vulnerable, fixed) CVE pairs."""
    by_cve: dict[str, dict[int, tuple[float, int]]] = {}
    for sample, prob, pred in zip(samples, oof_prob, oof_pred):
        by_cve.setdefault(sample.cve_id, {})[sample.label] = (float(prob), int(pred))

    matched_cves = sorted(cve for cve, pair in by_cve.items() if 0 in pair and 1 in pair)
    prob_correct = 0
    prob_ties = 0
    strict_correct = 0  # pred(vuln)==1 and pred(fixed)==0 (PrimeVul P-C)
    both_vuln = 0       # pred(vuln)==1 and pred(fixed)==1 (PrimeVul P-V)
    both_fixed = 0      # pred(vuln)==0 and pred(fixed)==0 (PrimeVul P-B)
    reversed_pred = 0   # pred(vuln)==0 and pred(fixed)==1 (PrimeVul P-R)

    for cve in matched_cves:
        p_vuln, pred_vuln = by_cve[cve][1]
        p_fix, pred_fix = by_cve[cve][0]
        if p_vuln > p_fix:
            prob_correct += 1
        elif p_vuln == p_fix:
            prob_ties += 1

        if pred_vuln == 1 and pred_fix == 0:
            strict_correct += 1
        elif pred_vuln == 1 and pred_fix == 1:
            both_vuln += 1
        elif pred_vuln == 0 and pred_fix == 0:
            both_fixed += 1
        else:
            reversed_pred += 1

    n_pairs = len(matched_cves)
    return {
        "n_matched_pairs": n_pairs,
        "pairwise_accuracy_prob": float(prob_correct / n_pairs) if n_pairs else 0.0,
        "pairwise_prob_ties": int(prob_ties),
        "pairwise_accuracy_strict": float(strict_correct / n_pairs) if n_pairs else 0.0,
        "pairwise_both_vuln_rate": float(both_vuln / n_pairs) if n_pairs else 0.0,
        "pairwise_both_fixed_rate": float(both_fixed / n_pairs) if n_pairs else 0.0,
        "pairwise_reversed_rate": float(reversed_pred / n_pairs) if n_pairs else 0.0,
    }


def build_models(random_state: int = 42) -> dict[str, Any]:
    return {
        "LogisticRegression": make_pipeline(
            StandardScaler(),
            LogisticRegression(max_iter=2000, random_state=random_state),
        ),
        "RandomForestClassifier": RandomForestClassifier(
            n_estimators=300, random_state=random_state, n_jobs=-1
        ),
        "HistGradientBoostingClassifier": HistGradientBoostingClassifier(
            max_iter=200, random_state=random_state
        ),
        "GradientBoostingClassifier": GradientBoostingClassifier(
            n_estimators=200, random_state=random_state
        ),
    }


def main() -> None:
    samples, csv_meta = load_dataset()
    n_vuln = sum(1 for s in samples if s.label == 1)
    n_fixed = sum(1 for s in samples if s.label == 0)

    feature_dicts = [extract_23_metrics(s.path.read_text(encoding="utf-8")) for s in samples]
    X = np.array([[fd[m] for m in METRIC_NAMES] for fd in feature_dicts], dtype=np.float64)
    y = np.array([s.label for s in samples], dtype=np.int64)
    groups = np.array([s.cve_id for s in samples])

    # Summary statistics of the 23 metrics across vulnerable vs fixed
    vuln_mask = y == 1
    fixed_mask = y == 0
    metric_summary = {}
    for idx, name in enumerate(METRIC_NAMES):
        v_vals = X[vuln_mask, idx]
        f_vals = X[fixed_mask, idx]
        metric_summary[name] = {
            "vuln_mean": float(np.mean(v_vals)),
            "vuln_std": float(np.std(v_vals)),
            "vuln_median": float(np.median(v_vals)),
            "fixed_mean": float(np.mean(f_vals)),
            "fixed_std": float(np.std(f_vals)),
            "fixed_median": float(np.median(f_vals)),
        }

    cv = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)
    splits = list(cv.split(X, y, groups))

    models = build_models(random_state=42)
    model_results: dict[str, Any] = {}

    for model_name, model in models.items():
        oof_prob = np.zeros(len(samples), dtype=np.float64)
        oof_pred = np.zeros(len(samples), dtype=np.int64)
        fold_metrics: list[dict[str, float]] = []

        for fold_idx, (train_idx, test_idx) in enumerate(splits):
            clf = build_models(random_state=42)[model_name]
            clf.fit(X[train_idx], y[train_idx])
            probs = clf.predict_proba(X[test_idx])[:, 1]
            preds = (probs >= 0.5).astype(np.int64)

            oof_prob[test_idx] = probs
            oof_pred[test_idx] = preds
            fm = compute_metrics(y[test_idx], probs, preds)
            fm["fold"] = fold_idx + 1
            fm["n_test"] = int(len(test_idx))
            fold_metrics.append(fm)

        overall = compute_metrics(y, oof_prob, oof_pred)
        pairwise = compute_pairwise_metrics(samples, oof_prob, oof_pred)

        mean_std = {}
        for k in ("recall", "precision", "f1_score", "roc_auc", "accuracy"):
            vals = [fm[k] for fm in fold_metrics]
            mean_std[k] = {"mean": float(np.mean(vals)), "std": float(np.std(vals))}

        model_results[model_name] = {
            "oof_metrics": overall,
            "cv_fold_mean_std": mean_std,
            "pairwise_metrics": pairwise,
            "fold_metrics": fold_metrics,
        }

    # Matched-pair delta analysis (fixed - vulnerable) on the 83 matched pairs
    by_cve_idx: dict[str, dict[int, int]] = {}
    for i, s in enumerate(samples):
        by_cve_idx.setdefault(s.cve_id, {})[s.label] = i
    matched_cves = sorted(c for c, d in by_cve_idx.items() if 0 in d and 1 in d)
    pair_identical_metrics = 0
    for c in matched_cves:
        if np.allclose(X[by_cve_idx[c][1]], X[by_cve_idx[c][0]]):
            pair_identical_metrics += 1

    output = {
        "paper": {
            "title": "LLM-based Vulnerability Discovery through the Lens of Code Metrics",
            "venue": "ICSE 2026",
            "authors": "Weissberg et al.",
            "repo": "mlsec-group/cheetah",
        },
        "dataset": {
            "total_samples": len(samples),
            "n_vulnerable": n_vuln,
            "n_fixed": n_fixed,
            "n_unique_cves": len({s.cve_id for s in samples}),
            "n_matched_pairs": len(matched_cves),
            "n_csv_rows": len(csv_meta),
            "n_pairs_with_identical_23_metrics": pair_identical_metrics,
        },
        "cv_config": {
            "method": "StratifiedGroupKFold",
            "n_splits": 5,
            "group_by": "cve_id",
            "shuffle": True,
            "random_state": 42,
        },
        "metrics_extracted": METRIC_NAMES,
        "metric_summary": metric_summary,
        "models": model_results,
    }

    OUTPUT_PATH.write_text(json.dumps(output, indent=2), encoding="utf-8")
    print(f"Saved results to {OUTPUT_PATH}")
    print(f"Dataset: {n_vuln} vulnerable, {n_fixed} fixed ({len(matched_cves)} matched pairs)")
    print(f"Pairs with identical 23-metric vector: {pair_identical_metrics}/{len(matched_cves)}")
    for name, res in model_results.items():
        oof = res["oof_metrics"]
        pw = res["pairwise_metrics"]
        print(
            f"[{name}] Acc={oof['accuracy']:.4f} Prec={oof['precision']:.4f} "
            f"Rec={oof['recall']:.4f} F1={oof['f1_score']:.4f} AUC={oof['roc_auc']:.4f} "
            f"| PairwiseProb={pw['pairwise_accuracy_prob']:.4f} "
            f"PairwiseStrict={pw['pairwise_accuracy_strict']:.4f}"
        )


if __name__ == "__main__":
    main()
