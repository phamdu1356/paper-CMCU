#!/usr/bin/env python3
"""Ablation: neutralise case-specific identifiers hard-coded in detector.py
(names that only exist in 1-2 of the 108 CVE snippets) and re-run the benchmark.
Gives a lower bound on generalisation of the rule-based detector."""
import sys, types, json
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

CASE_SPECIFIC = """_eval_no_call parseBool XComDecoder enable_xcom_pickling _allow_unpickle TransfoXLTokenizer TransfoXL
_check_ref_name_valid get_auth_signup_qcontext django_date_extract encodeArgument explain_query_prefix explain_options
_is_server_fn escape_like get_table_meta_data get_group_tables_by_db jinja_render prepare_env savelayout py_ver
LOCAL_DATA_DIRECTORY _ONNX_HUB_DIR PATH_NOTE_ATTACHMENTS execute_python_file TarSafe _get_artifact add_html
text_from_html file_move_safe validate_file_name allow_relative_path safe_jinja checkout_params repo_type
fts_table highlight_start model_with_data_zipped null_label language_format translator_format valid_option
web_auth_signup qcontext full_book_path template_file notFound NoResource open_async""".split()

src = (ROOT / "llm_scanner" / "detector.py").read_text()
for i, t in enumerate(CASE_SPECIFIC):
    src = src.replace(t, f"__NEUTRALISED_{i}__")
mod = types.ModuleType("llm_scanner.detector")
mod.__file__ = str(ROOT / "llm_scanner" / "detector_ablated.py")
sys.modules["llm_scanner.detector"] = mod
exec(compile(src, mod.__file__, "exec"), mod.__dict__)
sys.modules["llm_scanner.detector"] = mod

import llm_scanner.run_benchmark as rb
out = ROOT / "llm_scanner" / "benchmark_results_ablated.json"
rb.RESULTS_JSON_PATH = out
res = rb.run_benchmark()
out.write_text(json.dumps(res, ensure_ascii=False, indent=2))
rb.print_summary(res)
