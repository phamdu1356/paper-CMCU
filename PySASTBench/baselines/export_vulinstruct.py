#!/usr/bin/env python3
"""Export PySASTBench (108 CVEs, 83 paired vulnerable/fixed excerpts) to VulInstruct JSONL.GZ format."""

import argparse
import csv
import difflib
import gzip
import hashlib
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CSV = ROOT / "data/PySASTBench_RealworldDataset.csv"
DEFAULT_DATASET_DIR = ROOT / "phân loại"
DEFAULT_CVE_DIR = ROOT / "data/cve_records"
DEFAULT_OUTPUT = Path(__file__).resolve().parent / "pysastbench_vulinstruct.jsonl.gz"

CVE_RE = re.compile(r"CVE-\d+-\d+")
COMMIT_RE = re.compile(r"github\.com/[^/]+/[^/]+/commit/([0-9a-fA-F]{7,40})")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def code_key(code: str) -> str:
    return sha256_bytes("".join(code.split()).encode("utf-8"))


def pair_identity(repository: str, commit: str, filenames: list[str], before: str, after: str) -> str:
    payload = json.dumps(
        [repository, commit, filenames, code_key(before), code_key(after)],
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return sha256_bytes(payload)[:24]


def normalize_timestamp(value: str) -> str:
    dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


def extract_repo(project_url: str) -> str:
    m = re.search(r"github\.com/([^/]+/[^/]+)", project_url.strip())
    if m:
        return m.group(1).removesuffix(".git").rstrip("/")
    return project_url.strip()


def extract_filename(vul_position: str, cve_id: str) -> str:
    first = vul_position.split(";")[0].strip()
    if ":" in first:
        fname = first.split(":", 1)[0].strip()
        if fname:
            return fname
    if first:
        return first
    return f"{cve_id}.py"


def load_cve_metadata(cve_dir: Path, cve_id: str) -> dict[str, str]:
    path = cve_dir / f"{cve_id}.json"
    if not path.exists():
        return {"published": "", "description": f"Vulnerability {cve_id}", "title": "", "commit_hash": ""}
    data = json.loads(path.read_text(encoding="utf-8"))
    meta = data.get("cveMetadata", {})
    cna = data.get("containers", {}).get("cna", {})
    published_raw = meta.get("datePublished", "")
    published = normalize_timestamp(published_raw) if published_raw else ""

    descriptions = cna.get("descriptions", [])
    en_descs = [d.get("value", "").strip() for d in descriptions if d.get("lang", "en").startswith("en") and d.get("value")]
    desc = "\n".join(en_descs) if en_descs else (descriptions[0].get("value", "").strip() if descriptions else f"Vulnerability {cve_id}")

    title = (cna.get("title") or "").strip()
    commit_hash = ""
    for ref in cna.get("references", []):
        url = ref.get("url", "")
        m = COMMIT_RE.search(url)
        if m:
            commit_hash = m.group(1)
            break

    return {
        "published": published,
        "description": desc,
        "title": title,
        "commit_hash": commit_hash,
    }


def export_dataset(
    csv_path: Path = DEFAULT_CSV,
    dataset_dir: Path = DEFAULT_DATASET_DIR,
    cve_dir: Path = DEFAULT_CVE_DIR,
    output_path: Path = DEFAULT_OUTPUT,
) -> dict[str, Any]:
    with csv_path.open("r", encoding="utf-8", newline="") as f:
        csv_rows = list(csv.DictReader(f))

    records: list[dict[str, Any]] = []
    unpaired_cves: list[str] = []
    paired_cves: list[str] = []
    type_counts: Counter[str] = Counter()
    seen_pairs: set[str] = set()

    for idx, row in enumerate(csv_rows, start=1):
        m = CVE_RE.search(row["CVE"])
        if not m:
            raise ValueError(f"Row {idx} has invalid CVE field: {row['CVE']}")
        cve_id = m.group(0)
        vuln_type = row["Type"].strip()
        cwe_type = row["CWE Type"].strip()
        repository = extract_repo(row["project"])
        filename = extract_filename(row["vul position"], cve_id)

        cve_matches = list(dataset_dir.glob(f"*/{cve_id}"))
        if len(cve_matches) != 1:
            raise FileNotFoundError(f"Expected 1 directory for {cve_id} under {dataset_dir}, found {len(cve_matches)}")
        cve_folder = cve_matches[0]

        vuln_file = cve_folder / "chua_sua" / "vulnerable_excerpt.py"
        fixed_file = cve_folder / "da_sua" / "fixed_excerpt.py"
        if not vuln_file.exists():
            raise FileNotFoundError(f"Missing vulnerable excerpt: {vuln_file}")

        if not fixed_file.exists():
            unpaired_cves.append(cve_id)
            continue

        before_code = vuln_file.read_text(encoding="utf-8", errors="replace")
        after_code = fixed_file.read_text(encoding="utf-8", errors="replace")
        if not before_code.strip() or not after_code.strip():
            raise ValueError(f"Empty excerpt for {cve_id}")

        cve_meta = load_cve_metadata(cve_dir, cve_id)
        commit_hash = cve_meta["commit_hash"] or cve_id
        pid = pair_identity(repository, commit_hash, [filename, filename], before_code, after_code)
        if pid in seen_pairs:
            pid = sha256_bytes(f"{pid}:{cve_id}:{idx}".encode("utf-8"))[:24]
        seen_pairs.add(pid)

        patch = "\n".join(
            difflib.unified_diff(
                before_code.splitlines(),
                after_code.splitlines(),
                fromfile=f"a/{filename}",
                tofile=f"b/{filename}",
                lineterm="",
            )
        )
        if not patch.strip():
            raise ValueError(f"Empty unified diff for paired CVE {cve_id}")

        commit_message = cve_meta["title"] or f"Fix {cve_id} (CWE-{cwe_type}, {vuln_type}) in {repository}"
        ground_truth = {
            "cve_description": cve_meta["description"],
            "commit_message": commit_message,
            "commit_hash": commit_hash,
            "filename": filename,
            "code_diff": patch,
        }

        for side, label, code in (("before", 1, before_code), ("after", 0, after_code)):
            records.append(
                {
                    "sample_id": f"pysastbench-{cve_id}-{pid}-{side}",
                    "pair_id": pid,
                    "source_idx": idx,
                    "cve_id": cve_id,
                    "cwe_type": cwe_type,
                    "vuln_type": vuln_type,
                    "code_type": side,
                    "true_label": label,
                    "repository": repository,
                    "commit_hash": commit_hash,
                    "filename": filename,
                    "published": cve_meta["published"],
                    "code": code,
                    "context": "",
                    "context_status": "unavailable",
                    "ground_truth_status": "source_pair",
                    "ground_truth": ground_truth,
                }
            )

        paired_cves.append(cve_id)
        type_counts[vuln_type] += 1

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(output_path, "wt", encoding="utf-8") as gz:
        for rec in records:
            gz.write(json.dumps(rec, ensure_ascii=False) + "\n")

    manifest = {
        "schema": "vulinstruct-benchmark-v1",
        "source_csv": str(csv_path.name),
        "total_csv_cves": len(csv_rows),
        "paired_cves": len(paired_cves),
        "unpaired_cves_count": len(unpaired_cves),
        "unpaired_cves": unpaired_cves,
        "samples": len(records),
        "pairs": len(seen_pairs),
        "unique_cves": len(set(paired_cves)),
        "labels": dict(Counter(str(r["true_label"]) for r in records)),
        "cwe_pair_breakdown": dict(type_counts),
        "benchmark_sha256": sha256_file(output_path),
        "notes": (
            "VulInstruct evaluate/preflight strictly requires complete before/after pairs. "
            "All 83 paired CVEs (166 samples) from PySASTBench are exported; the 25 CVEs without "
            "da_sua/fixed_excerpt.py are recorded in unpaired_cves."
        ),
    }

    manifest_path = Path(str(output_path) + ".manifest.json")
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description="Export PySASTBench dataset to VulInstruct JSONL.GZ format")
    parser.add_argument("--csv", type=Path, default=DEFAULT_CSV)
    parser.add_argument("--dataset-dir", type=Path, default=DEFAULT_DATASET_DIR)
    parser.add_argument("--cve-dir", type=Path, default=DEFAULT_CVE_DIR)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()

    manifest = export_dataset(args.csv, args.dataset_dir, args.cve_dir, args.output)
    print(json.dumps(manifest, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
