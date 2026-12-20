# data/

Dữ liệu gốc của dự án. Các đường dẫn được ghi trong `phân loại/**/provenance.json`,
`phân loại/._dieu_phoi/*.json` và `outputs/pdf/*manifest.json` (ví dụ `dataset_full/RealworldDataset/...`,
`cve_records/...`, `cwe_records/...`) đều **tính tương đối từ thư mục `data/` này**.

- `RealworldDataset.zip` — bản gốc Zenodo 17936545, MD5 trong `RealworldDataset.zip.md5`
  (tải lại bằng `scripts/download_pysastbench.sh`).
- `dataset_full/RealworldDataset/` — 108 CVE, mỗi CVE gồm zip con + snapshot vul/fix đã giải nén.
