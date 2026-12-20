#!/usr/bin/env bash
# Chạy một script Python dài trên phiên Colab (Colab CLI) ở chế độ nền, theo dõi log và tải kết quả.
#   ./colab_job.sh start  <session> <local_script.py> <log_name> [args...]   # upload + chạy nohup trên VM
#   ./colab_job.sh tail   <session> <log_name> [n_chars]                      # xem đuôi log
#   ./colab_job.sh fetch  <session> <remote_file> <local_file>                # tải file kết quả về
# Ví dụ:
#   colab new -s dv --gpu A100
#   ./colab_job.sh start dv DetectVul/run_detectvul.py cvefixes --dataset cvefixes --epochs 20 --out /content/out
#   ./colab_job.sh tail dv cvefixes
#   ./colab_job.sh fetch dv /content/out/results_cvefixes.json DetectVul/results/results_cvefixes.json
#   colab stop -s dv
set -euo pipefail
cmd=$1; s=$2; shift 2
case "$cmd" in
  start)
    script=$1; log=$2; shift 2
    colab upload -s "$s" "$script" "/content/$(basename "$script")"
    args=$(printf ' %q' "$@")
    colab exec -s "$s" <<EOF
import subprocess, os
os.makedirs('/content/out', exist_ok=True)
subprocess.Popen("cd /content && nohup python -u /content/$(basename "$script")$args > /content/out/log_$log.txt 2>&1 &", shell=True)
print("started $log")
EOF
    ;;
  tail)
    log=$1; n=${2:-2500}
    colab exec -s "$s" <<EOF
import os
p='/content/out/log_$log.txt'
print(open(p, errors='ignore').read()[-$n:] if os.path.exists(p) else 'no log yet')
EOF
    ;;
  fetch)
    colab download -s "$s" "$1" "$2" ;;
  *) echo "unknown command $cmd"; exit 1 ;;
esac
