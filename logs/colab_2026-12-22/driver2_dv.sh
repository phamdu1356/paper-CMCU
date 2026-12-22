#!/bin/bash
# Thay phần còn lại của driver2.sh: DetectVul đúng cấu hình code gốc (giao thức tác giả, 100 epoch, fp32).
# driver2.sh (PID $1) đã bị SIGSTOP; đợi run_detectvul vudenc (PID $2) xong rồi kill driver2 và chạy tiếp.
cd /content; L=/content/driver.log; N=/content/pycve2026.json
DEADLINE=$(date -d "2026-12-22 23:37:51 UTC" +%s)   # VM bật 21/12 23:37:51 UTC, Colab giới hạn 24 giờ
left(){ python3 -c "import time;print(round(($DEADLINE-time.time())/3600-$1,2))"; }
while kill -0 $2 2>/dev/null; do sleep 30; done
kill -9 $1
[ -s out/results_vudenc.json ] && rc=0 || rc=1
echo "END dv_vudenc rc=$rc $(date +%T)" >> $L
run(){ n=$1; shift; echo "START $n $(date +%T)" >> $L; python -u "$@" > out/log_$n.txt 2>&1; echo "END $n rc=$? $(date +%T)" >> $L; }
run dvnew_vudenc scan.py out/detectvul_vudenc_best.pt $N out/pycve2026_pred_detectvul_vudenc.json
run dva_cvefixes run_detectvul.py --dataset cvefixes --protocol author --test_each_epoch --fp32 --epochs 100 --max_hours $(left 3) --out out/author_cvefixes
# Vudenc 100 epoch không vừa 1 VM: chạy tới sát hạn, lưu out/author_vudenc/last.pt để chạy tiếp (--resume) trên VM sau
run dva_vudenc run_detectvul.py --dataset vudenc --protocol author --test_each_epoch --fp32 --epochs 100 --max_hours $(left 1.5) --out out/author_vudenc
tar czf out/author_runs.tgz --exclude='*.pt' -C out author_cvefixes author_vudenc log_dva_cvefixes.txt log_dva_vudenc.txt
echo "DVA_FINISHED $(date +%T)" >> $L
echo ALL_FINISHED >> $L
