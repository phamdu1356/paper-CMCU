#!/bin/bash
# CVEFixes giao thức tác giả, 100 epoch, fp32; lỗi thì chạy tiếp từ last.pt (tối đa 3 lần). Tên driver2.sh để keeper nhận ra.
cd /content; L=/content/dvq.log; O=out/author_cvefixes; export PYTORCH_ALLOC_CONF=expandable_segments:True TOKENIZERS_PARALLELISM=false
DL=$(date -u -d "2026-12-22 22:50:00" +%s)
for t in 1 2 3; do
  R=""; [ -s $O/last.pt ] && R="--resume $O/last.pt"
  echo "START try$t $(date +%T) $R" >> $L
  python3 -u run_detectvul.py --dataset cvefixes --protocol author --test_each_epoch --fp32 --epochs 100 --deadline $DL $R --out $O > out/log_dva_cvefixes_try$t.txt 2>&1; rc=$?
  echo "END try$t rc=$rc $(date +%T)" >> $L; [ $rc = 0 ] && break
done
[ $rc = 0 ] && echo DVQ_OK >> $L || echo DVQ_FAILED >> $L
sleep 7200   # chờ quyết định về Vudenc / tải kết quả
