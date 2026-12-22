#!/bin/bash
# CVEFixes giao thức tác giả, 6 lớp như trọng số công bố, 40 epoch, fp32; lỗi thì chạy tiếp từ last.pt.
cd /content; L=/content/dvq6.log; O=out/author_cvefixes_L6; export PYTORCH_ALLOC_CONF=expandable_segments:True TOKENIZERS_PARALLELISM=false
DL=$(date -u -d "2026-12-22 22:50:00" +%s)
for t in 1 2 3; do
  R=""; [ -s $O/last.pt ] && R="--resume $O/last.pt"
  echo "START try$t $(date +%T) $R" >> $L
  python3 -u run_detectvul.py --dataset cvefixes --protocol author --test_each_epoch --fp32 --layers 6 --epochs 40 --deadline $DL $R --out $O > out/log_dva_cvefixes_L6_try$t.txt 2>&1; rc=$?
  echo "END try$t rc=$rc $(date +%T)" >> $L; [ $rc = 0 ] && break
done
[ $rc = 0 ] && echo DVQ_OK >> $L || echo DVQ_FAILED >> $L
sleep 7200   # chờ quyết định về Vudenc / tải kết quả
