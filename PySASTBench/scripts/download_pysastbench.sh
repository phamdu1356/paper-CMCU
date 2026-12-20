#!/usr/bin/env bash
set -eu
cd /home/pham-du/code/scicentist/paper/data
expected=ee786a8cde647a5469a0894d4db67383
if [ -f RealworldDataset.zip ]; then
  printf '%s  %s\n' "$expected" RealworldDataset.zip | md5sum -c -
  exit 0
fi
curl --location --fail --retry 20 --retry-delay 10 --connect-timeout 60 --speed-limit 100 --speed-time 180 --continue-at - --output RealworldDataset.zip.part 'https://zenodo.org/records/17936545/files/RealworldDataset.zip?download=1'
printf '%s  %s\n' "$expected" RealworldDataset.zip.part | md5sum -c -
mv RealworldDataset.zip.part RealworldDataset.zip
printf 'Download complete; MD5 verified.\n'
