import concurrent.futures,urllib.request,time,pathlib,hashlib,os,json
ROOT=pathlib.Path('/home/pham-du/code/scicentist/paper/data'); os.chdir(ROOT)
URL='https://zenodo.org/records/17936545/files/RealworldDataset.zip?download=1'
SIZE=6164543788;CHUNK=32*1024*1024;EXPECTED='ee786a8cde647a5469a0894d4db67383'
parts=ROOT/'.pysastbench_chunks';parts.mkdir(exist_ok=True)
# Reuse only fully downloaded chunks from the earlier sequential transfer.
old=ROOT/'RealworldDataset.zip.part'
if old.exists():
 with old.open('rb') as src:
  for i in range(old.stat().st_size//CHUNK):
   dest=parts/f'{i:04d}.bin'
   if not dest.exists():dest.write_bytes(src.read(CHUNK))
   else:src.seek(CHUNK,1)
def fetch(i):
 start=i*CHUNK;end=min(SIZE,start+CHUNK)-1;n=end-start+1;dest=parts/f'{i:04d}.bin'
 if dest.exists() and dest.stat().st_size==n:return n
 for attempt in range(40):
  tmp=dest.with_suffix('.tmp')
  try:
   offset=tmp.stat().st_size if tmp.exists() else 0
   if offset==n:tmp.replace(dest);return n
   req=urllib.request.Request(URL,headers={'Range':f'bytes={start+offset}-{end}','User-Agent':'PySASTBench-research-download/1.0'})
   with urllib.request.urlopen(req,timeout=90) as response:
    if response.status!=206:raise ValueError('Range response required')
    cr=response.headers.get('Content-Range','')
    if not cr.startswith(f'bytes {start+offset}-'):raise ValueError('Unexpected range '+cr)
    with tmp.open('ab') as out:
     while data:=response.read(1024*256):out.write(data)
   if tmp.stat().st_size!=n:raise ValueError('Incomplete chunk')
   tmp.replace(dest);return n
  except Exception as e:
   print(f'retry chunk {i} attempt {attempt+1}: {e}',flush=True);time.sleep(min(60,3*(attempt+1)))
 raise RuntimeError(f'Failed chunk {i}')
total=(SIZE+CHUNK-1)//CHUNK;completed=0;t0=time.monotonic()
print(f'START {SIZE} bytes / {total} chunks / 32 connections',flush=True)
with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
 for n in pool.map(fetch,range(total)):
  completed+=n
  print(f'PROGRESS {completed}/{SIZE} ({completed/SIZE:.1%}) elapsed {time.monotonic()-t0:.0f}s',flush=True)
print('ASSEMBLING',flush=True)
h=hashlib.md5();outpath=ROOT/'RealworldDataset.zip.assembling'
with outpath.open('wb') as out:
 for i in range(total):
  with (parts/f'{i:04d}.bin').open('rb') as src:
   while b:=src.read(1024*1024):h.update(b);out.write(b)
assert outpath.stat().st_size==SIZE
assert h.hexdigest()==EXPECTED, h.hexdigest()
outpath.replace(ROOT/'RealworldDataset.zip')
(ROOT/'RealworldDataset.zip.md5').write_text(EXPECTED+'  RealworldDataset.zip\n')
print('COMPLETE MD5 VERIFIED '+EXPECTED,flush=True)
