import json,difflib,sys
R=json.load(open("work/candidates.json"));a,b=map(int,sys.argv[1:])
for i,r in enumerate(R[a:b],a):
    print(f"#{i} {r['cve']} [{r['group'][:9]}] {r['repo']}: {r['summary'][:110]} | "+", ".join(f["name"] for f in r["functions"]))
    n=0
    for f in r["functions"]:
        for l in difflib.unified_diff(f["vul"].splitlines(),f["fix"].splitlines(),n=0,lineterm=""):
            if l[:3] in("---","+++") or l[:2]=="@@" or not l[1:].strip() or l[1:].strip().startswith("#"):continue
            n+=1
            if n<=9:print("  "+l[0]+l[1:].strip()[:105])
    if n>9:print("  ...",n)
