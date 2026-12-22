#!/usr/bin/env python3
"""Bước 2: từ commit vá -> cặp hàm trước/sau vá. Luật cố định, không nhìn vào kết quả của model nào.
 - đúng 7 nhóm lỗi của PySASTBench; commit vá từ 2025-07-01; repo không có trong PySASTBench
 - 1..3 hàm Python có sẵn bị sửa (không tính test/docs/ví dụ); hàm còn tồn tại sau vá; <= 200 dòng
 - tối đa 2 CVE mỗi repo; mỗi commit chỉ dùng 1 lần"""
import ast,collections,json,re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from collect import gh,W
G={"path_traversal":"22 23 24 36 73","cross-site_scripting":"79 80 83 87","code_injection":"94 95 96 1336","Deserialization":"502","sql_injection":"89 564","OS_Command_Injection":"78","Command_Injection":"77 88"}
CW={"CWE-"+n:g for g,s in G.items() for n in s.split()}
SKIP=re.compile(r"(^|/)(tests?|testing|docs?|examples?|benchmarks?|migrations)(/|$)|(^|/)(test_[^/]*|[^/]*_test|conftest|setup|tests?|_?_?version_?_?)\.py$",re.I)
def src(repo,path,sha):
    f=W/"src"/(f"{repo}__{sha}__{path}".replace("/","__"))
    if not f.exists():
        t=gh(f"repos/{repo}/contents/{path}?ref={sha}","-H","Accept: application/vnd.github.raw")
        if t is None:return None
        f.write_text(t)
    return f.read_text()
def defs(s):
    """hàm ngoài cùng: tên đầy đủ -> (dòng đầu gồm decorator, dòng cuối)"""
    o={}
    def go(n,p):
        for c in ast.iter_child_nodes(n):
            if isinstance(c,(ast.FunctionDef,ast.AsyncFunctionDef)):
                k=p+c.name;q=k;i=2
                while q in o:q=f"{k}#{i}";i+=1
                o[q]=(min([c.lineno]+[d.lineno for d in c.decorator_list]),c.end_lineno)
            elif isinstance(c,ast.ClassDef):go(c,p+c.name+".")
            elif isinstance(c,(ast.If,ast.Try)):go(c,p)
    go(ast.parse(s),"");return o
def dedent(s):
    """bỏ thụt lề theo dòng đầu (textwrap.dedent hỏng khi chuỗi nhiều dòng nằm sát lề)"""
    k=len(s)-len(s.lstrip(" \t"));p=s[:k]
    return "\n".join(l[k:] if l.startswith(p) else l.lstrip() if not l.strip() else l for l in s.split("\n"))
def strip_doc(s):
    t=ast.parse(dedent(s))
    for n in ast.walk(t):
        if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)):
            if n.body and isinstance(n.body[0],ast.Expr) and isinstance(getattr(n.body[0],"value",0),ast.Constant):n.body=n.body[1:] or [ast.Pass()]
    return ast.dump(t)
def build(a):
    c=a["commits"][0];o,r,_,h=c.split("/");repo=f"{o}/{r}";f=W/"commits"/(c.replace("/","__")+".json")
    if not f.exists():return "commit không tải được"
    j=json.loads(f.read_text())
    if j["date"]<"2025-07-01":return "commit cũ"
    if len(j["parents"])!=1:return "commit merge"
    py=[x for x in j["files"] if x["filename"].endswith(".py") and not SKIP.search(x["filename"])]
    if not py:return "không sửa file Python"
    if len(py)>6 or any(x["status"]=="renamed" for x in py):return "quá nhiều file"
    fn=[]
    for x in py:
        if x["status"]!="modified":continue
        v,n=src(repo,x["filename"],j["parents"][0]),src(repo,x["filename"],j["sha"])
        if v is None or n is None:return "không tải được mã nguồn"
        try:dv,dn=defs(v),defs(n)
        except (SyntaxError,ValueError):return "lỗi cú pháp"
        vl,nl=v.splitlines(),n.splitlines()
        for k,(s,e) in dv.items():
            old="\n".join(vl[s-1:e])
            if k not in dn:return "hàm bị xoá/đổi tên"
            new="\n".join(nl[dn[k][0]-1:dn[k][1]])
            if strip_doc(old)!=strip_doc(new):fn.append(dict(file=x["filename"],name=k,vul=dedent(old),fix=dedent(new)))
    if not fn:return "không sửa hàm có sẵn"
    if len(fn)>3:return "sửa > 3 hàm"
    V="\n\n".join(x["vul"] for x in fn);F="\n\n".join(x["fix"] for x in fn)
    if max(len(V.splitlines()),len(F.splitlines()))>200:return "quá dài"
    return dict(cve=a["cve_id"],ghsa=a["ghsa_id"],published=a["published_at"][:10],severity=a["severity"],summary=a["summary"],cwes=a["cwes"],group=next(CW[w] for w in a["cwes"] if w in CW),repo=repo,commit=j["sha"],parent=j["parents"][0],commit_date=j["date"][:10],functions=fn,vul=V,fix=F)
if __name__=="__main__":
    (W/"src").mkdir(exist_ok=True)
    A=[a for a in json.loads((W/"advisories.json").read_text()) if any(w in CW for w in a["cwes"])]
    P=W.parent.parent/"PySASTBench";blob="".join(p.read_text(errors="ignore") for p in list((P/"data"/"cve_records").glob("*.json"))+list(P.glob("phân loại/*/*/*.json"))).lower()
    old=set(re.findall(r"github\.com/([\w.-]+/[\w.-]+?)(?:\.git)?(?=[/\"#?\s])",blob));print("đúng nhóm lỗi",len(A),"repo trong PySASTBench",len(old),flush=True)
    st=collections.Counter();A2=[]
    for a in A:
        if "/".join(a["commits"][0].split("/")[:2]).lower() in old:st["repo có trong PySASTBench"]+=1
        else:A2.append(a)
    with ThreadPoolExecutor(8) as p:R=list(p.map(build,A2))
    ok=[];per=collections.Counter();seen=set()
    for r in sorted((r for r in R if isinstance(r,dict)),key=lambda r:(r["published"],r["cve"])):
        if r["commit"] in seen:st["trùng commit"]+=1
        elif per[r["repo"].lower()]>=2:st["repo đã đủ 2 CVE"]+=1
        else:seen.add(r["commit"]);per[r["repo"].lower()]+=1;ok.append(r)
    st.update(r for r in R if isinstance(r,str))
    print(st);print(len(ok),collections.Counter(r["group"] for r in ok))
    (W/"candidates.json").write_text(json.dumps(ok,ensure_ascii=False,indent=1))
