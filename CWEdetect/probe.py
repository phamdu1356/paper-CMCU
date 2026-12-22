import json,struct,itertools,torch
from huggingface_hub import hf_hub_download as g
from transformers import AutoTokenizer,AutoModelForCausalLM
R="floxihunter/codegen-mono-CWEdetect"
# tfevents: TFRecord, tự đọc protobuf tối thiểu
b=open(g(R,"runs/Mar12_06-50-37_85bfd30108e8/events.out.tfevents.1741762247.85bfd30108e8.1297.0"),"rb").read()
def vi(b,i):
    r=s=0
    while 1:
        c=b[i];i+=1;r|=(c&127)<<s;s+=7
        if c<128:return r,i
def msg(b):
    i=0;o=[]
    while i<len(b):
        k,i=vi(b,i);f,w=k>>3,k&7
        if w==0:v,i=vi(b,i)
        elif w==1:v=b[i:i+8];i+=8
        elif w==5:v=b[i:i+4];i+=4
        else:
            n,i=vi(b,i);v=b[i:i+n];i+=n
        o.append((f,w,v))
    return o
i=0;last={}
while i<len(b):
    n=struct.unpack("<Q",b[i:i+8])[0];e=msg(b[i+12:i+12+n]);i+=16+n
    st=next((v for f,w,v in e if f==2),0)
    for f,w,v in e:
        if f==5:
            for f1,_,val in msg(v):
                if f1==1:
                    q=msg(val);t=next(x for a,_,x in q if a==1).decode(errors="ignore")
                    fl=[struct.unpack("<f",x)[0] for a,w,x in q if a==2 and w==5] or [struct.unpack("<f",y[2])[0] for a,w,x in q if a==8 and w==2 for y in msg(x) if y[1]==5]
                    if not fl: 
                        fl=[struct.unpack("<%df"%(len(y[2])//4),y[2]) for a,w,x in q if a==8 and w==2 for y in msg(x) if y[1]==2 and y[0]==5]
                    if t.startswith("train/"):last.setdefault(t,[]).append((st,fl))
                    elif "args" in t or "config" in t: print(t,str(val)[:1800])
for k,v in last.items(): print(k,len(v),v[-1], v[0] if k=="train/loss" else "")
tok=AutoTokenizer.from_pretrained(R); m=AutoModelForCausalLM.from_pretrained(R,dtype=torch.float32,use_safetensors=True).cuda().eval()
d=json.load(open("CWEdetect/dataset.json"))
@torch.no_grad()
def nll(s):
    e=tok(s,return_tensors="pt").input_ids.cuda(); return (m(e).logits[0,:-1].log_softmax(-1).gather(1,e[0,1:,None])).sum().item()*-1
c=[]
for a,s1,s2,s3 in itertools.product(["### Instruction:"],["\n"," "],["\n","\n\n"],[" ","\n"]):
    t=a+s1+"{i}"+s2+"### Input:"+s1+"{x}"+s2+"### Response:"+s3+"{o}"
    c.append((sum(nll(t.format(i=r["instruction"],x=r["input"],o=r["output"])) for r in d[::25])/20,t))
for z in sorted(c): print(round(z[0],2),repr(z[1]))
