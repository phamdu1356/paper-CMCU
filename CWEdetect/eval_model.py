"""Chấm một model CWEdetect (sinh nhãn) trên dataset tổng hợp của bài báo.
  python CWEdetect/eval_model.py --model floxihunter/codegen-mono-CWEdetect --out CWEdetect/results/published.json"""
import argparse,json,re,os,torch
from transformers import AutoTokenizer,AutoModelForCausalLM
T="### Instruction: {i}\n### Input: {x}\n### Response:"
def label(s):
    """None = không sinh ra nhãn; 0 = "No CWE..."; 'CWE-xx' = có lỗ hổng."""
    m=re.search(r"\bNo\s+CWE|CWE-\s*(?:ID)?\s*0*(\d+)",s,re.I)
    return None if not m else ("CWE-"+m[1] if m[1] else 0)
@torch.no_grad()
def generate(m,tok,prompts,bs=16,new=24):
    tok.padding_side="left"; tok.pad_token=tok.eos_token; out=[None]*len(prompts)
    order=sorted(range(len(prompts)),key=lambda k:len(prompts[k]))
    for a in range(0,len(order),bs):
        ix=order[a:a+bs]
        e=tok([prompts[k] for k in ix],return_tensors="pt",padding=True).to(m.device)
        g=m.generate(**e,max_new_tokens=new,do_sample=False,pad_token_id=tok.eos_token_id)
        for k,t in zip(ix,tok.batch_decode(g[:,e.input_ids.shape[1]:],skip_special_tokens=True)): out[k]=t
    return out
def prf(y,p):
    tp=sum(a and b for a,b in zip(y,p));fp=sum(b and not a for a,b in zip(y,p));fn=sum(a and not b for a,b in zip(y,p));tn=len(y)-tp-fp-fn
    P=tp/(tp+fp) if tp+fp else 0;R=tp/(tp+fn) if tp+fn else 0
    return dict(n=len(y),tp=tp,fp=fp,fn=fn,tn=tn,acc=(tp+tn)/len(y),precision=P,recall=R,f1=2*P*R/(P+R) if P+R else 0)
if __name__=="__main__":
    a=argparse.ArgumentParser();a.add_argument("--model",required=True);a.add_argument("--tok");a.add_argument("--ids");a.add_argument("--out",required=True);a=a.parse_args()
    here=os.path.dirname(os.path.abspath(__file__));d=json.load(open(here+"/dataset.json"))
    ids=json.load(open(a.ids)) if a.ids else list(range(len(d)))
    tok=AutoTokenizer.from_pretrained(a.tok or a.model);m=AutoModelForCausalLM.from_pretrained(a.model,dtype=torch.float16).cuda().eval()
    g=generate(m,tok,[T.format(i=d[k]["instruction"],x=d[k]["input"]) for k in ids])
    gold=[label(d[k]["output"]) for k in ids];assert None not in gold
    pr=[label(x) for x in g];r=prf([bool(x) for x in gold],[bool(x) for x in pr])
    r["exact_cwe"]=sum(x==y for x,y in zip(gold,pr))/len(ids);r["no_label"]=sum(x is None for x in pr)
    os.makedirs(os.path.dirname(a.out),exist_ok=True)
    json.dump(dict(model=a.model,metrics=r,rows=[dict(id=k,gold=x,pred=y,raw=z) for k,x,y,z in zip(ids,gold,pr,g)]),open(a.out,"w"),ensure_ascii=False,indent=1);print(json.dumps(r))
