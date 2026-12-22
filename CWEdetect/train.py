"""Train lại CWEdetect từ Salesforce/codegen-350M-mono, chấm trên phần giữ lại.
Cấu hình `paper`: đúng bài báo (3 epoch, batch 8). `log`: đúng log train tác giả để trên Hugging Face
(50 epoch, batch 1 x tích luỹ 16, warmup 100, weight decay 0.01). Bài báo không công bố cách chia 100 mẫu test.
Chia `random`: ngẫu nhiên 397/100. `cluster`: các đoạn code gần trùng (tương đồng >= 0,8) nằm cùng một phía."""
import argparse,json,os,random,time,difflib,torch
from transformers import AutoTokenizer,AutoModelForCausalLM,get_linear_schedule_with_warmup,set_seed
from eval_model import T,generate,label,prf
H=os.path.dirname(os.path.abspath(__file__))
def split(d,kind,seed):
    ids=list(range(len(d)));random.Random(seed).shuffle(ids)
    if kind=="random":return ids[100:],ids[:100]
    f=H+"/results/clusters.json"
    if os.path.exists(f):c=json.load(open(f))
    else:
        c=list(range(len(d)))
        for i in range(len(d)):
            s=difflib.SequenceMatcher(None,"",d[i]["input"],autojunk=False)
            for j in range(i):
                if c[i]==c[j]:continue
                s.set_seq1(d[j]["input"])
                if s.real_quick_ratio()>=.8 and s.quick_ratio()>=.8 and s.ratio()>=.8:
                    a,b=c[i],c[j];c=[b if x==a else x for x in c]
        json.dump(c,open(f,"w"))
    te=[];seen=set()
    for i in ids:
        if c[i] in seen:continue
        g=[j for j in ids if c[j]==c[i]];seen.add(c[i])
        if len(te)+len(g)<=100:te+=g
    return [i for i in ids if i not in set(te)],te
a=argparse.ArgumentParser();a.add_argument("--config",choices=["paper","log"],default="paper");a.add_argument("--split",default="random");a.add_argument("--seed",type=int,default=42);a.add_argument("--save");a=a.parse_args()
d=json.load(open(H+"/dataset.json"));tr,te=split(d,a.split,a.seed);print("train",len(tr),"test",len(te),flush=True)
ep,mb,acc,warm=(3,1,8,0) if a.config=="paper" else (50,1,16,100)
set_seed(a.seed);tok=AutoTokenizer.from_pretrained("floxihunter/codegen-mono-CWEdetect");tok.pad_token=tok.eos_token
m=AutoModelForCausalLM.from_pretrained("Salesforce/codegen-350M-mono",dtype=torch.float32).cuda();m.config.use_cache=False
m.gradient_checkpointing_enable()
X=[torch.tensor(tok(T.format(i=d[k]["instruction"],x=d[k]["input"])+" "+d[k]["output"],truncation=True,max_length=512).input_ids) for k in tr]
nd=[p for n,p in m.named_parameters() if p.ndim<2];wd=[p for n,p in m.named_parameters() if p.ndim>=2]
o=torch.optim.AdamW([{"params":wd,"weight_decay":.01 if a.config=="log" else 0.},{"params":nd,"weight_decay":0.}],lr=5e-5,fused=True)
bs=mb*acc;steps=ep*-(-len(X)//bs);s=get_linear_schedule_with_warmup(o,warm,steps);t0=time.time();n=0;m.train()
for e in range(ep):
    P=torch.randperm(len(X)).tolist();L=0
    for b in range(0,len(P),bs):
        B=P[b:b+bs];tot=sum(len(X[k])-1 for k in B)
        for q in range(0,len(B),mb):
            x=torch.nn.utils.rnn.pad_sequence([X[k] for k in B[q:q+mb]],True,tok.eos_token_id).cuda();ln=[len(X[k]) for k in B[q:q+mb]]
            mask=(torch.arange(x.shape[1])[None]<torch.tensor(ln)[:,None]).cuda()
            with torch.autocast("cuda",torch.bfloat16):lg=m(input_ids=x,attention_mask=mask.long()).logits
            l=torch.nn.functional.cross_entropy(lg[:,:-1].float().transpose(1,2),x[:,1:].masked_fill(~mask[:,1:],-100),reduction="sum",ignore_index=-100)/tot
            l.backward();L+=l.item()
        torch.nn.utils.clip_grad_norm_(m.parameters(),1.,foreach=False);o.step();s.step();o.zero_grad();n+=1
    if e%5==0 or e==ep-1:print("epoch",e+1,"loss",round(L/-(-len(P)//bs),4),"s",int(time.time()-t0),flush=True)
m.eval();m.config.use_cache=True;m=m.half()
g=generate(m,tok,[T.format(i=d[k]["instruction"],x=d[k]["input"]) for k in te])
gold=[label(d[k]["output"]) for k in te];pr=[label(x) for x in g];r=prf([bool(x) for x in gold],[bool(x) for x in pr])
r["exact_cwe"]=sum(x==y for x,y in zip(gold,pr))/len(te);r["no_label"]=sum(x is None for x in pr)
json.dump(dict(config=a.config,split=a.split,seed=a.seed,steps=n,metrics=r,rows=[dict(id=k,gold=x,pred=y,raw=z) for k,x,y,z in zip(te,gold,pr,g)]),open(f"{H}/results/retrain_{a.config}_{a.split}_s{a.seed}.json","w"),ensure_ascii=False,indent=1)
if a.save:m.save_pretrained(a.save)
print("DONE",a.config,a.split,a.seed,json.dumps(r),flush=True)
