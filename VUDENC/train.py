#!/usr/bin/env python3
"""Train lại VUDENC đúng cấu hình gốc (LSTM 100, dropout + recurrent dropout 0.2, soft-F1, adam, batch 128, 100 epoch).
Hai cách chia: `goc` = tập test cuối của chính tác giả; `repo` = các repo ở test không xuất hiện khi train.
Mỗi (loại lỗi, cách chia) là một mạng độc lập; xếp chồng để train song song trên một GPU."""
import argparse, json, math, time, torch
from vudenc_lib import *
a = argparse.ArgumentParser(); a.add_argument("--epochs", type=int, default=100); a.add_argument("--modes", nargs="*", default=MODES); a.add_argument("--bench", type=int, default=0); a.add_argument("--out", default="retrain"); a.add_argument("--splits", nargs="*", default=["goc", "repo"]); a = a.parse_args()
D = "cuda"; BS = 128; rng = np.random.default_rng(42); torch.manual_seed(42)
z = np.load(HERE / "work/w2v_recovered.npz"); V = {w: i + 1 for i, w in enumerate(z["words"])}
E = torch.tensor(np.trunc(np.vstack([np.zeros((1, 200), np.float32), z["vectors"]])), device=D)
J = []
for m in a.modes:
    pk = HERE / "work" / f"pack_{m}.npz"
    if pk.exists(): q = np.load(pk); X, y, repo = q["X"].astype(np.int32), q["y"], q["repo"]
    else: X, y, repo, _ = load_mode(m, V)
    n = len(y); te = np.load(HERE / "work/ft" / f"{m}_testidx.npy")
    rest = rng.permutation(np.setdiff1d(np.arange(n), te)); J.append((m, "goc", X, y, rest[:round(.7 * n)], te))
    rs = rng.permutation(np.unique(repo)); cnt = {r: c for r, c in zip(*np.unique(repo, return_counts=True))}; T = set(); c = 0
    for r in rs:
        if c + cnt[r] <= .17 * n: T.add(r); c += cnt[r]
        if c >= .15 * n: break
    t = np.isin(repo, list(T)); tr = rng.permutation(np.where(~t)[0])[:round(.7 * n)]; J.append((m, "repo", X, y, tr, np.where(t)[0]))
J = [j for j in J if j[1] in a.splits]; K = len(J); print("số mạng", K, [(m, s, len(tr), len(te), round(float(y[te].mean()), 3)) for m, s, _, y, tr, te in J], flush=True)
XX = [torch.tensor(j[2], device=D) for j in J]; YY = [torch.tensor(j[3], device=D).float() for j in J]
def init(*s, f=torch.nn.init.xavier_uniform_): return torch.nn.Parameter(torch.stack([f(torch.empty(*s)) for _ in range(K)]).to(D))
Wx = torch.nn.Parameter(torch.stack([torch.nn.init.xavier_uniform_(torch.empty(200, 4 * H)) for _ in range(K)]).to(D)); Wh = init(H, 4 * H, f=torch.nn.init.orthogonal_)
b = torch.zeros(K, 1, 4 * H); b[:, :, H:2 * H] = 1; b = torch.nn.Parameter(b.to(D)); Wo = init(H, 1); bo = torch.nn.Parameter(torch.zeros(K, 1, 1, device=D)); P = [Wx, Wh, b, Wo, bo]
@torch.jit.script
def lstm(xs: torch.Tensor, Wh: torch.Tensor, m: torch.Tensor):
    k, B, L, G = xs.shape; H = G // 4; h = torch.zeros(k, B, H, device=xs.device); c = torch.zeros(k, B, H, device=xs.device)
    U = Wh.view(k, H, 4, H).permute(2, 0, 1, 3).reshape(4 * k, H, H)
    for x in xs.unbind(2):
        r = torch.bmm((h.unsqueeze(0) * m).view(4 * k, B, H), U).view(4, k, B, H)
        i, f, g, o = x.chunk(4, 2)
        c = torch.sigmoid(f + r[1]) * c + torch.sigmoid(i + r[0]) * torch.tanh(g + r[2]); h = torch.sigmoid(o + r[3]) * torch.tanh(c)
    return h
def forward(idx, train):
    x = E[idx]; k, B = idx.shape[:2]  # k,B,L,200
    if train:  # mặt nạ riêng cho 4 cổng, cố định theo thời gian (Keras implementation=1)
        mx = (torch.rand(4, k, B, 1, 200, device=D) > .2).float() / .8; mh = (torch.rand(4, k, B, H, device=D) > .2).float() / .8
        W = Wx.view(k, 200, 4, H); xs = torch.cat([torch.einsum("kbld,kdh->kblh", x * mx[g], W[:, :, g]) for g in range(4)], 3)
    else: mh = torch.ones(4, k, B, H, device=D); xs = torch.einsum("kbld,kdh->kblh", x, Wx)
    return torch.sigmoid(torch.baddbmm(bo, lstm(xs + b[:, None], Wh, mh), Wo))[..., 0]
opt = torch.optim.Adam(P, lr=1e-3, eps=1e-7); need = [a.epochs * math.ceil(len(j[4]) / BS) for j in J]; left = list(need); order = [None] * K; pos = [0] * K
TR = [torch.tensor(j[4], device=D) for j in J]; t0 = time.time(); step = 0; hist = []; best = {}
@torch.no_grad()
def test(ks):
    for k in ks:
        m, s, X, y, tr, te = J[k]; M = LSTMClassifier(*(p[k].cpu().numpy() for p in (Wx, Wh)), b[k, 0].cpu().numpy(), Wo[k].cpu().numpy(), bo[k, 0].cpu().numpy()).to(D)
        sub = rng.permutation(tr)[:5000]; r = prf(y[te], predict(M, X[te], E) > .5); rt = prf(y[sub], predict(M, X[sub], E) > .5)
        hist.append(dict(mode=m, split=s, step=step, epoch=round(step / need[k] * a.epochs, 1) if step < need[k] else a.epochs, test=r, train_f1=rt["f1"])); print(m, s, "epoch", hist[-1]["epoch"], "P/R/F1 test", *(round(100 * r[q], 1) for q in ("acc", "precision", "recall", "f1")), "| F1 train", round(100 * rt["f1"], 1), int(time.time() - t0), "s", flush=True)
        if step >= need[k]: torch.save(M.state_dict(), HERE / "work" / f"{a.out}_{m}_{s}.pt")
while any(l > 0 for l in left):
    I = torch.zeros(K, BS, L, dtype=torch.long, device=D); Yb = torch.zeros(K, BS, device=D); w = torch.zeros(K, BS, device=D)
    for k in range(K):
        if left[k] <= 0: continue
        if order[k] is None or pos[k] >= len(TR[k]): order[k] = TR[k][torch.randperm(len(TR[k]), device=D)]; pos[k] = 0
        q = order[k][pos[k]:pos[k] + BS]; pos[k] += BS; I[k, :len(q)] = XX[k][q].long(); Yb[k, :len(q)] = YY[k][q]; w[k, :len(q)] = 1
    p = forward(I, True); tp = (w * Yb * p).sum(1); fp = (w * (1 - Yb) * p).sum(1); fn = (w * Yb * (1 - p)).sum(1)
    pr = tp / (tp + fp + 1e-7); rc = tp / (tp + fn + 1e-7); f1 = 2 * pr * rc / (pr + rc + 1e-7); act = torch.tensor([l > 0 for l in left], device=D)
    old = [x.detach().clone() for x in P] if not act.all() else None
    opt.zero_grad(); ((1 - f1) * act).sum().backward(); opt.step(); step += 1
    if old:  # mạng đã đủ epoch thì giữ nguyên trọng số
        with torch.no_grad():
            for x, o in zip(P, old): x[~act] = o[~act]
    left = [l - 1 for l in left]; fin = [k for k in range(K) if left[k] == 0]
    if a.bench and step == a.bench: torch.cuda.synchronize(); print("ms/bước", 1000 * (time.time() - t0) / step, "tổng bước", max(need), "GB", torch.cuda.max_memory_allocated() / 2**30); break
    if fin: test(fin)
    elif step % 5000 == 0: test([k for k in range(K) if left[k] > 0])
    if step % 1000 == 0 or fin: print("bước", step, "/", max(need), int(time.time() - t0), "s", flush=True)
if not a.bench: json.dump(hist, open(HERE / f"results/{a.out}.json", "w"), indent=1); print("TRAIN_DONE")
