"""Phần dùng chung: từ điển word2vec, mẫu -> chuỗi chỉ số, và LSTM giống Keras (chạy bằng PyTorch)."""
import json
from pathlib import Path

import h5py
import numpy as np
import torch

HERE = Path(__file__).resolve().parent
MODES = ["sql", "xss", "command_injection", "xsrf", "remote_code_execution", "path_disclosure", "open_redirect"]
L, H = 200, 100


def load_w2v(truncate=True):
    """truncate=True: giống code gốc, vì keras pad_sequences mặc định dtype=int32 nên cắt phần thập phân của vector."""
    from gensim.models import Word2Vec
    wv = Word2Vec.load(str(HERE / "w2v" / "word2vec_withString10-100-200.model")).wv
    E = np.vstack([np.zeros((1, 200), np.float32), wv.vectors.astype(np.float32)])  # 0 = padding
    return {w: i + 1 for w, i in wv.key_to_index.items()}, np.trunc(E) if truncate else E


def encode(token_lists, vocab):
    X = np.zeros((len(token_lists), L), np.int32)
    for r, toks in enumerate(token_lists):
        ids = [vocab[t] for t in toks if t != " " and t in vocab][-L:]  # pad/truncate 'pre' như keras
        if ids:
            X[r, L - len(ids):] = ids
    return X


def load_mode(mode, vocab):
    d = json.loads((HERE / "work" / f"{mode}.json").read_text())
    return encode([b[4] for b in d], vocab), np.array([b[3] for b in d], np.int8), np.array([b[0] for b in d]), [b[2] for b in d]


class LSTMClassifier(torch.nn.Module):
    """LSTM(100) + Dense(1, sigmoid). Thứ tự cổng i,f,c,o của Keras trùng với PyTorch."""

    def __init__(self, W, U, b, dense, db):
        super().__init__()
        self.lstm = torch.nn.LSTM(200, H, batch_first=True)
        self.out = torch.nn.Linear(H, 1)
        with torch.no_grad():
            t = lambda x: torch.as_tensor(np.asarray(x), dtype=torch.float32)
            self.lstm.weight_ih_l0.copy_(t(W).T); self.lstm.weight_hh_l0.copy_(t(U).T)
            self.lstm.bias_ih_l0.copy_(t(b)); self.lstm.bias_hh_l0.zero_()
            self.out.weight.copy_(t(dense).T); self.out.bias.copy_(t(db))

    def forward(self, x):
        return torch.sigmoid(self.out(self.lstm(x)[0][:, -1]))[:, 0]


def from_h5(path):
    w = {}
    with h5py.File(path, "r") as f:
        f["model_weights"].visititems(lambda n, o: w.__setitem__(n.split("/")[-2][:5] + "/" + n.split("/")[-1], o[()]) if isinstance(o, h5py.Dataset) else None)
    g = lambda k, s: next(v for n, v in w.items() if n.endswith(k) and v.shape == s)
    return LSTMClassifier(g("/kernel:0", (200, 4 * H)), g("recurrent_kernel:0", (H, 4 * H)), g("bias:0", (4 * H,)), g("/kernel:0", (H, 1)), g("bias:0", (1,)))


@torch.no_grad()
def predict(model, X, E, bs=2048):
    model.eval()
    return torch.cat([model(E[torch.as_tensor(X[i:i + bs], device=E.device).long()]) for i in range(0, len(X), bs)]).cpu().numpy()


def prf(y, p):
    y, p = np.asarray(y).astype(bool), np.asarray(p).astype(bool)
    tp, fp, fn = (y & p).sum(), (~y & p).sum(), (y & ~p).sum()
    P, R = tp / max(tp + fp, 1), tp / max(tp + fn, 1)
    return {"acc": float((y == p).mean()), "precision": float(P), "recall": float(R), "f1": float(2 * P * R / max(P + R, 1e-9)), "n": int(len(y)), "n_vul": int(y.sum())}
