#!/usr/bin/env python3
"""Chấm model .h5 tác giả công bố trên CHÍNH tập test cuối của tác giả (Zenodo 3559841) và so với Table 3."""
import json, os, torch
DEV = os.environ.get("DEV", "cuda")
from vudenc_lib import *
T3 = dict(sql=(92.5,82.2,78.0,80.1), xss=(97.8,91.9,80.8,86.0), command_injection=(97.8,94.0,87.2,90.5), xsrf=(97.2,92.9,85.4,89.0),
          remote_code_execution=(98.1,96.0,82.2,88.8), path_disclosure=(97.3,92.0,84.4,88.1), open_redirect=(96.8,91.0,83.9,87.3))
out = {}
for m in MODES:
    p = HERE / "work/ft" / f"{m}.npz"
    if not p.exists(): continue
    z = dict(np.load(p)); e = np.cumsum(z["len"]); X = np.zeros((len(e), L), np.int64)
    for r, (b, n) in enumerate(zip(e, z["len"])):
        s = z["ids"][b - n:b][-L:]
        if len(s): X[r, L - len(s):] = s
    net = from_h5(HERE / f"upstream/Code/model/LSTM_model_{m}.h5").to(DEV); V = np.vstack([np.zeros((1, 200), np.float32), z["vectors"]])
    for k, E in (("int32", np.trunc(V)), ("float", V)):
        s = predict(net, X, torch.tensor(E, device=DEV)); r = prf(z["y"], s > .5); out[f"{m}|{k}"] = r
        print(f"{m:22} {k:6}", *(f"{100*r[q]:.1f}" for q in ("acc", "precision", "recall", "f1")), " bài báo", *T3[m], flush=True)
(HERE / "results").mkdir(exist_ok=True); (HERE / "results/published_weights_authors_test.json").write_text(json.dumps(out, indent=1))
