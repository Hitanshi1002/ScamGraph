"""Element-wise B-cubed evaluation. The ONLY module allowed to read data/answer_key.json.

Scoring convention
------------------
* Predicted: each discovered campaign cluster is one group; every indicator the
  engine leaves unattributed is its own singleton.
* Truth: each campaign label is one group. `benign_decoy` indicators are unrelated
  to each other (separate businesses, shared infrastructure), so each is its own
  singleton: lumping a benign site into a scam cluster costs precision, and
  leaving it unattributed is correct.
* Indicators not in the answer key (e.g. live-ingested ones) are not scored.
"""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

ANSWER_KEY = Path(__file__).resolve().parents[1] / "data" / "answer_key.json"
BENIGN = "benign_decoy"


def load_truth(path: Path | None = None) -> dict:
    return json.loads(Path(path or ANSWER_KEY).read_text(encoding="utf-8"))


def bcubed(pred: dict[str, str], truth: dict[str, str]) -> dict:
    ids = sorted(set(pred) & set(truth))
    if not ids:
        return {"precision": 0.0, "recall": 0.0, "f1": 0.0, "evaluated": 0}
    pair = Counter((pred[i], truth[i]) for i in ids)
    csize = Counter(pred[i] for i in ids)
    lsize = Counter(truth[i] for i in ids)
    p = sum(pair[(pred[i], truth[i])] / csize[pred[i]] for i in ids) / len(ids)
    r = sum(pair[(pred[i], truth[i])] / lsize[truth[i]] for i in ids) / len(ids)
    f = 2 * p * r / (p + r) if p + r else 0.0
    return {"precision": round(p, 4), "recall": round(r, 4), "f1": round(f, 4), "evaluated": len(ids)}


def evaluate(clusters: list[dict], answer_path: Path | None = None) -> dict:
    key = load_truth(answer_path)
    labels: dict[str, str] = key["labels"]
    assigned = {i: c["id"] for c in clusters for i in c["indicators"]}
    pred = {i: assigned.get(i, f"unattributed::{i}") for i in labels}
    truth = {i: (f"benign::{i}" if lab == BENIGN else lab) for i, lab in labels.items()}
    overall = bcubed(pred, truth)

    scam = [i for i, lab in labels.items() if lab != BENIGN]
    campaigns_only = bcubed({i: pred[i] for i in scam}, {i: truth[i] for i in scam})

    mapping = []
    for c in clusters:
        counts = Counter(labels.get(i, "not_scored") for i in c["indicators"])
        top, n = counts.most_common(1)[0]
        mapping.append({"cluster_id": c["id"], "majority_label": top, "majority_name": key.get("campaigns", {}).get(top, top),
                        "purity": round(n / sum(counts.values()), 4), "size": len(c["indicators"]),
                        "benign_pulled_in": counts.get(BENIGN, 0)})
    missed = sorted(i for i in scam if i not in assigned)
    benign_leaked = sorted(i for i, lab in labels.items() if lab == BENIGN and i in assigned)
    return {**overall, "campaigns_only": campaigns_only, "cluster_mapping": mapping,
            "missed_scam_indicators": missed, "benign_misattributed": benign_leaked,
            "true_campaigns": len(key.get("campaigns", {})), "discovered_clusters": len(clusters),
            "convention": "Element-wise B-cubed over every labelled indicator; benign decoys and unattributed indicators are singletons."}
