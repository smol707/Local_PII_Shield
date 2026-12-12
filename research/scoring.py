"""Span-level scoring shared by the research scripts (character-coverage matching)."""
import json
from collections import Counter

RECALL_COVER, PREC_OVERLAP = 0.90, 0.50   # a gold span counts as detected if >=90% of its characters are redacted


def load(corpus):
    docs = []
    for line in (corpus / "labels.jsonl").read_text(encoding="utf-8").splitlines():
        rec = json.loads(line)
        rec["text"] = (corpus / "txt" / f"{rec['doc_id']}.txt").read_text(encoding="utf-8")
        docs.append(rec)
    return docs


def mask_of(spans, n):
    m = bytearray(n)
    for s in spans:
        for i in range(max(0, s.start), min(n, s.end)):
            m[i] = 1
    return m


def coverage(text, mask, start, end):
    idx = [i for i in range(start, end) if text[i].isalnum()]
    return sum(mask[i] for i in idx) / len(idx) if idx else 1.0


def score_doc(doc, res):
    text, n = doc["text"], len(doc["text"])
    pred_mask = mask_of(res.spans, n)
    gold_pii = [s for s in doc["spans"] if s["cat"] == "PII"]
    gold_mask = bytearray(n)
    for s in gold_pii:
        for i in range(s["start"], s["end"]):
            gold_mask[i] = 1
    released = res.decision != "BLOCKED"
    rows = []
    for s in gold_pii:
        det = coverage(text, pred_mask, s["start"], s["end"]) >= RECALL_COVER
        rows.append(dict(doc_id=doc["doc_id"], label=s["label"], detected=det, leaked=(not det) and released,
                         role=s.get("role_in_doc", "candidate"), name_group=doc.get("name_group")))
    util_rows = []
    for s in doc["spans"]:
        if s["cat"] in ("UTILITY", "QUASI"):
            intact = not any(pred_mask[i] for i in range(s["start"], s["end"]))
            util_rows.append(dict(doc_id=doc["doc_id"], cat=s["cat"], label=s["label"], intact=intact))
    tp = fp = 0
    kinds = Counter()
    util_spans = [s for s in doc["spans"] if s["cat"] != "PII"]
    for p in res.spans:
        if coverage(text, gold_mask, p.start, p.end) >= PREC_OVERLAP:
            tp += 1
        else:
            fp += 1
            hit = next((u for u in util_spans if u["start"] < p.end and p.start < u["end"]), None)
            kinds[hit["label"] if hit else "OTHER_TEXT"] += 1
    return rows, util_rows, tp, fp, kinds
