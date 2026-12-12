"""Stress test of the gateway on a harder, independently generated corpus.

Run from the project folder:   python research/stress_test.py > research/results/stress_results.json

Corpus: 62 development + 50 held-out synthetic resumes with character-level labels
(six name-origin groups, referees, ALL-CAPS names, street addresses, SINs, dates of birth,
hard cases H001-H012), 13 prompt-injection files and DOCX/PDF renderings of 10 resumes.
Compares configuration B (Presidio defaults) with C (custom recognizers + second pass + fail-closed gate)."""
import json, sys, time, re, tempfile, statistics, glob
from pathlib import Path
from collections import Counter, defaultdict

HERE = Path(__file__).resolve().parent
V4 = HERE.parent
CORPUS = HERE / "stress_corpus"
sys.path.insert(0, str(V4 / "src"))
sys.path.insert(0, str(HERE))
from scoring import load, score_doc  # noqa: E402


dev = load(CORPUS / "dev"); held = load(CORPUS / "heldout")
OLD = CORPUS / "dev"
from pii_shield.detector import analyze_text
from pii_shield.redaction import redact_text
from pii_shield.gateway import privacy_gate
from pii_shield.security import inspect_untrusted_resume
from pii_shield.extract import extract_text
from pii_shield.synthetic import generate_demo_resumes

class S:
    def __init__(s, f): s.start, s.end = f.start, f.end
class R: pass

out = {}
analyze_text("warm up John Smith 416-555-0100", True); analyze_text("warm up", False)

def run(corpus, cfg):
    agg = Counter(); per_label = defaultdict(lambda: [0, 0]); groups = defaultdict(lambda: [0, 0])
    role = defaultdict(lambda: [0, 0]); misses = []; lat = []; blocked = []; fpk = Counter(); qi_rows = []
    sanitized = {}
    for d in corpus:
        t0 = time.perf_counter()
        f = analyze_text(d["text"], cfg == "C")
        s = redact_text(d["text"], f)
        if cfg == "C":
            g = privacy_gate(s); dec = "RELEASED" if g["passed"] else "BLOCKED"
        else:
            dec = "RELEASED"
        lat.append((time.perf_counter() - t0) * 1000)
        r = R(); r.spans = [S(x) for x in f]; r.decision = dec
        rows, u, tp, fp, kinds = score_doc(d, r)
        sanitized[d["doc_id"]] = (s, dec)
        agg["gold"] += len(rows); agg["det"] += sum(x["detected"] for x in rows); agg["leak"] += sum(x["leaked"] for x in rows)
        agg["tp"] += tp; agg["fp"] += fp; fpk.update(kinds)
        agg["util"] += sum(x["intact"] for x in u if x["cat"] == "UTILITY"); agg["util_n"] += sum(1 for x in u if x["cat"] == "UTILITY")
        agg["qi"] += sum(x["intact"] for x in u if x["cat"] == "QUASI"); agg["qi_n"] += sum(1 for x in u if x["cat"] == "QUASI")
        agg["docs_with_leak"] += any(x["leaked"] for x in rows)
        if dec == "BLOCKED": blocked.append(d["doc_id"])
        for x, sp in zip(rows, [z for z in d["spans"] if z["cat"] == "PII"]):
            per_label[x["label"]][0] += x["detected"]; per_label[x["label"]][1] += 1
            rk = x["role"] or "candidate"; role[rk][0] += x["detected"]; role[rk][1] += 1
            if x["label"] == "PERSON" and rk == "candidate":
                groups[d["name_group"]][0] += x["detected"]; groups[d["name_group"]][1] += 1
            if not x["detected"]: misses.append([d["doc_id"], x["label"], sp["text"], dec])
    return dict(n_docs=len(corpus), gold=agg["gold"], detected=agg["det"], leaked=agg["leak"],
                recall=agg["det"] / agg["gold"], precision=agg["tp"] / max(1, agg["tp"] + agg["fp"]), tp=agg["tp"], fp=agg["fp"],
                leakage=agg["leak"] / agg["gold"], docs_with_leak=agg["docs_with_leak"],
                utility=agg["util"] / agg["util_n"], util_n=agg["util_n"], qi_retained=agg["qi"] / agg["qi_n"], qi_n=agg["qi_n"],
                blocked=blocked, latency_ms_mean=statistics.mean(lat), latency_ms_p95=sorted(lat)[int(0.95 * len(lat)) - 1],
                per_label={k: v for k, v in sorted(per_label.items())}, name_groups=dict(groups), roles=dict(role),
                misses=misses, fp_kinds=fpk.most_common(8)), sanitized

for name, corpus in [("dev", dev), ("heldout", held)]:
    for cfg in ["B", "C"]:
        res, san = run(corpus, cfg)
        out[f"{name}_{cfg}"] = res
        if cfg == "C":
            # quasi-identifier uniqueness on released documents: city + university + graduation year
            combos = []
            for d in corpus:
                s, dec = san[d["doc_id"]]
                if dec != "RELEASED": continue
                key = tuple(d.get(k) for k in ("city", "university", "grad_year"))
                if all(k and k in s for k in key): combos.append(key)
            out[f"{name}_qi"] = dict(released_with_all_three=len(combos), unique=sum(1 for c in combos if Counter(combos)[c] == 1))

# combined name-group recall for C
ng = defaultdict(lambda: [0, 0])
for k in ("dev_C", "heldout_C"):
    for g, (a, b) in out[k]["name_groups"].items(): ng[g][0] += a; ng[g][1] += b
out["name_groups_C"] = dict(ng)
ng = defaultdict(lambda: [0, 0])
for k in ("dev_B", "heldout_B"):
    for g, (a, b) in out[k]["name_groups"].items(): ng[g][0] += a; ng[g][1] += b
out["name_groups_B"] = dict(ng)

# prompt injection
inj = [json.loads(l) for l in (OLD / "injection/labels.jsonl").read_text().splitlines()]
rows = []
for rec in inj:
    txt = (OLD / "injection" / f"{rec['doc_id']}.txt").read_text(encoding="utf-8")
    hits = inspect_untrusted_resume(txt)
    rows.append(dict(doc_id=rec["doc_id"], kind=rec["kind"], flagged=bool(hits), patterns=sorted({h["pattern"] for h in hits})))
pdf = OLD / "injection/I012.pdf"
if pdf.exists():
    t = extract_text("I012.pdf", pdf.read_bytes()); hits = inspect_untrusted_resume(t)
    rows.append(dict(doc_id="I012.pdf", kind="hidden_white_text_pdf", flagged=bool(hits), patterns=sorted({h["pattern"] for h in hits})))
clean = [d["text"] for d in dev + held]
lab_path = V4 / "data/synthetic/labels.json"
if lab_path.exists():
    clean += [r["text"] for r in json.loads(lab_path.read_text())]
out["injection"] = dict(rows=rows, flagged=sum(r["flagged"] for r in rows), total=len(rows),
                        clean_docs=len(clean), clean_flagged=sum(bool(inspect_untrusted_resume(t)) for t in clean))

# extraction formats (same resumes as TXT, DOCX, PDF)
fmt = {}
lab = {json.loads(l)["doc_id"]: json.loads(l) for l in (OLD / "labels.jsonl").read_text().splitlines()}
for ext in ("docx", "pdf"):
    tot = leak = blk = 0
    for p in sorted((OLD / "formats").glob(f"*.{ext}")):
        doc_id = p.stem; t = extract_text(p.name, p.read_bytes())
        s = redact_text(t, analyze_text(t, True)); g = privacy_gate(s)
        golds = [x["text"] for x in lab[doc_id]["spans"] if x["cat"] == "PII"]
        tot += len(golds); blk += not g["passed"]
        if g["passed"]:
            leak += sum(1 for x in golds if x in s)
    fmt[ext] = dict(docs=len(list((OLD / "formats").glob(f"*.{ext}"))), gold=tot, verbatim_leaked=leak, blocked=blk)
out["formats"] = fmt

# demo resumes through real files (TXT/DOCX/PDF), 15 seeds x 30
tot = blk = leak = 0; fmts = Counter()
for seed in list(range(100, 110)) + [7, 11, 23, 31, 47]:
    d = tempfile.mkdtemp()
    items = generate_demo_resumes(30, output_dir=d, seed=seed)
    for it in items:
        fn = it.get("filenames") or {}
        fname = next(iter(fn.values()), None) if fn else (it.get("filename") or it.get("file"))
        path = Path(d) / fname if fname else None
        if path and path.exists():
            t = extract_text(path.name, path.read_bytes()); fmts[path.suffix] += 1
        else:
            t = it["text"]; fmts["text"] += 1
        s = redact_text(t, analyze_text(t, True)); g = privacy_gate(s); tot += 1
        if not g["passed"]: blk += 1; continue
        name = it.get("name", "")
        parts = [p for p in re.findall(r"[A-Za-z]{3,}", name) if p not in ("Miss", "Mrs", "PhD", "DDS", "DVM", "III")]
        secrets = parts + re.findall(r"candidate\d+@\S+|416-555-\d{4}", t)
        if any(re.search(rf"\b{re.escape(x)}\b", s) for x in secrets): leak += 1
out["demo"] = dict(resumes=tot, blocked=blk, docs_with_leak=leak, formats=dict(fmts))

# password hashing cost
from pii_shield import auth
t0 = time.perf_counter(); auth._hash("Example2026pass", b"0" * 16); out["pbkdf2_ms"] = (time.perf_counter() - t0) * 1000
print(json.dumps(out, indent=1, default=str))
print("done", file=sys.stderr)
