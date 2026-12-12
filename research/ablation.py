"""Ablation, fault-injection and uncertainty analysis for the report (Section III).

Run from the project folder:   python research/ablation.py > research/results/ablation_results.json

1. Ablations on the stress corpus (development + held-out, 112 resumes): which component of
   configuration C is responsible for which part of the privacy and utility gain.
2. Degraded first pass: the first pass is replaced by Presidio's defaults (configuration B),
   the second pass stays as in C. Shows what the fail-closed gate catches when detection fails.
3. 95% bootstrap confidence intervals (2,000 resamples of documents) for B and C, and exact
   upper bounds for zero-leak results (Clopper-Pearson).
"""
import json
import random
import sys
from contextlib import contextmanager
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))
sys.path.insert(0, str(HERE))
from scoring import load, score_doc  # noqa: E402
import pii_shield.detector as D  # noqa: E402
from pii_shield.redaction import redact_text  # noqa: E402
from pii_shield.gateway import privacy_gate  # noqa: E402

docs = load(HERE / "stress_corpus" / "dev") + load(HERE / "stress_corpus" / "heldout")


class Span:
    def __init__(self, f):
        self.start, self.end = f.start, f.end


class Result:
    pass


@contextmanager
def patched(**replacements):
    saved = {k: getattr(D, k) for k in replacements}
    for k, v in replacements.items():
        setattr(D, k, v)
    try:
        yield
    finally:
        for k, v in saved.items():
            setattr(D, k, v)


def run(first_pass, gate=True, gate_fn=privacy_gate):
    per_doc = []
    for d in docs:
        findings = first_pass(d["text"])
        safe = redact_text(d["text"], findings)
        decision = "RELEASED"
        if gate and not gate_fn(safe)["passed"]:
            decision = "BLOCKED"
        r = Result(); r.spans = [Span(f) for f in findings]; r.decision = decision
        rows, util, tp, fp, _ = score_doc(d, r)
        per_doc.append(dict(gold=len(rows), det=sum(x["detected"] for x in rows), leak=sum(x["leaked"] for x in rows),
                            tp=tp, fp=fp, util=sum(u["intact"] for u in util if u["cat"] == "UTILITY"),
                            util_n=sum(1 for u in util if u["cat"] == "UTILITY"), blocked=decision == "BLOCKED"))
    return per_doc


def summary(per_doc):
    s = {k: sum(p[k] for p in per_doc) for k in ("gold", "det", "leak", "tp", "fp", "util", "util_n", "blocked")}
    return dict(recall=s["det"] / s["gold"], precision=s["tp"] / max(1, s["tp"] + s["fp"]),
                leaked=s["leak"], leakage=s["leak"] / s["gold"], utility=s["util"] / s["util_n"],
                blocked=s["blocked"], fp=s["fp"], gold=s["gold"], docs=len(per_doc))


def bootstrap(per_doc, iters=2000, seed=7):
    rng = random.Random(seed)
    out = {k: [] for k in ("recall", "leakage", "utility", "precision")}
    for _ in range(iters):
        sample = [rng.choice(per_doc) for _ in per_doc]
        sm = summary(sample)
        for k in out:
            out[k].append(sm[k])
    ci = {}
    for k, v in out.items():
        v.sort()
        ci[k] = [v[int(0.025 * iters)], v[int(0.975 * iters) - 1]]
    return ci


def clopper_pearson_upper(n, alpha=0.05):
    """Exact one-sided 95% upper bound for a proportion when 0 events are observed in n trials."""
    return 1 - (alpha) ** (1 / n)


C = lambda t: D.analyze_text(t, True)  # noqa: E731
B = lambda t: D.analyze_text(t, False)  # noqa: E731
C("warm up Jane Doe 416-555-0100"); B("warm up")

results = {}
results["B"] = run(B, gate=False)
results["C"] = run(C)
results["C_no_second_pass"] = run(C, gate=False)
with patched(_header_name=lambda text: [], _extend_name_lines=lambda text, r: r, _propagate_names=lambda text, r: r):
    results["C_no_name_rules"] = run(C)
with patched(ALLOW_LIST=[]):
    results["C_no_allow_list"] = run(C)
results["degraded_first_pass_no_gate"] = run(B, gate=False)
results["degraded_first_pass_with_gate"] = run(B, gate=True)

out = {k: summary(v) for k, v in results.items()}
out["ci_B"] = bootstrap(results["B"])
out["ci_C"] = bootstrap(results["C"])
out["zero_leak_upper_bound"] = {
    "primary_150_spans": clopper_pearson_upper(150),
    "heldout_307_spans": clopper_pearson_upper(307),
}
print(json.dumps(out, indent=1))
