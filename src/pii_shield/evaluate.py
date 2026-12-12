"""A/B/C evaluation using one-to-one overlap span matching and release-aware leakage."""
import json
import time
from collections import defaultdict
from pathlib import Path

def analyze_text(*args, **kwargs):
    from .detector import analyze_text as _analyze_text
    return _analyze_text(*args, **kwargs)


def redact_text(*args, **kwargs):
    from .redaction import redact_text as _redact_text
    return _redact_text(*args, **kwargs)


def privacy_gate(*args, **kwargs):
    from .gateway import privacy_gate as _privacy_gate
    return _privacy_gate(*args, **kwargs)


def span_survives(original, released_text, span):
    """True when the labelled value, or for names any part of it, remains in the released text.

    A half-redacted name ("[REDACTED_PERSON] White") is a leak, so name parts of three or more
    letters are checked as whole words.
    """
    import re
    value = span.get("text", "")
    if not value:
        return False
    if value.casefold() in released_text.casefold():
        return True
    if span.get("label") == "PERSON":
        for part in re.findall(r"[A-Za-zÀ-ÿ'’-]{3,}", value):
            if re.search(rf"(?<![\w]){re.escape(part)}(?![\w])", released_text, flags=re.IGNORECASE):
                return True
    return False


def _scores(tp, fp, fn):
    precision = tp / (tp + fp) if tp + fp else None   # undefined when nothing is predicted (A)
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision and recall else None
    return precision, recall, f1


def evaluate(labels_path="data/synthetic/labels.json", output="reports/evaluation.csv",
             by_type_output="reports/evaluation_by_pii_type.csv"):
    """Compare no-filter, default single-pass and enhanced fail-closed configurations.

    Detection precision/recall are scored against labelled spans for every document. A labelled
    span counts as detected when a prediction overlaps it, whatever label Presidio gives it
    (URL vs PROFILE_URL, UK_NHS vs CA_PHONE): for privacy what matters is that it is removed.
    One warm-up document is processed before timing, so model loading is not counted as latency.
    Residual leakage is measured only on documents actually released past the gateway;
    blocked documents are reported separately rather than treated as zero leakage.
    """
    records = json.loads(Path(labels_path).read_text(encoding="utf-8"))
    configs = ("A_no_filter", "B_presidio_single_pass", "C_custom_two_pass")
    rows, per_type_rows = [], []

    for config in configs:
        tp = fp = fn = 0
        released_gold_spans = leaked_spans = 0
        total_utility = preserved_utility = 0
        blocked = released_documents = 0
        latencies = []
        type_stats = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0, "total": 0, "released_total": 0, "leaked": 0})

        if config != "A_no_filter" and records:   # warm-up: load the NLP model before timing
            warm = analyze_text(records[0]["text"], custom=(config == "C_custom_two_pass"))
            if config == "C_custom_two_pass":
                privacy_gate(redact_text(records[0]["text"], warm))
        for item in records:
            started = time.perf_counter()
            text = item["text"]
            if config == "A_no_filter":
                sanitized, findings, gate = text, [], {"passed": True}
            elif config == "B_presidio_single_pass":
                findings = analyze_text(text, custom=False)
                sanitized = redact_text(text, findings)
                gate = {"passed": True}
            else:
                findings = analyze_text(text, custom=True)
                sanitized = redact_text(text, findings)
                gate = privacy_gate(sanitized)
            latencies.append((time.perf_counter() - started) * 1000)

            released = bool(gate.get("passed"))
            if released:
                released_documents += 1
                released_text = sanitized
            else:
                blocked += 1
                released_text = ""

            gold = item["spans"]
            unmatched_gold = set(range(len(gold)))
            predictions = sorted(findings, key=lambda f: (f.start, f.end))

            # One prediction can match at most one labelled span, preventing
            # duplicate/overlapping findings from inflating recall or precision.
            for prediction in predictions:
                overlaps = [idx for idx in unmatched_gold
                            if prediction.start < gold[idx]["end"]
                            and prediction.end > gold[idx]["start"]]
                if not overlaps:
                    fp += 1
                    type_stats[prediction.entity_type]["fp"] += 1
                    continue
                best = max(overlaps, key=lambda idx: min(prediction.end, gold[idx]["end"])
                           - max(prediction.start, gold[idx]["start"]))
                unmatched_gold.remove(best)
                tp += 1
                type_stats[gold[best]["label"]]["tp"] += 1

            for idx, span in enumerate(gold):
                stats = type_stats[span["label"]]
                stats["total"] += 1
                if idx in unmatched_gold:
                    fn += 1
                    stats["fn"] += 1
                if released:
                    released_gold_spans += 1
                    stats["released_total"] += 1
                    if span_survives(text, released_text, span):
                        leaked_spans += 1
                        stats["leaked"] += 1

            # Utility retention is calculated on released text only; blocked
            # documents are not treated as usable recruiter output.
            if released:
                for term in item["utility_terms"]:
                    total_utility += 1
                    if term.casefold() in sanitized.casefold():
                        preserved_utility += 1

        precision, recall, f1 = _scores(tp, fp, fn)
        rows.append({
            "configuration": config,
            "precision": "N/A" if precision is None else round(precision, 4),
            "recall": round(recall, 4), "f1": "N/A" if f1 is None else round(f1, 4),
            "residual_labelled_pii_rate": round(leaked_spans / released_gold_spans, 4) if released_gold_spans else 0,
            "released_documents": released_documents,
            "blocked_documents": blocked,
            "utility_retention": round(preserved_utility / total_utility, 4) if total_utility else 0,
            "mean_latency_ms": round(sum(latencies) / len(latencies), 2) if latencies else 0,
            "labelled_pii_spans_released": released_gold_spans,
            "labelled_pii_spans_leaked": leaked_spans,
        })

        for entity_type, stats in sorted(type_stats.items()):
            p, r, score = _scores(stats["tp"], stats["fp"], stats["fn"])
            per_type_rows.append({
                "configuration": config, "pii_type": entity_type,
                "precision": "N/A" if p is None else round(p, 4), "recall": round(r, 4),
                "f1": "N/A" if score is None else round(score, 4),
                "residual_labelled_pii_rate": round(stats["leaked"] / stats["released_total"], 4) if stats["released_total"] else 0,
                "labelled_spans": stats["total"],
                "false_positives": stats["fp"], "false_negatives": stats["fn"],
            })

    import pandas as pd
    Path(output).parent.mkdir(parents=True, exist_ok=True)
    Path(by_type_output).parent.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(rows).to_csv(output, index=False)
    pd.DataFrame(per_type_rows).to_csv(by_type_output, index=False)
    return rows


if __name__ == "__main__":
    for row in evaluate():
        print(row)
