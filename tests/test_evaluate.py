import json
from pathlib import Path


def test_evaluation_uses_one_to_one_matches_and_released_denominator(tmp_path, monkeypatch):
    import pii_shield.evaluate as evaluation

    text = "Name: Morgan\nEmail: alice@example.test\nCore skills: Python"
    alice_start = text.index("Morgan")
    email_start = text.index("alice@example.test")
    record = {
        "filename": "one.txt", "text": text,
        "spans": [
            {"start": alice_start, "end": alice_start + 6, "text": "Morgan", "label": "PERSON"},
            {"start": email_start, "end": email_start + 18, "text": "alice@example.test", "label": "EMAIL_ADDRESS"},
        ],
        "utility_terms": ["Python"],
    }
    labels = tmp_path / "labels.json"
    labels.write_text(json.dumps([record]), encoding="utf-8")

    class Finding:
        def __init__(self, start, end, entity_type):
            self.start, self.end, self.entity_type = start, end, entity_type

    def fake_analyze(source, custom=True):
        # Default B detects only the name; enhanced C detects both spans.
        findings = [Finding(alice_start, alice_start + 6, "PERSON")]
        if custom:
            findings.append(Finding(email_start, email_start + 18, "EMAIL_ADDRESS"))
        return findings

    def fake_redact(source, findings):
        result = source
        for finding in sorted(findings, key=lambda item: item.start, reverse=True):
            result = result[:finding.start] + f"[REDACTED_{finding.entity_type}]" + result[finding.end:]
        return result

    monkeypatch.setattr(evaluation, "analyze_text", fake_analyze)
    monkeypatch.setattr(evaluation, "redact_text", fake_redact)
    monkeypatch.setattr(evaluation, "privacy_gate", lambda safe: {
        "passed": "alice@example.test" not in safe,
        "reason": "test", "residual_count": 0 if "alice@example.test" not in safe else 1,
        "residual_types": [],
    })

    rows = evaluation.evaluate(labels, tmp_path / "overall.csv", tmp_path / "by_type.csv")
    by_name = {row["configuration"]: row for row in rows}
    assert by_name["A_no_filter"]["residual_labelled_pii_rate"] == 1.0
    assert by_name["B_presidio_single_pass"]["residual_labelled_pii_rate"] == 0.5
    assert by_name["C_custom_two_pass"]["residual_labelled_pii_rate"] == 0.0
    assert by_name["C_custom_two_pass"]["f1"] == 1.0
    assert by_name["C_custom_two_pass"]["released_documents"] == 1
