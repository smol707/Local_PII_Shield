from pii_shield.gateway import privacy_gate


def test_gate_fails_closed_when_engine_unavailable(monkeypatch):
    import pii_shield.gateway as gateway
    def broken(*args, **kwargs):
        raise RuntimeError("engine unavailable")
    monkeypatch.setattr(gateway, "analyze_text", broken)
    result = privacy_gate("sanitized text")
    assert result["passed"] is False
    assert result["residual_count"] is None


def test_gate_blocks_residual_detection(monkeypatch):
    import pii_shield.gateway as gateway
    class Finding:
        entity_type = "EMAIL_ADDRESS"
        start = 0
        end = 5
    monkeypatch.setattr(gateway, "analyze_text", lambda *a, **k: [Finding()])
    result = privacy_gate("abcde")
    assert result["passed"] is False
    assert result["residual_count"] == 1


def test_release_predicate_requires_pass_and_nonempty_text():
    from pii_shield.gateway import release_allowed
    assert release_allowed({"passed": True}, "skills and experience")
    assert not release_allowed({"passed": False}, "skills and experience")
    assert not release_allowed({"passed": True}, "  ")
