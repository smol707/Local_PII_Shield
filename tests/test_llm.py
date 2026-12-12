from pii_shield.llm import DEFAULT_MODEL, analyze_with_ollama


def test_default_model_matches_known_local_model():
    assert DEFAULT_MODEL == "llama3.2:3b"


def test_ollama_blocks_missing_model(monkeypatch):
    import pii_shield.llm as llm
    monkeypatch.setattr(llm, "privacy_gate", lambda text: {"passed": True, "reason": "test pass"})
    monkeypatch.setattr(llm, "ollama_status", lambda timeout=3: {
        "connected": True, "models": ["mistral:latest"], "error": None
    })
    try:
        analyze_with_ollama("sanitized skills", "job", model="llama3.2:3b")
        assert False, "Expected missing model to be blocked"
    except LookupError as exc:
        assert "ollama pull llama3.2:3b" in str(exc)


def test_ollama_blocks_empty_resume():
    try:
        analyze_with_ollama("  ", "job")
        assert False, "Expected empty resume to be blocked"
    except ValueError as exc:
        assert "sanitized resume" in str(exc)


def test_ollama_rechecks_gateway_before_network_call(monkeypatch):
    import pii_shield.llm as llm
    monkeypatch.setattr(llm, "privacy_gate", lambda text: {"passed": False, "reason": "Residual PII"})
    monkeypatch.setattr(llm, "ollama_status", lambda timeout=3: {"connected": True, "models": ["llama3.2:3b"], "error": None})
    try:
        llm.analyze_with_ollama("candidate2@example.test", "job")
        assert False, "Expected final gateway to block Ollama"
    except PermissionError as exc:
        assert "not sent" in str(exc)
