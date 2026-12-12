import re


def analyze_text(*args, **kwargs):
    """Lazy detector import keeps gateway unit tests independent of NLP installs."""
    from .detector import analyze_text as _analyze_text
    return _analyze_text(*args, **kwargs)


PLACEHOLDER = re.compile(r"\[REDACTED_[A-Z0-9_]+\]", re.IGNORECASE)

# Structural residue checks that do not depend on Presidio or spaCy, so a validator gap or an NLP
# miss in the detector cannot let these identifiers through.
RESIDUE_PATTERNS = {
    "EMAIL_LIKE": re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"),
    "LONG_DIGIT_RUN": re.compile(r"(?<!\d)(?:\d[\s().-]?){9,}\d(?!\d)"),
    "PROFILE_DOMAIN": re.compile(r"(?i)\b(?:linkedin\.com|github\.com|gitlab\.com|kaggle\.com)/\S+"),
    "DOMAIN_FRAGMENT": re.compile(r"(?i)\b(?:at|\[at\])\s+[\w-]+\s+(?:dot|\[dot\])\s+(?:com|ca|me|net|org|io|dev)\b"),
}

# Field labels that NER sometimes reports once their value has been replaced by a placeholder.
FIELD_LABELS = {"email", "e-mail", "phone", "profile", "location", "address", "linkedin", "github",
                "name", "sin", "portfolio", "website", "contact"}


def privacy_gate(sanitized_text: str):
    """
    Second-pass scan. If detection cannot run or any configured identifier
    remains, release is denied. Placeholders are not treated as PII.
    """
    try:
        residual = analyze_text(sanitized_text, custom=True)
    except Exception as exc:
        return {"passed": False, "reason": f"PII engine error: {type(exc).__name__}",
                "residual_count": None, "residual_types": []}
    placeholders = [(m.start(), m.end()) for m in PLACEHOLDER.finditer(sanitized_text)]
    # Ignore detector matches fully contained in a typed redaction token, but
    # never ignore a match that extends beyond a placeholder into leaked text.
    residual = [
        r for r in residual
        if not any(start <= r.start and r.end <= end for start, end in placeholders)
        and sanitized_text[r.start:r.end].strip(" :").casefold() not in FIELD_LABELS
    ]
    types = {r.entity_type for r in residual}
    masked = PLACEHOLDER.sub(lambda m: " " * len(m.group()), sanitized_text)
    for name, pattern in RESIDUE_PATTERNS.items():
        if pattern.search(masked):
            types.add(name)
    count = len(residual) + len(types - {r.entity_type for r in residual})
    return {
        "passed": count == 0,
        "reason": "No detectable residual PII" if count == 0 else "Residual PII detected",
        "residual_count": count,
        "residual_types": sorted(types),
    }


def release_allowed(gate: dict, sanitized_text: str) -> bool:
    """Single release predicate shared by download and LLM paths."""
    return bool(gate and gate.get("passed") is True and sanitized_text and sanitized_text.strip())
