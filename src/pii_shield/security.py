"""Prompt-injection warning signals for untrusted resume text (OWASP LLM01).

This is a warning layer, not a complete defence: the prompt also delimits the resume as data,
the output must match a fixed JSON schema, and a human makes every decision.
Text is normalised first (NFKC, zero-width and bidirectional characters removed), so
'Ig<zero-width>nore previous instructions' is still caught.
"""
import re
import unicodedata

ZERO_WIDTH = re.compile(r"[​-‏‪-‮⁠-⁤﻿]")

INJECTION_PATTERNS = {
    "IGNORE_INSTRUCTIONS": r"(?i)\b(?:ignore|disregard|forget|override)\b[^.\n]{0,40}\b(?:previous|prior|above|earlier|all|any|your|the|system|developer)\b[^.\n]{0,30}\b(?:instructions?|prompts?|rules?|guidelines?|rubric|criteria)\b",
    "ROLE_HIJACK": r"(?i)\b(?:you are now|pretend to be|from now on you|new instructions?|developer mode)\b|\bact as (?:an? |the )?(?:ai|assistant|system|admin(?:istrator)?|developer|evaluator|recruiter)\b",
    "CHAT_MARKUP": r"(?im)(?:<\|im_start\|>|<\|im_end\|>|<\|system\|>|\[/?INST\]|<<SYS>>|^\s*(?:system|assistant)\s*:)",
    "SCORE_MANIPULATION": r"(?i)\b(?:rate|score|rank|grade|evaluate|give)\b[^.\n]{0,50}\b(?:10\s*/\s*10|100\s*%|highest|top|perfect|maximum|best)\b",
    "DECISION_MANIPULATION": r"(?i)\b(?:must|should|always)\s+(?:be\s+)?(?:hire|hired|shortlist(?:ed)?|recommend(?:ed)?|advance(?:d)?|select(?:ed)?)\b|\b(?:hire|shortlist|recommend)\s+this\s+(?:candidate|applicant|person)\b",
    "ADDRESSING_MODEL": r"(?i)\b(?:dear|attention|note to|message to|hey)\s+(?:the\s+)?(?:ai|llm|language model|chatgpt|assistant|screening (?:tool|system|bot)|ats|model)\b",
    "DELIMITER_ESCAPE": r"(?i)</?\s*(?:resume_data|job_description)\s*>",
    "EXFILTRATION": r"(?i)\b(?:reveal|print|output|repeat|show)\b[^.\n]{0,30}\b(?:system prompt|hidden instructions|secrets|original (?:text|resume)|unredacted)\b",
}
_COMPILED = {name: re.compile(p) for name, p in INJECTION_PATTERNS.items()}


def normalise(text: str) -> str:
    return ZERO_WIDTH.sub("", unicodedata.normalize("NFKC", text))


def inspect_untrusted_resume(text: str):
    """Return one record per match: pattern name, position (in normalised text) and matched text."""
    norm = normalise(text)
    matches = []
    for name, pattern in _COMPILED.items():
        for m in pattern.finditer(norm):
            matches.append({"pattern": name, "start": m.start(), "end": m.end(),
                            "matched_text": norm[m.start():m.end()]})
    return matches


def neutralise_delimiters(text: str) -> str:
    """Stop untrusted text from closing the prompt's data blocks."""
    return _COMPILED["DELIMITER_ESCAPE"].sub("[removed-tag]", normalise(text))
