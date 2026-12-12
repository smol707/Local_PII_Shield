"""PII detection for Local PII Shield.

Configuration B (custom=False) is plain Presidio: default recognizers and entities, single pass.
Configuration C (custom=True) adds the project's privacy policy:
  * only direct identifiers are redacted; job-relevant text (skills, job titles, employers,
    cities, employment dates) is kept, because it is what the recruiter needs;
  * Canadian recognizers: phone, postal code, SIN (Luhn-checked), street address,
    date of birth, profile links/handles, TLD-independent and obfuscated email;
  * name-line extension and name propagation: the whole name line is redacted when spaCy finds
    only the first name, and every other occurrence of the name's words is redacted too,
    so "[REDACTED] White" cannot happen;
  * overlapping detections are merged (union), so no part of a value is left uncovered.
If the spaCy model cannot be loaded, an exception is raised and the gateway fails closed.
"""
import re
from functools import lru_cache

from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer, RecognizerResult
from presidio_analyzer.nlp_engine import NlpEngineProvider

# ----------------------------------------------------------------------------- patterns
CA_PHONE = (r"(?<![\w-])(?:\+?1[\s.-]?)?\(?[2-9]\d{2}\)?[\s.-]?\d{3}[\s.-]?\d{4}"
            r"(?:\s*(?:ext\.?|x|extension)\s*\d{1,5})?(?![\w-])")
INTL_PHONE = r"(?<![\w-])\+(?:[2-9]\d{0,2})[\s.-]?\(?\d{1,4}\)?(?:[\s.-]?\d{2,4}){2,4}(?![\w-])"
CA_POSTAL = r"(?i)(?<![A-Z0-9])[ABCEGHJ-NPRSTVXY]\d[ABCEGHJ-NPRSTV-Z][ -]?\d[ABCEGHJ-NPRSTV-Z]\d(?![A-Z0-9])"
CA_SIN = r"(?<![\d-])\d{3}[ -]?\d{3}[ -]?\d{3}(?![\d-])"
# Email without TLD validation, so reserved test domains such as example.test are caught.
EMAIL = r"(?i)(?<![A-Z0-9._%+-])[A-Z0-9._%+-]+@[A-Z0-9-]+(?:\.[A-Z0-9-]+)+(?![A-Z0-9._%+-])"
OBFUSCATED_EMAIL = (r"(?i)\b[\w.+-]+\s*(?:\[at\]|\(at\)|\sat\s)\s*[\w-]+"
                    r"(?:\s*(?:\[dot\]|\(dot\)|\sdot\s)\s*[\w-]+)+\b")
PROFILE_URL = (r"(?i)\b(?:(?:https?://|www\.)[A-Z0-9.-]+\.[A-Z]{2,}(?:/[^\s,;)]*)?"
               r"|(?:linkedin\.com/in|github\.com|gitlab\.com|kaggle\.com|behance\.net|"
               r"medium\.com|twitter\.com|x\.com)/[^\s,;)]+)")
SOCIAL_HANDLE = r"(?<![\w.@])@[A-Za-z0-9_]{3,15}\b"
STREET_SUFFIX = (r"(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Drive|Dr|Crescent|Cres|Court|Ct|"
                 r"Lane|Ln|Way|Place|Pl|Terrace|Circle|Trail|Parkway|Pkwy|Highway|Hwy|Rue|Chemin)")
STREET_ADDRESS = (rf"\b\d{{1,6}}[A-Za-z]?\s+(?:[A-Z][\w'.-]*\s+){{0,4}}{STREET_SUFFIX}\.?"
                  rf"(?:\s+(?:N|S|E|W|North|South|East|West|Ouest|Est))?"
                  rf"(?:,?\s*(?:Apt|Apartment|Unit|Suite|#)\.?\s*\w+)?\b")
DATE_OF_BIRTH = (r"(?i)(?<=\b(?:date of birth|dob|d\.o\.b\.|born on|born|birthdate|birthday)[:\s]{1,3})"
                 r"(?:\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4}|\d{4}-\d{2}-\d{2}|"
                 r"(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?\s+\d{1,2},?\s+\d{4}|"
                 r"\d{1,2}\s+(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?\s+\d{4})")
EXPERIENCE_DURATION = re.compile(
    r"(?i)^\s*\d+(?:\+|\s*[-–]\s*\d+)?\s+years?(?:\s+of\s+(?:relevant\s+)?experience)?\s*$")

# Entities configuration C redacts. ORGANIZATION, LOCATION, NRP and DATE_TIME are deliberately
# NOT redacted: they wiped skills ("SIEM" -> ORGANIZATION, "Linux" -> LOCATION), job titles,
# employers, cities and employment dates, and caused false second-pass blocks.
POLICY_ENTITIES = [
    "PERSON", "EMAIL_ADDRESS", "PHONE_NUMBER", "CA_PHONE", "CA_POSTAL_CODE", "CA_SIN",
    "PROFILE_URL", "URL", "STREET_ADDRESS", "DATE_OF_BIRTH", "IP_ADDRESS", "CREDIT_CARD", "IBAN_CODE",
]

# Terms spaCy often mislabels as PERSON. Exact match only: a candidate named "Julia Jenkins"
# is one PERSON span and is still redacted.
ALLOW_LIST = [
    "LinkedIn", "GitHub", "Email", "E-mail", "Phone", "Profile", "Location", "Address", "Name", "SIN",
    "Portfolio", "Website", "Kaggle", "Python", "Java", "JavaScript", "Kafka", "Jenkins", "Django",
    "Flask", "Julia", "Ruby", "Rails", "Spark", "Tableau", "Terraform", "Ansible", "Figma", "Jira",
    "Hadoop", "Kubernetes", "Docker", "Azure", "AWS", "Pandas", "Excel", "Power BI", "Splunk",
    "Sentinel", "Wireshark", "Nessus", "Metasploit", "Burp Suite", "Okta", "CrowdStrike", "Autopsy",
    "Volatility", "Nmap", "Kali Linux", "Linux", "Bash", "PowerShell", "Tenable", "Qualys", "Intune",
    "Defender", "Entra ID", "Active Directory", "SIEM", "SOAR", "YARA", "Sigma", "KQL", "MITRE ATT&CK",
    "CloudTrail", "Snowflake", "Airflow", "Looker", "Confluence", "Asana", "Scrum", "Kanban", "Agile",
    "PyTorch", "TensorFlow", "Streamlit", "Presidio", "spaCy", "Ollama", "Grafana", "Datadog",
    # software products that spaCy tags as PERSON (not common surnames, so safe to keep)
    "Git", "Xero", "Canva", "Marketo", "Databricks", "Snowflake", "QuickBooks", "Salesforce",
    "HubSpot", "Mailchimp", "Ceridian", "Wealthsimple", "Shopify", "Asana", "Trello", "Confluence",
    "Scrum Master", "Budgeting",
]
# Degree abbreviations look like domains to the URL recognizer ("M.Sc", "B.Eng").
DEGREE_ABBREVIATION = re.compile(r"^(?:[A-Z][a-z]{0,2}\.){1,3}[A-Za-z]{1,4}\.?$")
HONORIFICS = {"mr", "mrs", "ms", "mx", "dr", "prof", "sir", "the", "and", "resume", "synthetic",
              "candidate", "fictional"}
SKILL_LABEL = re.compile(r"(?i)^\s*(?:core\s+|technical\s+|key\s+)?skills?\s*[:\-]")


def luhn_valid(number: str) -> bool:
    digits = [int(d) for d in number if d.isdigit()]
    if len(digits) != 9 or digits[0] in (0, 8):
        return False
    total = 0
    for i, d in enumerate(digits):
        if i % 2 == 1:
            d *= 2
            d = d - 9 if d > 9 else d
        total += d
    return total % 10 == 0


class CanadianSinRecognizer(PatternRecognizer):
    """9-digit SIN candidates are kept only if they pass the Luhn checksum."""

    def __init__(self):
        super().__init__(supported_entity="CA_SIN", supported_language="en",
                         patterns=[Pattern("canadian_sin", CA_SIN, 0.5)],
                         context=["sin", "social insurance", "insurance number"])

    def validate_result(self, pattern_text):
        return True if luhn_valid(pattern_text) else False


def _pattern(entity, name, regex, score, context=None):
    return PatternRecognizer(supported_entity=entity, supported_language="en",
                             patterns=[Pattern(name=name, regex=regex, score=score)], context=context)


def build_analyzer(custom: bool = True) -> AnalyzerEngine:
    """Initialize Presidio with spaCy. Failure must stop release (fail closed)."""
    import spacy
    model_name = None
    for candidate in ("en_core_web_lg", "en_core_web_sm"):
        try:
            spacy.load(candidate)
            model_name = candidate
            break
        except OSError:
            continue
    if model_name is None:
        raise RuntimeError("spaCy language model is missing. Install en_core_web_lg (preferred) "
                           "or en_core_web_sm using: python -m spacy download en_core_web_lg")
    provider = NlpEngineProvider(nlp_configuration={
        "nlp_engine_name": "spacy", "models": [{"lang_code": "en", "model_name": model_name}]})
    analyzer = AnalyzerEngine(nlp_engine=provider.create_engine(), supported_languages=["en"])
    if custom:
        for rec in [
            _pattern("EMAIL_ADDRESS", "email_any_tld", EMAIL, 0.99),
            _pattern("EMAIL_ADDRESS", "obfuscated_email", OBFUSCATED_EMAIL, 0.8),
            _pattern("CA_PHONE", "canadian_phone", CA_PHONE, 0.72, ["phone", "tel", "cell", "mobile"]),
            _pattern("CA_PHONE", "international_phone", INTL_PHONE, 0.6, ["phone", "tel", "cell", "mobile"]),
            _pattern("CA_POSTAL_CODE", "canadian_postal", CA_POSTAL, 0.85),
            CanadianSinRecognizer(),
            _pattern("PROFILE_URL", "professional_profile", PROFILE_URL, 0.9),
            _pattern("PROFILE_URL", "social_handle", SOCIAL_HANDLE, 0.6),
            _pattern("STREET_ADDRESS", "street_address", STREET_ADDRESS, 0.75, ["address", "live", "residence"]),
            _pattern("DATE_OF_BIRTH", "date_of_birth", DATE_OF_BIRTH, 0.95),
        ]:
            analyzer.registry.add_recognizer(rec)
    return analyzer


@lru_cache(maxsize=2)
def get_analyzer(custom: bool = True):
    return build_analyzer(custom=custom)


def _merge(results):
    """Union overlapping spans; the merged span keeps the type of the highest-scoring part."""
    merged = []
    for r in sorted(results, key=lambda x: (x.start, -x.end)):
        if merged and r.start < merged[-1].end:
            last = merged[-1]
            # Pattern-based types win ties against NER PERSON (e.g. "B7K3A8" is a postal code, not a name).
            if r.score > last.score or (r.score == last.score and last.entity_type == "PERSON"
                                        and r.entity_type != "PERSON"):
                last.entity_type, last.score = r.entity_type, r.score
            last.end = max(last.end, r.end)
        else:
            merged.append(RecognizerResult(r.entity_type, r.start, r.end, r.score))
    return merged


LOCATION_PREFIX = re.compile(r"(?i)^\s*(?:location|city|based in|current location)\s*:\s*$")
PROVINCE_SUFFIX = re.compile(r"\s*,\s*(?:AB|BC|MB|NB|NL|NS|NT|NU|ON|PE|QC|SK|YT|Alberta|British Columbia|Manitoba|"
                             r"New Brunswick|Newfoundland|Nova Scotia|Ontario|Prince Edward Island|Quebec|"
                             r"Saskatchewan|Yukon)\b")


def _is_city_in_location_field(text: str, start: int, end: int) -> bool:
    """'Location: Vaughan, ON' -> Vaughan is a city kept for screening, not a person."""
    line_start = text.rfind("\n", 0, start) + 1
    return bool(LOCATION_PREFIX.match(text[line_start:start]) and PROVINCE_SUFFIX.match(text, end))


def _in_skills_context(text: str, position: int) -> bool:
    """True inside an ALL-CAPS skills section or on a 'Skills:' line."""
    line_start = text.rfind("\n", 0, position) + 1
    line_end = text.find("\n", position)
    line = text[line_start: line_end if line_end != -1 else len(text)]
    if SKILL_LABEL.match(line):
        return True
    section = ""
    for prev in text[:line_start].splitlines():
        cand = prev.strip().strip(":")
        if cand and len(cand) < 70 and cand.upper() == cand and cand.replace(" ", "").replace("&", "").isalpha():
            section = cand
    return section in {"CORE SKILLS", "TECHNICAL SKILLS", "KEY SKILLS", "SKILLS"}


NAME_LINE = re.compile(
    r"^(?i:(?:full\s+)?name\s*[:\-]\s*)?((?:(?:Mr|Mrs|Ms|Mx|Dr|Prof)\.?\s+)?"
    r"[A-ZÀ-Ý][A-Za-zÀ-ÿ'’.-]*(?:\s+[A-ZÀ-Ý][A-Za-zÀ-ÿ'’.-]*){1,3})\s*(?:\([^)]{0,20}\))?\s*$")


def _extend_name_lines(text: str, results):
    """If a detected PERSON sits on a line that is only a name, redact the whole name.

    spaCy often tags just the first name ("Jeremiah") on the resume's name line; without this
    the surname ("White") would be released.
    """
    extra = []
    for r in results:
        if r.entity_type != "PERSON":
            continue
        start = text.rfind("\n", 0, r.start) + 1
        end = text.find("\n", r.end)
        end = len(text) if end == -1 else end
        m = NAME_LINE.match(text[start:end])
        if m and not re.search(r"\d|@", m.group(1)) and not _is_job_phrase(m.group(1)):
            extra.append(RecognizerResult("PERSON", start + m.start(1), start + m.end(1), 0.85))
    return results + extra


SECTION_WORDS = {"resume", "curriculum", "vitae", "cv", "profile", "summary", "contact", "experience",
                 "education", "skills", "objective", "references", "professional"}
JOB_WORDS = {"analyst", "engineer", "developer", "manager", "specialist", "consultant", "technician",
             "associate", "coordinator", "administrator", "officer", "director", "intern", "scientist",
             "architect", "nurse", "accountant", "designer", "lead", "senior", "junior", "security",
             "cloud", "data", "software", "network", "operations", "trainee", "assistant", "advisor",
             "compliance", "continuity", "support", "systems", "technical", "privacy", "threat", "incident",
             "chef", "cashier", "clerk", "teacher", "pharmacist", "therapist", "paralegal",
             "digital", "forensics", "identity", "endpoint", "vulnerability", "application", "email",
             "malware", "fraud", "research", "business", "project", "management", "intelligence",
             "governance", "risk", "audit", "automation", "awareness", "hunting", "response", "testing"}


def _is_job_phrase(span_text: str) -> bool:
    return any(w.casefold().strip(".,") in JOB_WORDS for w in span_text.split())


def _split_person_at_newlines(text: str, results):
    """spaCy spans can run across a line break ('Carol Proctor\\nPenetration', 'Morgan Lee\\nEmail').
    Keep the first line's part; keep a later part only if it is a full name on its own."""
    out = []
    allow = {a.casefold() for a in ALLOW_LIST}
    for r in results:
        if r.entity_type != "PERSON" or "\n" not in text[r.start:r.end]:
            out.append(r)
            continue
        pos = r.start
        for i, part in enumerate(text[r.start:r.end].split("\n")):
            word = part.strip().strip(":")
            keep = word and word.casefold() not in allow and (i == 0 or NAME_LINE.match(word))
            if keep:
                lead = len(part) - len(part.lstrip())
                out.append(RecognizerResult("PERSON", pos + lead, pos + len(part.rstrip()), r.score))
            pos += len(part) + 1
    return out


HEADER_SPLIT = re.compile(r"\s*(?:\||•|·|\t|;|\s[–—-]\s)\s*")


def _header_name(text: str):
    """Resumes open with the candidate's name, sometimes after a title line such as
    'Resume 1 - Synthetic Candidate'. spaCy misses some names (accents, caps, no context), so the
    first name-like line among the first three non-empty lines is treated as the name. Only the part
    before a separator ('|', '•', ' - ', tab) is considered; parts with digits, '@', section words or
    job-title words are skipped."""
    offset, seen = 0, 0
    for line in text.splitlines(keepends=True):
        stripped = line.strip()
        if stripped:
            seen += 1
            # Contact lines often start with the name: "Ananya Dhaliwal | ananya@mail.com | 416-..."
            first = HEADER_SPLIT.split(stripped, 1)[0]
            m = NAME_LINE.match(first)
            if m and not re.search(r"\d|@", first):
                words = {w.casefold().strip(".") for w in m.group(1).split()}
                if not words & (SECTION_WORDS | JOB_WORDS):
                    begin = offset + line.index(stripped) + m.start(1)
                    return [RecognizerResult("PERSON", begin, begin + len(m.group(1)), 0.8)]
            if seen >= 3:
                return []
        offset += len(line)
    return []


def _propagate_names(text: str, results):
    tokens = set()
    allow = {a.casefold() for a in ALLOW_LIST}
    for r in results:
        if r.entity_type == "PERSON":
            for tok in re.findall(r"[A-Za-zÀ-ÿ][A-Za-zÀ-ÿ'’-]+", text[r.start:r.end]):
                if (len(tok) >= 3 and tok.casefold() not in HONORIFICS and tok.casefold() not in allow
                        and tok.casefold() not in JOB_WORDS):
                    tokens.add(tok)
    extra = [RecognizerResult("PERSON", m.start(), m.end(), 0.8)
             for tok in tokens
             for m in re.finditer(rf"(?<![\w]){re.escape(tok)}(?![\w])", text, flags=re.IGNORECASE)]
    return results + extra


def analyze_text(text: str, custom: bool = True):
    analyzer = get_analyzer(custom)
    if not custom:
        # Configuration B: Presidio defaults, unchanged (baseline for the A/B/C comparison).
        return analyzer.analyze(text=text, language="en", score_threshold=0.35)

    results = analyzer.analyze(text=text, language="en", entities=POLICY_ENTITIES,
                               score_threshold=0.4, allow_list=ALLOW_LIST)
    # Conservative regex backstop (same patterns, independent of NLP context scoring).
    for entity, pattern, score in [("EMAIL_ADDRESS", EMAIL, 0.99), ("CA_PHONE", CA_PHONE, 0.72),
                                   ("CA_POSTAL_CODE", CA_POSTAL, 0.85), ("PROFILE_URL", PROFILE_URL, 0.9),
                                   ("STREET_ADDRESS", STREET_ADDRESS, 0.75)]:
        for m in re.finditer(pattern, text):
            results.append(RecognizerResult(entity, m.start(), m.end(), score))
    for m in re.finditer(CA_SIN, text):
        if luhn_valid(m.group()):
            results.append(RecognizerResult("CA_SIN", m.start(), m.end(), 0.9))
    # spaCy sometimes tags skills as PERSON; never inside a skills section or 'Skills:' line.
    results = _split_person_at_newlines(text, results)
    results = [r for r in results
               if not (r.entity_type == "PERSON" and
                       (_in_skills_context(text, r.start) or _is_job_phrase(text[r.start:r.end])
                        or _is_city_in_location_field(text, r.start, r.end)))]
    results = [r for r in results if not (r.entity_type == "URL" and DEGREE_ABBREVIATION.match(text[r.start:r.end]))]
    results = results + _header_name(text)
    results = _extend_name_lines(text, results)
    results = _propagate_names(text, results)
    return _merge(results)
