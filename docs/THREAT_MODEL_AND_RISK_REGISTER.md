# Local PII Shield — Threat Model and Risk Register

> Scope: academic proof-of-concept using synthetic resumes only. This document is a working threat-model record, not a production security assessment.

## 1. Assets and security objectives

| Asset | Classification | Security objective |
|---|---|---|
| Original uploaded resume bytes and extracted text | Sensitive test data | Keep on the local workstation; do not send to hosted services |
| Sanitized resume text | De-identified but potentially re-identifiable | Release only after second-pass validation |
| PII findings and typed placeholders | Sensitive processing metadata | Show only what is needed for review; do not log original values |
| Ollama prompt and response | Local model input/output | Keep endpoint bound to loopback; constrain prompt and output |
| Audit events | Operational metadata | Record counts, categories and outcomes only |
| Synthetic labels and evaluation results | Research data | Preserve reproducibility and document measurement limits |

## 2. Trust boundaries and data flow

The primary trust boundary is the local machine. Original resumes must not leave it. The application extracts TXT, selectable-text PDF or DOCX locally, detects and redacts PII, then performs a second scan. Only a passing sanitized resume and independently validated sanitized job description may cross the application-to-local-Ollama boundary. A failed scan or unavailable detector results in blocking and manual review. The local Ollama service should listen only on `127.0.0.1:11434`.

```mermaid
flowchart TD
  A[Upload TXT / PDF / DOCX] --> B[Local text extraction]
  B --> C[Presidio + spaCy + Canadian rules]
  C --> D[Typed redaction]
  D --> E[Second-pass validation]
  E --> F{Detector ready and no residual PII?}
  F -- No --> G[Block release]
  G --> H[Metadata-only audit + manual review]
  F -- Yes --> I[Injection guard and untrusted-data delimiters]
  I --> J[Local Ollama JSON summary]
  J --> K[Human recruiter review]
```

## 3. Threat scenarios and controls

| Threat | Example / impact | Prototype controls | Residual limitation / evidence to collect |
|---|---|---|---|
| Direct PII disclosure | Email, phone, name or profile link reaches LLM | Presidio, spaCy, Canadian regex recognizers, typed redaction, second scan | False negatives; per-type recall and residual leakage CSV |
| Detector outage or misconfiguration | NLP engine unavailable but processing continues | Fail-closed behavior; failed attempt audit event | Verify with automated failure-injection test |
| Prompt injection in resume | Embedded text tells model to ignore rules or disclose prompts | Phrase-pattern warning, explicit untrusted-data delimiters, constrained JSON response | Phrase matching is incomplete; run benign injection test cases and record results |
| Re-identification via quasi-identifiers | Employer, rare project, dates or location combination identifies a person | Risk disclosure, minimize unnecessary details, human review | No guarantee of anonymity; qualitative fairness and proxy review |
| Over-redaction | Skills or experience removed, reducing utility | Preserve non-PII text; measure labelled utility-term retention | Inspect false positives and utility trade-offs |
| Under-redaction | Unusual name/address format remains | Custom Canadian patterns and second pass | Manually review false negatives and hard cases |
| Unsafe hiring automation | Model output used as ranking or rejection decision | Prompt forbids hiring decisions; UI requires human review | Governance and organizational controls remain outside prototype |
| Audit data leakage | Raw resume values appear in logs | Metadata-only audit schema; no source filename or text | Inspect generated JSONL records during demo |
| Network exposure of local model | Ollama API reachable from LAN | App calls loopback address only | Confirm Ollama daemon is not exposed on external interfaces |

## 4. Data classification and handling rules

- **Direct identifiers:** names, email addresses, phone numbers, postal addresses, government identifiers and profile URLs. Detect and replace with typed placeholders where recognized.
- **Online identifiers:** profile and account links. Replace with typed placeholders.
- **Sensitive information:** do not infer protected traits; do not use real applicant records in this research prototype.
- **Quasi-identifiers:** employers, dates, location combinations, unusual projects and rare credentials. These may remain after direct-identifier redaction; review and generalize when needed for the experiment.
- **Job-relevant content:** skills, qualifications and experience should be retained where possible and measured through utility retention.
- **Audit records:** retain file type, random document ID, timestamp, PII counts/types, gate outcome and injection-flag count only.

## 5. Required validation evidence

1. Positive detection examples for each supported PII category.
2. Negative examples for ordinary job-related terms to measure false positives.
3. Engine initialization failure must block release.
4. Residual PII after redaction must block release.
5. Prompt-injection strings are flagged and treated as untrusted content.
6. Audit output contains no filename, raw text or detected PII value.
7. Ollama request uses only gate-passed sanitized resume and independently validated sanitized job description.
8. Recruiter remains responsible for all employment decisions.

## 6. Known limitations

This prototype does not include authentication, role-based access, multi-user isolation, encrypted storage, malware scanning, secure deletion, production monitoring or a formal legal compliance assessment. PII removal is not anonymization. Regex matching is imperfect, prompt-injection phrase detection is not a complete defence, and human oversight is mandatory.
