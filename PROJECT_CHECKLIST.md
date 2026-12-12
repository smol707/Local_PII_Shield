# Local PII Shield — project completion checklist

## Environment and local services
- [ ] Windows 10/11, Python 3.12 x64, virtual environment
- [ ] `pip install -r requirements.txt` succeeds
- [ ] spaCy `en_core_web_lg` installed (preferred by proposal)
- [ ] Presidio Analyzer and Anonymizer import successfully
- [ ] Ollama installed and running on `127.0.0.1:11434`
- [ ] `llama3.2:3b` installed, or another model explicitly selected

## Proposal workflow
- [ ] Upload TXT, selectable-text PDF and DOCX locally
- [ ] Extract text locally; reject empty, encrypted, oversized and unsupported files
- [ ] Detect PII using Presidio, spaCy and custom Canadian phone/postal/SIN/profile recognizers
- [ ] Redact with typed placeholders while retaining job-relevant content
- [ ] Run second-pass validation on sanitized text
- [ ] Fail closed if residual PII remains or the detection engine fails
- [ ] Keep blocked documents out of Ollama and protected downloads; show manual-review status
- [ ] Re-run the final privacy gate inside the Ollama module immediately before sending resume and job-description text
- [ ] Inspect untrusted resume text for instruction-like patterns and delimit it in the LLM prompt
- [ ] Send only gate-passed sanitized resume and independently sanitized job description to local Ollama
- [ ] Require structured JSON output; display human-review notice
- [ ] Write metadata-only audit events, including failed/blocked attempts

## Synthetic data and evaluation
- [ ] Generate 30 unique demonstration profiles with distinct skills, education, work experience, accomplishments, certifications and projects; each is saved in one randomly selected TXT, DOCX or PDF format under `data/synthetic/`
- [ ] Provide exactly one synthetic-library download button for the ZIP containing all 30 profiles
- [ ] Keep demonstration resumes separate from the labelled evaluation corpus (`synthetic_resume_*.txt` and `labels.json`)
- [ ] Generate separate 20–50 record labelled synthetic evaluation corpus
- [ ] Run A/B/C: no filtering, Presidio single pass, custom Canadian + second pass + fail-closed
- [ ] Report precision, recall, F1, residual labelled PII leakage, utility retention, blocked documents and latency
- [ ] Review false positives, false negatives, injection cases, quasi-identifiers and fairness limitations
- [ ] Export evaluation CSV and metadata-only audit log

## Verification and submission
- [ ] Run `python -m pytest -q` (84 tests passed in the v4 build environment; repeat on Windows after dependencies are installed)
- [ ] Demonstrate successful privacy-gate PASS and blocked residual-PII case
- [ ] Demonstrate Ollama local JSON summary
- [ ] Demonstrate audit log without source values
- [ ] Include threat model, architecture/data-flow, test results, evaluation charts and limitations
- [ ] Final report and presentation include human oversight and no automated hiring decisions

- [ ] Confirm Streamlit is bound to `127.0.0.1` only and cannot be opened from another Wi-Fi device

## Important limitations
This is an academic prototype for synthetic data. It is not production-ready, does not guarantee anonymity, and does not make hiring decisions. Scanned PDFs are not OCR processed. Prompt-injection phrase matching is only a warning signal. Authentication, multi-user isolation, encrypted storage, malware scanning and production controls are not implemented.
