# Local PII Shield — Research Deliverables Tracker

This tracker maps the project implementation to the uploaded project proposal. It distinguishes software functions from research/reporting work that still requires the project team to review evidence and write conclusions.

| Proposal requirement | Project location / evidence | Status to verify on the team's Windows machine |
|---|---|---|
| Local TXT, selectable PDF and DOCX extraction | `src/pii_shield/extract.py`; Resume Workspace | Run format-specific tests |
| Presidio, spaCy and custom Canadian recognizers | `src/pii_shield/detector.py` | Install NLP model and validate each recognizer |
| Typed redaction | `src/pii_shield/redaction.py` | Inspect sanitized examples |
| Second-pass validation and fail-closed gateway | `src/pii_shield/gateway.py` | Test residual PII and detector outage |
| Metadata-only audit | `src/pii_shield/audit.py` | Inspect `data/audit.jsonl` |
| Prompt-injection tests | `src/pii_shield/security.py`; `tests/test_security.py` | Expand cases and document misses |
| Local Ollama analysis with JSON output | `src/pii_shield/llm.py`; Resume Workspace | Verify Ollama `/api/tags`, installed model and output |
| Human review; no automated hiring decision | Resume Workspace and prompt controls | Confirm in demo and report |
| 20–50 synthetic resumes with labelled PII spans | `src/pii_shield/synthetic.py`; Synthetic Studio | Generate chosen corpus size and manually spot-check labels |
| A/B/C comparison | `src/pii_shield/evaluate.py`; Evaluation Lab | Run all three configurations |
| Precision, recall and F1 by PII type | `reports/evaluation_by_pii_type.csv` | Review per-type metrics and errors |
| Residual leakage, utility retention, blocked documents and latency | `reports/evaluation.csv` | Interpret metrics against corpus and gateway behavior |
| Threat model and risk analysis | `docs/THREAT_MODEL_AND_RISK_REGISTER.md` | Team review and tailor to final implementation |
| Fairness and quasi-identifier limitations | Threat model; final report | Add evidence-based analysis; do not claim bias is eliminated |
| Final report and presentation | To be authored by project team | Use measured outputs, screenshots and limitations; do not invent results |

## Final report should include

1. Problem statement, scope and research questions.
2. Trust boundaries, data classification and threat model.
3. Architecture and working-model flow diagram.
4. Implementation details and environment/model versions.
5. Synthetic corpus design and label quality checks (labels are recorded automatically by the generator and spot-checked).
6. A/B/C methodology and metric definitions.
7. Overall and per-PII-type precision, recall, F1 and error analysis.
8. Residual leakage, utility retention, blocked-document count and latency.
9. Prompt-injection test cases and results.
10. Fairness, proxy-variable and quasi-identifier limitations.
11. Human-oversight requirements, recommendations and future work.
12. Reproducibility notes, screenshots, test results and appendices.

**Important:** the project code can generate evidence, but the team must inspect actual results and write conclusions. Do not present expected outcomes in the proposal as measured results.
