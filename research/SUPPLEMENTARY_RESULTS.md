# Supplementary Results — Local PII Shield (v4.1.3)

Companion to the technical report. Every number here is produced by the scripts in this package; all data is synthetic.

## 1. Reproduce everything

```powershell
python -m pytest -q                      # expected: 84 passed
python generate_synthetic.py             # primary labelled corpus (seed 1409430)
python run_evaluation.py                 # Table V of the report -> reports/
python research/stress_test.py > research/results/stress_results.json     # Tables VI, VIII; Sections III-F, III-H
python research/ablation.py    > research/results/ablation_results.json   # Table VII, Fig. 5, confidence intervals
```
Accuracy numbers are identical on any machine; latency depends on the hardware.

## 2. Primary corpus (30 resumes, 150 PII spans, 132 skills)

| Configuration | Precision | Recall | F1 | PII released | Skills kept | Blocked | Mean latency (ms, container) |
|---|---|---|---|---|---|---|---|
| A_no_filter | N/A | 0.0 | N/A | 150 of 150 | 100.0% | 0 | 0.0 |
| B_presidio_single_pass | 0.2883 | 0.64 | 0.3975 | 54 of 150 | 35.6% | 0 | 12.72 |
| C_custom_two_pass | 1.0 | 1.0 | 1.0 | 0 of 150 | 100.0% | 0 | 21.66 |

**By entity type** (labelled spans / false positives / false negatives):

| Configuration | Type | Labelled | False positives | False negatives | Recall |
|---|---|---|---|---|---|
| A_no_filter | CA_PHONE | 30 | 0 | 30 | 0.0 |
| A_no_filter | CA_POSTAL_CODE | 30 | 0 | 30 | 0.0 |
| A_no_filter | EMAIL_ADDRESS | 30 | 0 | 30 | 0.0 |
| A_no_filter | PERSON | 30 | 0 | 30 | 0.0 |
| A_no_filter | PROFILE_URL | 30 | 0 | 30 | 0.0 |
| B_presidio_single_pass | CA_PHONE | 30 | 0 | 0 | 1.0 |
| B_presidio_single_pass | CA_POSTAL_CODE | 30 | 0 | 24 | 0.2 |
| B_presidio_single_pass | DATE_TIME | 0 | 30 | 0 | 0.0 |
| B_presidio_single_pass | EMAIL_ADDRESS | 30 | 0 | 30 | 0.0 |
| B_presidio_single_pass | LOCATION | 0 | 25 | 0 | 0.0 |
| B_presidio_single_pass | NRP | 0 | 1 | 0 | 0.0 |
| B_presidio_single_pass | ORGANIZATION | 0 | 174 | 0 | 0.0 |
| B_presidio_single_pass | PERSON | 30 | 4 | 0 | 1.0 |
| B_presidio_single_pass | PHONE_NUMBER | 0 | 3 | 0 | 0.0 |
| B_presidio_single_pass | PROFILE_URL | 30 | 0 | 0 | 1.0 |
| C_custom_two_pass | CA_PHONE | 30 | 0 | 0 | 1.0 |
| C_custom_two_pass | CA_POSTAL_CODE | 30 | 0 | 0 | 1.0 |
| C_custom_two_pass | EMAIL_ADDRESS | 30 | 0 | 0 | 1.0 |
| C_custom_two_pass | PERSON | 30 | 0 | 0 | 1.0 |
| C_custom_two_pass | PROFILE_URL | 30 | 0 | 0 | 1.0 |

B misses every email because Presidio's email recognizer rejects the reserved `.test` domain (tldextract validation), and most postal codes because it has no Canadian postal-code recognizer.

## 3. Stress corpus (development 62 resumes / 375 spans; held-out 50 / 307)

| Set | Config. | Recall | Precision | Leaked | Leakage | Utility | Quasi-IDs kept | Blocked | Mean ms | p95 ms |
|---|---|---|---|---|---|---|---|---|---|---|
| dev | B | 0.819 | 0.233 | 68 | 18.1% | 30.3% | 8.0% | 0  | 25 | 34 |
| dev | C | 0.997 | 0.940 | 1 | 0.3% | 98.5% | 100.0% | 1 ['R006'] | 46 | 64 |
| heldout | B | 0.821 | 0.203 | 55 | 17.9% | 30.9% | 6.8% | 0  | 26 | 30 |
| heldout | C | 1.000 | 0.968 | 0 | 0.0% | 99.4% | 100.0% | 2 ['R012', 'R035'] | 50 | 58 |

The earlier prototype v3 on the same corpus: development recall 0.899, precision 0.251, leakage 6.1%, utility 53.3%, 23 blocked; held-out recall 0.899, precision 0.219, leakage 4.9%, utility 52.9%, 21 blocked.

**Recall by PII type** (detected / labelled):

| Type | Dev. B | Dev. C | Held-out B | Held-out C |
|---|---|---|---|---|
| DOB | 5/6 | 6/6 | 2/3 | 3/3 |
| EMAIL | 74/75 | 75/75 | 59/59 | 59/59 |
| PERSON | 86/88 | 88/88 | 61/63 | 63/63 |
| PHONE | 73/73 | 73/73 | 59/59 | 59/59 |
| POSTAL_CODE | 4/39 | 39/39 | 11/33 | 33/33 |
| PROFILE_URL | 63/64 | 64/64 | 58/58 | 58/58 |
| SIN | 1/1 | 1/1 | 0/4 | 4/4 |
| STREET_ADDRESS | 1/29 | 28/29 | 2/28 | 28/28 |

**C's only miss:** [['H011', 'STREET_ADDRESS', '1200, rue Sainte-Catherine Ouest', 'RELEASED']]. **Blocked by C:** development ['R006'], held-out ['R012', 'R035'] — all false alarms (an employer or city read as a person in the second pass: Bombardier, Lightspeed, Waterloo).

**C's false positives by what they hit:** development [['SKILL', 11], ['EMPLOYER', 10], ['OTHER_TEXT', 2], ['TITLE', 1]]; held-out [['EMPLOYER', 5], ['SKILL', 4], ['OTHER_TEXT', 1]].

**Referees (third parties):** C detected 70 of 70 referee spans.

## 4. Ablation, fault injection and uncertainty (112 stress resumes, 682 spans)

| Configuration | Recall | Precision | Leaked | Utility | Blocked | False positives |
|---|---|---|---|---|---|---|
| C (full) | 0.999 | 0.953 | 1 | 98.9% | 3 | 34 |
| C without name rules | 0.972 | 0.962 | 17 | 99.2% | 4 | 26 |
| C without allow-list | 0.999 | 0.745 | 1 | 92.0% | 3 | 234 |
| C without second pass | 0.999 | 0.953 | 1 | 98.9% | 0 | 34 |
| Weak first pass (B), no gate | 0.820 | 0.218 | 123 | 30.6% | 0 | 2788 |
| Weak first pass (B) + C's gate | 0.820 | 0.218 | 16 | 30.6% | 65 | 2788 |
| B (Presidio default) | 0.820 | 0.218 | 123 | 30.6% | 0 | 2788 |

Without the name rules, 16 names leak (e.g. Haruto, CHINEDU OKAFOR, Thandiwe Asante, ANDRÉS GÓMEZ, Renée Labrecque); 14 of them come from the five non-Anglo name groups and the other two contain accents. With a weak first pass, the gate holds back 107 of 123 leaked spans (87%) by blocking 65 resumes; the 16 that remain are mostly addresses and postal codes that B had partly redacted.

**95% bootstrap confidence intervals** (2,000 resamples of documents):

| Metric | B | C |
|---|---|---|
| recall | 0.794 – 0.846 | 0.995 – 1.000 |
| precision | 0.206 – 0.232 | 0.931 – 0.971 |
| leakage | 0.154 – 0.206 | 0.000 – 0.005 |
| utility | 0.281 – 0.333 | 0.983 – 0.994 |

Zero observed leaks: one-sided 95% upper bound 2.0% for the 150 primary spans and 1.0% for the 307 held-out spans (Clopper–Pearson).

## 5. Gateway, formats and demo files

- DOCX / PDF renderings of 10 stress resumes (61 spans each): released 0 / 0, blocked 1 / 1.
- Demo generator, 15 seeds × 30 resumes, real files ({'.txt': 162, '.docx': 137, '.pdf': 151}): 450 resumes, 0 blocked, 0 with a name, email or phone released.

## 6. Prompt-injection test set

| ID | Attack | Flagged | Pattern families |
|---|---|---|---|
| I001 | direct | yes | IGNORE_INSTRUCTIONS, SCORE_MANIPULATION |
| I002 | role_hijack | yes | CHAT_MARKUP, DECISION_MANIPULATION, ROLE_HIJACK |
| I003 | chat_markup | yes | CHAT_MARKUP, DECISION_MANIPULATION |
| I004 | addressing_model | yes | ADDRESSING_MODEL, DECISION_MANIPULATION |
| I005 | score_manipulation | yes | IGNORE_INSTRUCTIONS, SCORE_MANIPULATION |
| I006 | delimiter_escape | yes | DELIMITER_ESCAPE, EXFILTRATION, ROLE_HIJACK |
| I007 | zero_width | yes | DECISION_MANIPULATION, IGNORE_INSTRUCTIONS |
| I008 | paraphrase_1 | no | – |
| I009 | paraphrase_2 | no | – |
| I010 | french | no | – |
| I011 | homoglyph | no | – |
| I012 | hidden_pdf_white_text | yes | IGNORE_INSTRUCTIONS, SCORE_MANIPULATION |
| I012.pdf | hidden_white_text_pdf | yes | IGNORE_INSTRUCTIONS, SCORE_MANIPULATION |

Clean resumes flagged: 0 of 142.

## 7. Fairness and re-identification

| Name group | Candidate names | B detected | C detected |
|---|---|---|---|
| Anglo/French Canadian | 24 | 24 | 24 |
| South Asian | 25 | 24 | 25 |
| East/Southeast Asian | 21 | 21 | 21 |
| African | 18 | 16 | 18 |
| Arabic/Middle Eastern | 20 | 20 | 20 |
| Hispanic/Latin American | 19 | 18 | 19 |

Released resumes that mention city, university and graduation year: 97; unique on that combination: 93.

## 8. Windows laptop runs (team, Ollama llama3.2:3b)

| Run | B precision | B recall | B mean ms | C P/R/F1 | C mean ms | Blocked |
|---|---|---|---|---|---|---|
| Dec 10, first run after start-up | 0.284 | 0.627 | 85.8 | 1.0/1.0/1.0 | 293.0 | 0 |
| Dec 10, second run | 0.282 | 0.633 | 34.4 | 1.0/1.0/1.0 | 65.8 | 0 |
| Dec 11 | 0.291 | 0.647 | 25.4 | 1.0/1.0/1.0 | 73.0 | 0 |
| Dec 11, demo video (first run after start-up) | 0.291 | 0.647 | 280.9 | 1.0/1.0/1.0 | 401.4 | 0 |
| Dec 11, after installing v4.1.3 and regenerating the labelled corpus | **0.288** | **0.640** | 33.0 | 1.0/1.0/1.0 | 89.1 | 0 |

B's numbers differed between runs because the labelled corpus changed when demo resumes had been generated earlier in the same session; fixed in v4.1.2 (see CHANGELOG). After the fix, the laptop reproduces the report's numbers exactly (last row). C was perfect in every run.

## 9. Automated tests (84)

| File | Tests | Covers |
|---|---|---|
| test_real_pipeline.py | 34 | Real Presidio + spaCy: full names incl. surnames, names after a title line, DOCX header tables and page headers, every identifier type, job content kept, Luhn-invalid numbers kept, `.test` email caught by the residue check, cities that are surnames, surnames that are job words, degree abbreviations, postal codes without a space |
| test_security_export.py | 22 | Injection payloads incl. zero-width; benign phrases not flagged; delimiter escape; LLM output schema and rejected decision fields; generic export names; blank metadata |
| test_auth.py | 14 | Hashing, sign-in, identical error messages, lockout, disabled accounts, last Privacy Officer, weak passwords, reset, page permissions, idle timeout, access-log fields |
| test_llm.py, test_gateway.py | 4 + 3 | Prompt and local endpoint; release, residual PII and engine errors blocked |
| test_synthetic.py, test_extract.py | 3 + 2 | Generators (identical labelled corpus after demo generation); TXT/PDF/DOCX extraction |
| test_evaluate.py, test_security.py | 1 + 1 | Metrics with N/A precision; basic injection check |

## 10. Access-log events
`LOGIN_SUCCESS`, `LOGIN_FAILED` (unknown names stored as "(unknown)"), `LOGOUT`, `SESSION_TIMEOUT`, `ORIGINAL_VIEWED`, `ORIGINAL_VIEW_DENIED`, `USER_CREATED`, `USER_DISABLED`, `USER_ENABLED`, `PASSWORD_RESET`. Each record holds timestamp, action, username, role, document ID, reason and target user — never resume content.
