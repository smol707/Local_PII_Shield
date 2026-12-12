# Updated build notes

This archive is based on the exact user-provided `Local_PII_Shield_30_Unique_Resumes_GUI_Upgrade.zip` project.

## Main changes
- Refreshed Streamlit navigation and visual styling; added Overview and Evaluation Lab pages.
- Kept the 30-profile / 90-file synthetic resume studio and added a 20–50 record labelled corpus size control.
- Corrected Ollama default to `llama3.2:3b`, added localhost `/api/tags` health/model discovery, missing-model guidance, safer JSON validation and clearer failures.
- AI analysis now uses the resume selected in the review panel, not the first resume that happened to pass.
- The resume and job description are independently scanned, redacted and second-pass validated before the local LLM call.
- Detection prefers proposal-specified spaCy `en_core_web_lg`, with `en_core_web_sm` fallback; if neither is installed, detection fails closed.
- Audit records include failed/blocked processing attempts without recording filenames, resume text or detected values.
- Evaluation UI runs A/B/C and displays overall and per-PII-type precision, recall, F1, residual labelled-PII leakage, utility retention, blocked documents and latency.
- Added proposal-mapped threat model/risk register and research deliverables tracker under `docs/`.
- Added Ollama tests, gateway tests, test path setup and updated Windows setup instructions, README and completion checklist.

## Verification performed in the build environment
- Python syntax compilation: passed for application, package modules and tests.
- Selected automated tests: 8 passed (TXT extraction, Ollama guard/default tests, prompt-injection pattern test and synthetic-resume generation tests).
- Full gateway/application integration suite could not be executed in this environment because Streamlit and Presidio packages are not installed and package installation was blocked by unavailable network access.
- The Ollama endpoint on the user's Windows machine could not be reached from this build environment. The app includes an in-app connection and installed-model check for verification after setup.

## First run on Windows
Run `setup_windows.ps1` from PowerShell in this project folder, activate `.venv`, then run `streamlit run app.py`. Install/run Ollama separately and pull `llama3.2:3b` if it is not already installed.

## Synthetic resume workflow update
- Moved **Synthetic resume studio** ahead of **Resume workspace** in the sidebar navigation.
- Changed the 30-profile demo generator to assign one randomly selected format (TXT, DOCX, or PDF) to each fictional resume.
- Saved generated demonstration files under `data/synthetic/` alongside (but with distinct filenames from) the labelled evaluation corpus.
- Updated the studio to show the TXT/DOCX/PDF distribution, provide an individual download for each resume, and bundle all 30 files into one ZIP.
- Kept `labels.json` and `synthetic_resume_*.txt` reserved for the labelled A/B/C evaluation dataset.


## v3 — privacy, content quality and evaluation corrections
- Replaced per-resume demo download controls with one **Download all 30 synthetic resumes** ZIP button.
- Expanded the 30 synthetic candidate profiles with distinct role-specific experience, education detail, accomplishments, projects, certifications and development entries; each profile is still saved in one randomly selected TXT, DOCX or PDF format under `data/synthetic/`.
- Added email and general profile/portfolio URL regex backstops, including `.test` synthetic addresses, to close the reported email-leak path.
- Preserved `6 years`-style experience durations and avoided NER over-redaction inside explicitly labelled core/technical skills sections. Direct identifier recognizers remain active.
- Blocked resumes are not offered for protected download and are excluded from batch protected ZIPs. Ollama re-runs the privacy gateway immediately before a request for both resume and job description.
- Added one-to-one span matching for evaluation metrics; residual PII leakage and utility retention are now calculated over released documents, with blocked documents reported separately.
- Bound Streamlit to `127.0.0.1` through `.streamlit/config.toml` and explicit startup guidance; do not bind to `0.0.0.0`.
- Added `START_HERE.md` with clean PowerShell commands on separate lines and no literal `\n` sequences.

## v3 verification in this build environment
- Python syntax compilation: passed.
- Automated tests: 13 passed.
- Synthetic generator tests: confirmed 30 distinct profiles, unique names and roles, and one TXT/DOCX/PDF format per candidate.
- Presidio/ spaCy live detection and actual Windows Ollama integration still require verification on the user's Windows machine after installing `requirements.txt` and the spaCy model.


## v4 — privacy-leak fixes, stronger injection guard, honest metrics (2026-12-09)

### Privacy fixes
- **Surname leak fixed.** v3 released "[REDACTED_PERSON] White" with a PASS when spaCy tagged only the first name. v4 extends name lines to the full name, finds the header name in the first three lines, propagates every detected name part through the document and splits PERSON spans at line breaks so a name never swallows the next field label.
- **Street address recognizer added** (e.g. "88 Harbord Street, Apt 4"); v3 released addresses unredacted.
- **Date of birth, Luhn-validated SIN, international phone numbers, obfuscated emails ("name at domain dot com"), social handles and profile URLs without https** are now detected.
- **Download filenames no longer leak the candidate's name.** Exports are named `protected_resume_01.pdf` etc. and DOCX/PDF author metadata is blanked (`src/pii_shield/export.py`).
- **Over-redaction fixed.** The entity policy no longer removes ORGANIZATION, LOCATION, NRP or DATE_TIME, so employers, cities, employment dates, job titles and skills stay for screening. Tech terms (SIEM, Splunk, PowerShell…) are allow-listed; job-title phrases are never treated as names.
- **Second-pass gate hardened.** Structural residue checks (email-like strings, long digit runs, profile domains) work even when Presidio rejects reserved domains such as `.test`; field labels and placeholders are ignored; any detector error blocks release (fail closed).

### Security fixes
- Prompt-injection guard rewritten: NFKC + zero-width-character normalisation, eight pattern families (ignore instructions/rubric, role hijack, chat markup, score and decision manipulation, addressing the AI, delimiter escape, exfiltration) and fewer false positives on normal resume wording ("act as point of contact", "upload client information").
- Resume and job description cannot close the prompt's data blocks (`neutralise_delimiters`).
- LLM output is schema-validated; any score, rank, recommendation or hire field, or any missing/extra key, is rejected.
- `.streamlit/config.toml`: bound to 127.0.0.1, 10 MB upload limit, telemetry off, Deploy button hidden.

### Evaluation fixes
- Precision and F1 report **N/A** (not 0) when a configuration predicts nothing (configuration A).
- Warm-up run before latency timing for B and C.
- Partial name leaks (e.g. only the surname survives) now count as leaks.
- Detection is matched by span overlap regardless of label, so a correct redaction under a different label is not counted as both a false positive and a miss.

### Maintenance
- Replaced deprecated `use_container_width` with `width="stretch"`; removed the Arrow conversion warning in Evaluation lab; removed an unused import.
- Tests now run the real Presidio + spaCy detector (no mocks) for names, addresses, emails, SIN, skills, dates and the gate (`tests/test_real_pipeline.py`), plus injection, LLM schema and export tests (`tests/test_security_export.py`).

### Research materials (added with v4.1.3, no change to the app)
- `research/ablation.py`: removes one component of configuration C at a time (name rules, allow-list, second pass), runs a fault-injection test (Presidio-default first pass + C's gate) and computes 95% bootstrap confidence intervals. Results in `research/results/ablation_results.json`.
- `research/scoring.py`: span scoring shared by the research scripts.
- `research/SUPPLEMENTARY_RESULTS.md` / `.pdf`: every supplementary table referred to in the report.

### v4.1.3 — stress-test fixes (DOCX header tables, degree abbreviations)
Found by running the gateway on a harder, independently generated stress corpus (62 development + 50 held-out resumes with six name-origin groups, referees, ALL-CAPS names, street addresses, SINs, dates of birth and DOCX/PDF renderings).
- **Privacy bug — DOCX header tables:** python-docx lists tables after all paragraphs, so a name typed in a header table ("Ananya Dhaliwal | email | phone") moved to the bottom of the extracted text and 2 of 10 DOCX resumes were released with the candidate's name. Extraction now reads page headers, then the body in document order (paragraphs and tables, including nested cells), then footers. The header-name rule also reads the part of a contact line before a separator ('|', '•', ' - ', tab). DOCX names released: 2 → 0.
- **Over-redaction:** degree abbreviations ("M.Sc", "B.Eng") were redacted as URLs, and software names (Xero, Git, Canva, Marketo, Databricks…) as PERSON. Degree abbreviations are no longer treated as URLs; 18 product names were added to the allow-list. Company names that are also surnames (Sage, Desjardins, Rogers) were deliberately *not* allow-listed. Held-out precision 0.853 → 0.968, utility 96.4% → 99.4%, still 0 PII released.
- A job-word filter must never hide a surname: "Cook" was tried and removed after it caused "Hunter Cook" to be released (regression test added).
- Primary 30-resume evaluation unchanged (C: 1.000 / 1.000 / 1.000, 0 leaked).
- Tests: **84 passed**.

### v4.1.2 — repeatable evaluation corpus
- **Bug (found by comparing Windows evaluation runs):** configuration B's numbers changed between runs (precision 0.284 → 0.282 → 0.291) although the code had not changed. Cause: *Generate / refresh 30 profiles* re-seeds the shared Faker instance, which detached it from the labelled-corpus seed, so the "fixed" corpus came out different whenever demo resumes had been generated earlier in the same app session.
- **Fix:** the labelled corpus now uses its own seeded Faker instance, so it is byte-for-byte identical every time (new regression test). Configuration C was 1.0 in every run, so no conclusion changes.
- **Reference results** (seed 1409430, 30 resumes, 150 labelled PII spans): A leaks 150/150; B precision 0.288, recall 0.640, F1 0.398, 54/150 leaked, utility 0.356; C precision 1.000, recall 1.000, F1 1.000, 0 leaked, utility 1.000, 0 blocked.
- After installing: click **Generate labelled corpus** once in the Synthetic studio, then run the evaluation.
- Tests: **80 passed**.

### v4.1.1 — on-screen text box fix
- **Bug (found in the Windows test run):** after scanning a new resume, the *Protected text* and *Original text* boxes could keep showing the previous resume, because the boxes were keyed by list position (resume #1) instead of by document. Downloads and Ollama always used the correct resume; only the on-screen box was stale.
- **Fix:** every box is now keyed by the document's random ID, so a new scan always shows its own text, and a revealed original never carries over to a different resume.
- Browser check: scan a DOCX resume, then the injection test file — the box shows the new resume, the warning appears, the original stays hidden until revealed again, and the download is `protected_resume_01.pdf`.

### v4.1.0 — sign-in and role-based access to original resumes
- **Sign-in required.** On first start the app asks you to create a **Privacy Officer** account; that account adds **Recruiter** accounts from *Audit & privacy → User management*.
- **Roles.** Recruiters see only Overview and Resume workspace: sanitized text, PII categories, Ollama analysis and protected downloads. The *Original* tab shows "Restricted". Privacy Officers also get the synthetic studio, evaluation lab, audit log and user management.
- **Revealing an original** needs the Privacy Officer's password again and a reason (redaction check, candidate request, incident, audit). It stays visible for 2 minutes and is written to the access log with username, document ID and reason — never the resume content.
- **Password storage:** salted PBKDF2-HMAC-SHA256, 600,000 iterations (OWASP Password Storage Cheat Sheet); constant-time comparison; minimum 12 characters with letters and numbers; must not contain the username.
- **Lockout:** 5 wrong passwords lock the account for 5 minutes. Unknown users and wrong passwords get the same message and the same hashing work, so attackers cannot tell which usernames exist.
- **Sessions:** 15 minutes of inactivity signs the user out; signing out clears all resume data held in the session.
- **Access log** (`data/access_log.jsonl`, shown on the Audit page): sign-ins, failed sign-ins, sign-outs, timeouts, original views and denials, user creation, disabling and password resets. Unknown usernames are logged as "(unknown)" in case someone typed a password into the username box.
- **Recovery tool:** `python manage_users.py list|add|reset|enable` (hidden password prompt) if every Privacy Officer is locked out.
- `data/users.json` and `data/access_log.jsonl` are local only and excluded from the submission ZIP.
- Tests: `tests/test_auth.py` (14 tests) — hashing, sign-in, identical error messages, lockout, disabled users, last-officer protection, weak passwords, reset, role permissions, idle timeout, access-log fields. Total: **79 passed**.
- Browser check: first-time setup, Recruiter sees 2 pages and "Restricted" on the Original tab, wrong step-up password denied and logged, correct password reveals the original for 2 minutes, sign-out clears the workspace.

### v4.0.2 fixes (after the second Windows test run)
- Evaluation-lab wording corrected: the corpus is automatically labelled by the generator, not manually labelled.
- Evaluation chart now starts at 0 with a fixed 0–1 scale for rates, readable A/B/C labels, and a note when a value is N/A.
- Demo resume summaries vary and keep role capitalisation ("SOC Analyst", not "soc analyst").
- Setup guide uses `python -m streamlit run app.py`, which works where Windows Application Control blocks `streamlit.exe`.

### v4.0.1 fixes (after the first Windows test run)
- City names in a `Location:` field (e.g. "Vaughan, ON", which is also a surname) are no longer treated as a person, so they stay in the resume and no longer block release. A candidate whose surname is Vaughan is still redacted.
- Postal codes written without a space (e.g. "B7K3A8") are now labelled CA_POSTAL_CODE instead of PERSON (they were already removed; only the label was wrong).
- Evaluation-lab tables no longer trigger an Arrow conversion warning.

### Verification performed (build environment, Presidio 2.2 + spaCy en_core_web_lg)
- `python -m pytest -q`: **65 passed**.
- Labelled corpus (30 resumes, 150 PII spans): configuration C recall 1.00, precision 1.00, F1 1.00, residual leakage 0.0%, utility retention 1.00, 0 blocked, mean 25 ms per resume (Linux build machine; Windows timing will differ). Configuration B: recall 0.64, precision 0.29, leakage 36%. The corpus is template-based, so perfect scores show the rules cover these templates, not that real resumes would score the same.
- 450 generated demo resumes (15 seeds): all released, 0 leaked names/emails/phones, 0 blocked.
- Browser check (Chrome): blocked resumes excluded from downloads, download named `protected_resume_01.pdf`, injection warning shows pattern names, no Deploy button, Evaluation lab runs without errors.
- Ollama calls were not run in this environment (no local Ollama); test them on the Windows machine with `llama3.2:3b`.
