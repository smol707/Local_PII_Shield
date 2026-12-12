# Local PII Shield
**Privacy-Preserving AI Recruitment: Local PII Detection and Redaction for LLM-Assisted Resume Screening**

A local-first academic proof of concept for synthetic resumes. It accepts TXT/PDF/DOCX resumes locally, creates 30 distinct synthetic demo candidates with one randomly selected TXT, DOCX, or PDF file per candidate under `data/synthetic/`, creates a separate labelled TXT-only evaluation corpus, and exports protected resumes as TXT/DOCX/PDF. It detects PII with Presidio + spaCy + Canadian custom recognizers, redacts it, performs a second scan, blocks on failure, and optionally sends only passed sanitized text to a local Ollama model.

> Research safety: use synthetic data only. This prototype is not a production hiring system, does not guarantee anonymity, and must not make hiring decisions.

## Reviewer guide (version 4.1.3)

| If you want to… | Go to |
|---|---|
| Install and run the prototype on Windows | `START_HERE.pdf` (step by step) or section 2 below |
| See that everything works | `python -m pytest -q` → **84 passed** |
| Use the app | `python -m streamlit run app.py` → http://127.0.0.1:8501. The first start asks you to create a **Privacy Officer** account; add a **Recruiter** under *Audit & privacy → User management*. |
| Reproduce the report's results | `research/SUPPLEMENTARY_RESULTS.md` section 1 (primary A/B/C, stress test, ablation) |
| Check every number in the report | `research/results/` (CSV and JSON) and `research/SUPPLEMENTARY_RESULTS.pdf` |
| See what changed and why | `CHANGELOG_UPDATED.md` |

> **Note on the demonstration video.** `Local_PII_Shield_Demo.mp4` was recorded on an earlier build of version 4, before the labelled evaluation corpus was given its own seeded generator. In the video, baseline B shows 0.291 precision, 0.647 recall and 53 leaked spans; this final version 4.1.3 gives 0.288, 0.640 and 54, the numbers in the report. Results for A and C (Local PII Shield) are identical, and the interface and features shown in the video are unchanged.

**Folder map**

| Path | Contents |
|---|---|
| `app.py` | Streamlit interface: Overview, Synthetic resume studio, Resume workspace, Evaluation lab, Audit & privacy; sign-in and roles |
| `src/pii_shield/` | `extract` (TXT/PDF/DOCX), `detector` (Presidio + spaCy + Canadian recognizers + name rules), `redaction`, `gateway` (second pass, fail closed), `security` (injection guard), `llm` (local Ollama + output validation), `export`, `audit` (audit and access logs), `auth` (accounts, roles), `synthetic`, `evaluate` |
| `tests/` | 84 automated tests (most run the real Presidio + spaCy pipeline) |
| `research/` | Stress corpus (112 labelled resumes, injection set, DOCX/PDF copies), `stress_test.py`, `ablation.py`, results and supplementary results |
| `generate_synthetic.py`, `run_evaluation.py`, `manage_users.py` | Command-line corpus generation, A/B/C evaluation, account recovery |
| `.streamlit/config.toml` | 127.0.0.1 only, telemetry off, 10 MB uploads |

All data in this package is synthetic. `data/users.json`, `data/audit.jsonl` and `data/access_log.jsonl` are created on first use and stay on your computer.

## 1. Requirements
- Windows 10/11
- Python 3.12 (64-bit)
- VS Code (recommended)
- Internet during initial package/model downloads
- 8 GB RAM minimum for the PII application; 16 GB recommended if running Ollama at the same time
- Ollama for local LLM analysis (optional for detection/redaction/evaluation)

## 2. Create the environment (PowerShell)
Open PowerShell in the project folder:

```powershell
py -3.12 --version
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip setuptools wheel
pip install -r requirements.txt
python -m spacy download en_core_web_lg
```

If PowerShell blocks activation for this terminal:
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

Verify Presidio and spaCy:
```powershell
python -c "import spacy; print(spacy.load('en_core_web_lg').meta['name'])"
python -c "from presidio_analyzer import AnalyzerEngine; print('Presidio import OK')"
```

## 3. Generate synthetic resumes

### 30 unique demonstration resumes

Open **Synthetic resume studio** (listed before **Resume workspace** in the sidebar) and select **Generate / refresh 30 profiles**. Each of the 30 fictional profiles has a distinct role, skills, education, experience details, achievement, project and professional-development entry. The studio creates 30 individually numbered fictional candidate profiles. Each candidate has distinct skills, education detail, work history, accomplishment, certification and project details. Each candidate is assigned one randomly selected format (TXT, DOCX, or PDF), and the generated file is saved under `data/synthetic/`:

- `resume_01.txt` or `resume_01.docx` or `resume_01.pdf`
- `resume_02.txt` or `resume_02.docx` or `resume_02.pdf`
- …
- `resume_30.txt` or `resume_30.docx` or `resume_30.pdf`

The format mix is shown in the studio. You can preview candidates in the studio. A single download button exports all 30 resumes in one ZIP, preserving each randomly assigned TXT, DOCX, or PDF format. These demo files are separate from the evaluation corpus files (`synthetic_resume_*.txt` and `labels.json`).
### Separate A/B/C evaluation corpus
```powershell
python generate_synthetic.py
```
This creates 30 unique, labelled TXT resumes under `data/synthetic/` and `labels.json` with ground-truth PII spans. The evaluation corpus is TXT-only so each candidate is counted once in the metrics; it is separate from the randomly formatted demonstration resumes. In **Synthetic resume studio**, choose an evaluation dataset size from 20–50 before generating the labelled corpus.

## 4. Run the application
```powershell
python -m streamlit run app.py
```
The project includes `.streamlit/config.toml` which binds Streamlit to `127.0.0.1` only. Open `http://127.0.0.1:8501` in your browser. Other devices on the Wi-Fi cannot connect through the app listener. Upload one or multiple generated synthetic resumes. The workspace supports batch scanning, a per-file privacy status table, a clear PII findings view, and protected downloads only for resumes that pass the second-pass gate. Blocked documents cannot be downloaded as approved output or sent to Ollama.

The normal pipeline is:
1. Extract document text locally.
2. Initialize Presidio/spaCy. If initialization fails, processing stops.
3. Detect PII and custom Canadian patterns.
4. Replace detections with typed placeholders.
5. Run the second scan.
6. If residual PII is found or the engine fails, block the LLM stage.
7. If the gate passes, optionally call Ollama on localhost.
8. Write a metadata-only audit event.

## 5. Set up Ollama (local LLM)
Install Ollama for Windows from https://ollama.com/download.
Then open a new PowerShell window and run:
```powershell
ollama --version
ollama pull llama3.2:3b
ollama run llama3.2:3b
```
Wait for the model to download. Exit the interactive chat with `/bye`. Ollama normally exposes its local API at `http://127.0.0.1:11434`.

Back in the application, the sidebar defaults to `llama3.2:3b` (the model previously tested successfully). Click **Check local connection** to see whether Ollama is running and which models are installed. The selected resume is re-validated immediately before Ollama is called; any residual PII or detector error blocks the request. The selected resume is analyzed only after its second-pass privacy gate succeeds; the job description is independently scanned and validated too. If your computer has limited RAM, enter another model that is already installed. Keep the Ollama endpoint on localhost; do not expose it to the network.

Test the local API:
```powershell
Invoke-RestMethod -Uri http://127.0.0.1:11434/api/tags -Method Get
```

## 6. Run the evaluation (A/B/C)
Generate data first:
```powershell
python generate_synthetic.py
```
Then:
```powershell
python run_evaluation.py
```
Results are written to `reports/evaluation.csv`.
- A: no redaction (synthetic data only).
- B: default Presidio recognizers, one-pass redaction.
- C: custom Canadian recognizers, redaction, second-pass gate and fail-closed blocking.

Metrics include overall and per-PII-type precision, recall and F1 using one-to-one overlap matching (each detected span can match at most one labelled span), residual labelled-PII leakage among released documents only, utility-term retention among released documents, blocked-document count, released-document count and mean processing latency. Blocked documents are not treated as zero-leakage successes. The GUI offers both `reports/evaluation.csv` and `reports/evaluation_by_pii_type.csv`. Review the definitions and limitations in the final report: span matching is overlap-based and the synthetic labels are the ground truth. For configuration C, blocked documents are not counted as released leakage; the blocked-document count is reported separately.

## 7. Supported formats
- Input: `.txt`, `.docx`, and selectable-text `.pdf`. Encrypted PDFs and scanned/image-only PDFs are not supported by the current extractor.
- Synthetic demonstration files: 30 unique candidate profiles, each in one randomly selected TXT, DOCX or selectable-text PDF format, stored in `data/synthetic/`. The labelled evaluation corpus remains TXT-only.
- Protected output: only gateway-approved resumes can be downloaded or included in a protected ZIP. Blocked resumes remain available for local inspection/manual review but are never offered as approved downloads and cannot be sent to Ollama.

## 8. Run automated tests
```powershell
python -m pytest -q
```
Expected in v4: **84 passed** (the real-detector tests skip automatically if Presidio or the spaCy model is not installed).

## 9. Suggested final demonstration
1. Show the project folder and Python environment.
2. Generate the synthetic corpus.
3. Upload a synthetic resume containing name/email/phone/postal code/profile URL.
4. Show the original extracted text and redacted text.
5. Show the second-pass PASS result.
6. Demonstrate a controlled residual-PII failure test (see below) and show that LLM is blocked.
7. Show Ollama running locally and generate a JSON job-related summary.
8. Open the audit tab and show that it contains categories/counts, not the original values.
9. Run A/B/C evaluation and explain the trade-off between leakage and utility.

## 10. Important limitations and next steps
- Scanned/image-only PDFs are not OCR processed. Add local OCR (e.g. Tesseract) only if time permits.
- Name detection is context-dependent; spaCy may miss unusual names and may over-detect organization/location names.
- Canadian SIN regex is a candidate detector, not proof that a number is a valid SIN. Do not generate or use real SINs.
- PII removal does not equal anonymity. Quasi-identifiers (employer, dates, rare projects, location combinations) may still re-identify someone.
- Prompt-injection phrase matching is only a basic signal. It is not a complete prompt-injection defence. Delimit untrusted text and constrain output; maintain human oversight.
- The audit file stores random document IDs, file type, counts and categories; it does not store resume filenames or resume text.
- The prototype has no authentication, multi-user isolation, malware scanning, encrypted storage, or production deployment controls.
- Before any external API integration, review provider retention, training, data residency, contractual and cost terms. Do not send real resumes.

## 11. Troubleshooting
**`py -3.12` not found:** install Python 3.12 x64 and enable the Python Launcher; reopen PowerShell.

**`No module named spacy` / Presidio:** activate `.venv` first, then run `pip install -r requirements.txt`.

**spaCy model missing:** `python -m spacy download en_core_web_lg`. The proposal-specified `en_core_web_lg` is preferred; the detector can use `en_core_web_sm` if the large model is not installed. If neither exists, processing fails closed.

**PDF produces no text:** likely scanned PDF; use a selectable-text PDF or implement local OCR.

**Ollama connection refused:** start Ollama from the Start menu or run `ollama serve` in a separate terminal; confirm `http://127.0.0.1:11434/api/tags`. Ollama must remain bound to localhost; do not expose its API to the LAN.

**Model not found:** `ollama pull llama3.2:3b`; ensure the sidebar model name matches `ollama list`. The app now checks `/api/tags` before generating and displays installed model names.

**PowerShell activation blocked:** use the process-scoped execution policy command in section 2.

## 12. Project structure
```text
Local_PII_Shield/
├── app.py
├── requirements.txt
├── README.md
├── generate_synthetic.py
├── run_evaluation.py
├── src/pii_shield/
│   ├── extract.py
│   ├── detector.py
│   ├── redaction.py
│   ├── gateway.py
│   ├── security.py
│   ├── llm.py
│   ├── audit.py
│   ├── synthetic.py
│   └── evaluate.py
├── tests/
├── docs/
│   ├── THREAT_MODEL_AND_RISK_REGISTER.md
│   └── RESEARCH_DELIVERABLES.md
└── data/
```
