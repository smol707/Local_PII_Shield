# START HERE — Local PII Shield v4

What changed in v4: see `CHANGELOG_UPDATED.md` (v4 section).

## 1. Requirements
- Windows 10/11 x64
- Python 3.12 x64
- Ollama for local LLM analysis (optional for the PII pipeline)

## 2. First-time setup
Open PowerShell in the extracted `Local_PII_Shield` project folder and run each command on its own line:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip setuptools wheel
pip install -r requirements.txt
python -m spacy download en_core_web_lg
python generate_synthetic.py
```

If `.venv` already exists, do not recreate it; activate it and continue with package installation as needed.

## 3. Start the application
```powershell
.\.venv\Scripts\Activate.ps1
python -m streamlit run app.py
```
Open `http://127.0.0.1:8501`. (Use `python -m streamlit` rather than `streamlit`: some Windows laptops block the `streamlit.exe` launcher with an Application Control policy. A normal, non-Administrator PowerShell window is enough.) The included Streamlit config also restricts the app to localhost, so other devices on the Wi-Fi cannot open it.

## 3a. First sign-in (new in v4.1)
1. The first time the app opens it shows **First-time setup**. Create the **Privacy Officer** account (password: at least 12 characters with letters and numbers).
2. Sign in, open **Audit & privacy → User management**, and add a **Recruiter** account.
3. Recruiters see only *Overview* and *Resume workspace*, and cannot open the *Original* tab.
4. A Privacy Officer can reveal an original resume for 2 minutes by re-entering their password and choosing a reason; every view is written to the **Access log**.
5. Locked out? Run `python manage_users.py reset <username>` in PowerShell.

## 4. Generate and download synthetic resumes
1. Open **Synthetic resume studio** before **Resume workspace**.
2. Click **Generate / refresh 30 profiles**.
3. Confirm all 30 unique fictional resumes are saved under `data/synthetic/`.
4. Use the single **Download all 30 synthetic resumes** button to download one ZIP. The archive contains a random mix of TXT, DOCX and PDF files.

## 5. Ollama
In a separate PowerShell window:
```powershell
ollama pull llama3.2:3b
ollama list
```
Start Ollama, then use **Check local connection** in the app. The app calls only `127.0.0.1:11434`.

## 6. Privacy and release rules
- Core skills, education, certifications, projects, employment history and experience-duration phrases such as `6 years` are retained as job-relevant information.
- Direct identifiers such as email, phone, postal code and profile URLs are redacted. Employment dates, cities, employers, job titles and skills are kept because they are needed for screening; a date of birth is removed.
- Every sanitized resume receives a second-pass scan. A detector error or residual configured PII blocks release.
- Blocked resumes cannot be downloaded as protected output and cannot be sent to Ollama. The Ollama module repeats the gateway check immediately before its request.
- The Streamlit app listens on localhost only. Do not change the bind address to `0.0.0.0` or expose Ollama to the LAN.
- This is a research prototype; synthetic data only and human review for all recruitment decisions.

## 7. Tests
```powershell
python -m pytest -q
```
Expected in v4: **84 passed** (the real-detector tests skip automatically if Presidio or the spaCy model is not installed).
