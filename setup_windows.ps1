$ErrorActionPreference = "Stop"
Write-Host "== Local PII Shield: Windows setup ==" -ForegroundColor Cyan
py -3.12 --version
if (-not (Test-Path ".venv")) { py -3.12 -m venv .venv }
& .\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip setuptools wheel
pip install -r requirements.txt
Write-Host "Installing proposal-specified spaCy model en_core_web_lg..." -ForegroundColor Cyan
python -m spacy download en_core_web_lg
Write-Host "Generating the 30-resume labelled evaluation corpus..." -ForegroundColor Cyan
python generate_synthetic.py
Write-Host "Setup complete. Start the app with: python -m streamlit run app.py" -ForegroundColor Green
