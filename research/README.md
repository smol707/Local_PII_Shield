# Research materials behind the report

| Folder / file | What it is |
|---|---|
| `results/primary_evaluation.csv` | A/B/C results on the 30-resume labelled corpus (same as *Evaluation lab*). Regenerate with `python generate_synthetic.py` then `python run_evaluation.py`. |
| `results/primary_evaluation_by_pii_type.csv` | The same run broken down by PII type. |
| `stress_corpus/dev/` | 62 harder synthetic resumes (50 generated + 12 hand-written hard cases H001–H012), character-level labels in `labels.jsonl`, DOCX/PDF renderings of 10 of them in `formats/`, and 13 prompt-injection files in `injection/`. |
| `stress_corpus/heldout/` | 50 more resumes from a different random seed, used only for final measurement. |
| `stress_test.py` | Runs configuration B (Presidio defaults) and C (Local PII Shield) on the stress corpus, the injection set, the DOCX/PDF files and 450 demo resumes. `python research/stress_test.py > research/results/stress_results.json` (about 5 minutes). |
| `results/stress_results.json` | Output of the run reported in the paper. |
| `ablation.py` | Ablation (C without name rules / allow-list / second pass), fault injection (Presidio-default first pass + C's gate) and 95% bootstrap confidence intervals. `python research/ablation.py > research/results/ablation_results.json` (about 10 minutes). |
| `results/ablation_results.json` | Output of the ablation run reported in the paper (Table VII, Fig. 5). |
| `scoring.py` | Span scoring shared by both scripts (a span counts as detected when ≥90% of its characters are redacted). |
| `SUPPLEMENTARY_RESULTS.md` / `.pdf` | Every supplementary table referred to in the report. |

Every resume is synthetic. No real person's data is included.
