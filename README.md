# AI-Based Python Vulnerability Detection and Recommendation System

Final Year Project (Bachelor of Cybersecurity Technology, UniKL MIIT).
Detects selected vulnerabilities in Python functions using a fine-tuned CodeBERT model, classifies them by CWE, and shows remediation guidance based on CWE and OWASP. Compared with Bandit.

## Structure
| Path | Purpose |
|---|---|
| `data/` | CVEfixes raw and processed data (not committed) |
| `models/` | Trained weights (not committed) |
| `notebooks/` | Colab training notebooks |
| `scripts/` | Command-line scripts (download, preprocess, evaluate) |
| `src/data/` | Dataset extraction and preprocessing code |
| `src/training/` | Fine-tuning code |
| `src/evaluation/` | Metrics, threshold tuning, Bandit comparison |
| `src/remediation/` | CWE to OWASP/CWE remediation mapping |
| `src/app/` | Flask web application |
| `tests/` | Functional and security tests |
| `results/` | Result tables and figures |
| `docs/figures/` | Architecture and methodology diagrams |

## Setup
```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements-train.txt
```

## Run the app (after the model is trained)
```bash
flask --app src.app run
```

## Notes
- The prototype analyses code statically and never executes it.
- Model weights are large: host them on the Hugging Face Hub, not in Git.
- Use public data and sample code only.

## Status
- [x] Dataset extraction: CVEfixes loaded into SQLite, Python functions extracted and counted per CWE (`scripts/00`–`03`)
- [x] Preprocessing: 5 CWEs (22, 79, 94, 601, 918) plus SAFE; 7,568 → 1,637 functions; split by repository with `StratifiedGroupKFold`, so no project is in both training and test (`scripts/04_preprocess.py`, `results/`)
- [ ] Fine-tuning: CodeBERT 5-fold cross-validation notebook ready (`notebooks/04_finetune_codebert_cv.ipynb`), not run yet
- [ ] Evaluation vs Bandit
- [ ] Remediation mapping
- [ ] Flask app
- [ ] Testing
- [ ] Deployment
