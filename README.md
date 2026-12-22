# AI-Based Python Vulnerability Detection and Recommendation System

Final Year Project (Bachelor of Cybersecurity Technology, UniKL MIIT).
Detects selected vulnerabilities in Python functions using logistic regression with source-to-sink features combined with Bandit, classifies them by CWE, and shows remediation guidance based on CWE and OWASP. A fine-tuned CodeBERT and other algorithms are compared on the same data (see `results/algorithm_comparison.md`).

## Structure
| Path | Purpose |
|---|---|
| `data/` | CVEfixes raw and processed data (not committed) |
| `models/` | Trained weights (not committed) |
| `notebooks/` | Colab training notebooks |
| `scripts/` | Command-line scripts (download, preprocess, evaluate) |
| `src/data/` | Dataset extraction and preprocessing code |
| `src/training/` | Production model |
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

## Run the demo
```bash
python scripts/09_train_final_model.py                    # once; needs data/processed/unchanged/all_folds.csv
python scripts/06_demo_scan.py examples/demo_views.py
python -m pytest
```

## Run the app (planned for FYP2)
```bash
flask --app src.app run
```

## Notes
- The prototype analyses code statically and never executes it.
- The model file is not in Git. Its SHA-256 hash is checked before it is loaded.
- Use public data and sample code only.

## Status
- [x] Dataset extraction
- [x] Preprocessing
- [x] CodeBERT fine-tuning and algorithm comparison
- [x] Evaluation vs Bandit (first results)
- [x] Remediation mapping (advice text still to be reviewed by the team)
- [ ] Flask app
- [ ] Testing
- [ ] Deployment
