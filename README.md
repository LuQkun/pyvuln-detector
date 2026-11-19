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
- [ ] Dataset extraction
- [ ] Preprocessing
- [ ] Fine-tuning
- [ ] Evaluation vs Bandit
- [ ] Remediation mapping
- [ ] Flask app
- [ ] Testing
- [ ] Deployment
