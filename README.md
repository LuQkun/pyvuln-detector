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

## Run the website on this computer
```bash
python -m flask --app src.app run
```
Open http://localhost:5000. Only this computer can open it. The saved model is needed (see "Run the demo").

Limits: one `.py` file or pasted code, up to 100 KB and 200 functions, 10 scans a minute. Submitted code is held in memory for one scan and is never run, saved or written to the log.

### Accounts
Visitors can see a sample result. Scanning your own code needs an account, made with one of these:
- **Passkey** (recommended): fingerprint, face or device PIN (WebAuthn). It is tied to this website, so a fake copy of the site cannot use it.
- **Password and authenticator app**: the six-digit code is always needed, and each code works once.

No e-mail address is collected. Eight recovery codes are shown once at sign-up.

| Attack | What stops it |
|---|---|
| SQL injection | Every value is a query parameter; user names allow only letters, numbers, `-` and `_` |
| Password guessing | 10 tries per user name in 15 minutes, 20 per address in a minute, scrypt hashes, second factor |
| Phishing | Passkeys check the website address. App codes can still be typed into a fake site, so passkeys are recommended |
| Cross-site request forgery | A token in every form and script request; SameSite cookie |
| Stolen cookie | HttpOnly and short sessions that end on the server at sign-out; account changes need a sign-in from the last 10 minutes |
| Too many requests | Limits for each address and account, 2 scans at once, size limits. A large DDoS must be stopped in front of the site, by the host or a service such as Cloudflare |

Accounts are kept in `instance/pyvuln.db` and the secret key in `instance/secret_key`. Neither is in Git. Back up both together: without the key, authenticator apps stop working.

### Before the website goes online
- Set `PYVULN_ORIGIN` to the public address, for example `https://pyvuln.example`. This also turns on secure cookies. Passkeys made for `localhost` do not work there.
- Set Flask's `ProxyFix` for the host, so that the limits count each visitor and not the host's own address.
- Run gunicorn with one worker and several threads, because the limits are kept in memory.
- Use a host with a disk that is kept after a restart, or the accounts are lost.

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
- [x] Flask app (local)
- [x] Accounts with passkeys and authenticator app
- [x] Functional and security tests of the scanner and the website
- [ ] Usability check
- [ ] Deployment
