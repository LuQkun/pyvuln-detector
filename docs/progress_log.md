# Progress log

Dates before 22 December 2026 come from the Git history. Screenshots are in `docs/screenshots/`.

| Date | Work done | Result or evidence |
|---|---|---|
| 19 Nov 2026 | Project structure created | First commit |
| 10 Dec 2026 | CVEfixes downloaded, Python functions extracted, CWEs explored, data cleaned and split into five folds by project | `results/*/preprocessing_steps.csv` |
| 10 Dec 2026 | CodeBERT training notebook written; unchanged setting added next to the paired setting | `notebooks/04_finetune_codebert_cv.ipynb` |
| 22 Dec 2026 | Data problem found and fixed: the two groups had different indentation, so a model could cheat | `src/data/clean.py`, `tests/test_clean.py` |
| 22 Dec 2026 | CodeBERT trained on Colab (Tesla T4) with five folds | Macro-F1 0.277 +/- 0.066 over the folds; 279 of 1,511 functions cut at 512 tokens; `2026-12-22_colab_*.png` |
| 22 Dec 2026 | Logistic regression, SVM, random forest, CodeBERT and Bandit compared | Logistic regression selected; `results/algorithm_comparison.md` |
| 22 Dec 2026 | Source-to-sink features added and tested with nested cross-validation | Macro-F1 0.281 to 0.352, 95% interval of the gain +0.022 to +0.113 |
| 22 Dec 2026 | Final model saved with threshold and SHA-256 hash; scanner, fix advice and new demo written | 21 tests pass; 205 lines scanned in 5.4 to 6.1 s; `2026-12-22_demo_*.png`, `2026-12-22_tests.png` |
| 22 Dec 2026 | Report: Chapters 1 to 3 updated, FYP1 parts of Chapters 4 and 5 written | Report on the Desktop |
| 23 Dec 2026 | Team decisions recorded below; report Section 3.10 and Chapter 5 worded to match | No score changed |
| 23 Dec 2026 | All 56 references checked against Crossref or their web page; links, volume and pages added where missing | All found and all cited in the report |
| 23 Dec 2026 | Fix advice compared with the MITRE CWE mitigations and the OWASP Top 10 (2021) CWE lists | One entry changed: CWE-94 now suggests JSON, not `ast.literal_eval`; `2026-12-23_demo_full.png` |
| 23 Dec 2026 | Random sample of 60 functions drawn for the label check | `scripts/10_sample_labels.py`; not checked yet |
| 23 Dec 2026 | Report: Appendices A to C added; first version of the FYP1 slides made | 73 pages, 13 slides |
| 23 Dec 2026 | Supervisor agreed to start the FYP2 website early. Flask website built for this computer: paste or upload, results with marked lines, fix advice, how it works | FR1 to FR6 covered by tests; `2026-12-23_web_*.jpg` |
| 23 Dec 2026 | Website limits added: 100 KB, 200 functions, 10 scans a minute, Bandit timeout, security headers, no code in the log | 44 tests pass |
| 23 Dec 2026 | Slow step found with a hostile file and fixed: one 4 KB expression took 14 seconds, because nested parts were read again and again | Feature values identical for all 1,511 functions, so the model and its scores did not change |
| 23 Dec 2026 | Accounts added: passkeys, or password with authenticator app; recovery codes, sign-out of all devices, account deletion. No e-mail is collected | 85 tests pass, 38 of them on accounts and attacks (SQL injection, guessing, CSRF, fake site, replay); `2026-12-23_web_signin.jpg`, `2026-12-23_web_account.jpg` |
| 23 Dec 2026 | Report and slides updated with the website: use case and sequence diagrams, page design, accounts, FR7, new test tables; two references added (NIST SP 800-63B-4, W3C Web Authentication) | 79 pages, 14 slides; 205-line file: 0.7 s on the website, 4.4 s on the command line |

## Decisions (team, 23 December 2026)

1. The false-positive target (at most five points above Bandit) is not met. The threshold, the target and the results stay as they are, and reducing false alarms is FYP2 work.
2. The main result counts every medium or high Bandit finding. The result for the five selected CWEs is shown separately. The first plan counted only the five CWEs; this was changed after the first results, and the report says so.
3. Objective 2 says "trained", not "fine-tuned", because the main model is logistic regression.

## Open points

- Supervisor: confirm the three decisions above.
- Team: read every entry of `src/remediation/knowledge_base.json` and confirm it.
- Team: check the 60 sampled labels by hand, each member alone first.
- FYP2: reduce false alarms.
- FYP2: put the website online (HTTPS, free host) after the supervisor confirms the host and address.
- Team: test the sign-in with a real fingerprint or device PIN. The tests use a passkey made in software.
