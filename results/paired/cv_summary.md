# Setting A (paired): CodeBERT 5-fold cross-validation results

SAFE = the after-fix (patched) versions of the vulnerable functions.
Data: `data/processed/paired/all_folds.csv` (1,637 functions, 5 project-grouped folds, at most 25 vulnerable functions per repository per CWE).
Model: microsoft/codebert-base, 5 epochs, lr 2e-5, effective batch 16, class-weighted loss, best epoch by validation macro-F1.
Run: Google Colab, T4 GPU, December 2026. Scores below are on the test fold of each round, pooled over the 5 folds (no threshold tuning).

## Six classes

| Class | Precision | Recall | F1 | Support |
|---|---|---|---|---|
| SAFE | 0.68 | 0.33 | 0.44 | 1088 |
| CWE-22 | 0.19 | 0.51 | 0.27 | 123 |
| CWE-601 | 0.14 | 0.31 | 0.19 | 105 |
| CWE-79 | 0.20 | 0.39 | 0.26 | 148 |
| CWE-918 | 0.13 | 0.10 | 0.11 | 87 |
| CWE-94 | 0.05 | 0.09 | 0.06 | 86 |
| Macro average | 0.23 | 0.29 | 0.22 | 1637 |

Accuracy 0.32.

## Vulnerable vs safe (binary)

Precision 0.343, recall 0.699, F1 0.461, false-positive rate 0.675.
For comparison, flagging every function would give precision 0.335 and F1 0.50, so the model does not separate vulnerable code from its patched version.

## CWE type, truly vulnerable functions only

Macro-F1 0.375 (about 0.20 by chance with five classes). CWE-22 and CWE-79 are learned best; CWE-601 is often confused with CWE-79; CWE-918 and CWE-94 are poor.

## Confusion table (rows = true, columns = predicted)

| True \ Pred | CWE-22 | CWE-601 | CWE-79 | CWE-918 | CWE-94 | SAFE |
|---|---|---|---|---|---|---|
| CWE-22 | 63 | 0 | 2 | 5 | 22 | 31 |
| CWE-601 | 15 | 33 | 29 | 3 | 5 | 20 |
| CWE-79 | 7 | 25 | 58 | 4 | 12 | 42 |
| CWE-918 | 16 | 19 | 7 | 9 | 5 | 31 |
| CWE-94 | 24 | 3 | 8 | 2 | 8 | 41 |
| SAFE | 213 | 162 | 191 | 47 | 121 | 354 |

## Interpretation

Each vulnerable/patched pair differs by only a few lines, so the model learns the topic of the code (for example file paths or URLs) but not whether the security check is present. This agrees with Risse and Böhme (2024). Setting B adds unchanged functions from the same files as SAFE examples.
