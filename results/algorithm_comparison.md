# Algorithm comparison (22 December 2026)

Produced by `scripts/05_compare_algorithms.py`. Every algorithm uses the same five project-grouped folds as CodeBERT.
Scores are pooled over the five test folds, without threshold tuning. "Vuln" columns treat all five CWE classes as one.
CodeBERT in the paired setting is taken from the Colab run in `paired/cv_summary.md`.

## Paired setting (safe = patched version), 1,637 functions

| Algorithm | Accuracy | Macro-F1 | Vuln F1 | False-positive rate | CWE type macro-F1 |
|---|---|---|---|---|---|
| Always SAFE (check) | 0.665 | 0.133 | 0.000 | 0.000 | - |
| Function length only (check) | 0.112 | 0.092 | 0.494 | 0.910 | 0.160 |
| Logistic regression | 0.626 | 0.222 | 0.205 | 0.100 | 0.377 |
| Linear SVM | 0.632 | 0.234 | 0.199 | 0.095 | 0.386 |
| Random forest | 0.660 | 0.152 | 0.048 | 0.016 | 0.314 |
| CodeBERT | 0.32 | 0.22 | 0.461 | 0.675 | 0.375 |
| Bandit, five selected CWEs | 0.664 | 0.136 | 0.007 | 0.002 | - |
| Bandit, any CWE, medium or high | - | - | 0.110 | 0.032 | - |

## Unchanged setting (safe = functions the fix did not touch), 1,511 functions, after the clean-up below

| Algorithm | Accuracy | Macro-F1 | Vuln F1 | False-positive rate | Vuln AUC | CWE type macro-F1 |
|---|---|---|---|---|---|---|
| Always SAFE (check) | 0.709 | 0.138 | 0.000 | 0.000 | 0.500 | - |
| Function length only (check) | 0.399 | 0.174 | 0.495 | 0.492 | 0.680 | 0.160 |
| Logistic regression | 0.690 | 0.277 | 0.299 | 0.085 | 0.677 | 0.353 |
| Linear SVM | 0.684 | 0.241 | 0.244 | 0.074 | 0.675 | 0.358 |
| Random forest | 0.705 | 0.204 | 0.124 | 0.029 | 0.658 | 0.335 |
| CodeBERT | not run yet | | | | | |
| Bandit, five selected CWEs | 0.710 | 0.142 | 0.009 | 0.000 | - | - |
| Bandit, any CWE, medium or high | - | - | 0.145 | 0.007 | - | - |

## What this shows

- No algorithm separates patched from vulnerable code well. CodeBERT is not better than the classical algorithms in the paired setting.
- Accuracy is misleading: always answering SAFE beats every trained model.
- In the unchanged setting, function length alone separates vulnerable from safe as well as the trained models do (AUC 0.68), because
  vulnerable functions tend to be longer. CodeBERT must beat 0.68 to show that it learned more than length.
- The models do learn the CWE type: macro-F1 is about 0.35 to 0.39, against about 0.16 from length alone.
- Bandit rarely flags these five CWEs, so it is a weak baseline on F1 alone.

## Data problem fixed in the unchanged setting

In the first version of this dataset (1,648 functions), 59% of the vulnerable functions and none of the safe ones started with
indentation, because the two came from different extraction steps. The rule "indented = vulnerable" alone scored F1 0.745. Test code was
also present only on the vulnerable side. `src/data/clean.py` now gives all code the same layout, and test code and code that is not
valid Python 3 are removed. The vulnerable functions went from 576 to 439. Do not use the older `all_folds.csv` for this setting.
