# Algorithm comparison (22 December 2026)

Produced by `scripts/05_compare_algorithms.py`. Every algorithm uses the same five project-grouped folds as CodeBERT.
Scores are pooled over the five test folds, without threshold tuning. "Vuln" columns treat all five CWE classes as one.
CodeBERT was trained on Colab (T4 GPU): paired scores are from `paired/cv_summary.md`, unchanged scores from `unchanged/cv_predictions.csv`.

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
| CodeBERT | 0.552 | 0.285 | 0.457 | 0.330 | 0.626 | 0.426 |
| Bandit, five selected CWEs | 0.710 | 0.142 | 0.009 | 0.000 | - | - |
| Bandit, any CWE, medium or high | - | - | 0.145 | 0.007 | - | - |

## What this shows

- No algorithm separates patched from vulnerable code well. CodeBERT is not better than the classical algorithms in the paired setting.
- Accuracy is misleading: always answering SAFE beats every trained model.
- In the unchanged setting, function length alone separates vulnerable from safe as well as the trained models do (AUC 0.68), because
  vulnerable functions tend to be longer. CodeBERT does not beat this (AUC 0.626).
- CodeBERT has the highest macro-F1 in the unchanged setting (0.285 against 0.277 for logistic regression), but the difference is within
  noise: the 95% interval, resampling repositories, is -0.025 to +0.043. Macro-F1 per fold: 0.318, 0.343, 0.329, 0.186, 0.207.
- CodeBERT's higher recall (0.535) comes from flagging more code, not from separating it better. At the false-positive rate of logistic
  regression (8.5%), CodeBERT finds 12% of the vulnerable functions and logistic regression finds 21%.
- CodeBERT is the best at naming the CWE type in the unchanged setting (0.426 against 0.358 for the linear SVM).
- The models do learn the CWE type: macro-F1 is about 0.31 to 0.43, against about 0.16 from length alone.
- Bandit rarely flags these five CWEs, so it is a weak baseline on F1 alone.

## Two-step detector, unchanged setting

Produced by `scripts/07_two_step.py`; all combinations are in `unchanged/two_step_comparison.csv`. Step 1 decides vulnerable or safe, step 2
names the CWE, and Bandit (medium or high) is added with a logical OR. The threshold is the lowest one with at most 10% false positives on
the validation fold, so the rate on the test fold can differ a little.

| Detects | Names the CWE | Bandit | Macro-F1 | Vuln precision | Vuln recall | Vuln F1 | False-positive rate |
|---|---|---|---|---|---|---|---|
| CodeBERT | CodeBERT | no | 0.262 | 0.429 | 0.262 | 0.325 | 0.143 |
| Logistic regression | Logistic regression | no | 0.288 | 0.502 | 0.280 | 0.360 | 0.114 |
| Logistic regression | CodeBERT | no | 0.290 | 0.502 | 0.280 | 0.360 | 0.114 |
| Logistic regression | Logistic regression | yes | 0.303 | 0.534 | 0.339 | 0.415 | 0.121 |
| Logistic regression | CodeBERT | yes | 0.314 | 0.534 | 0.339 | 0.415 | 0.121 |
| Function length only (check) | CodeBERT | yes | 0.256 | 0.564 | 0.330 | 0.417 | 0.104 |

- Adding all Bandit findings raises recall from 0.280 to 0.339, but many of these findings name a different weakness from the true one. For
  example, nine SSRF functions were flagged as CWE-400. With Bandit limited to the five selected CWEs, as the evaluation plan in the report
  says, recall is only 0.285. Bandit's real value here is wider coverage, such as CWE-78 and CWE-89, which this dataset cannot measure.
- Letting CodeBERT name the CWE instead of logistic regression gives no measurable gain (95% interval -0.022 to +0.032).
- Vulnerable against safe is still no better than function length alone, so detection remains the weak part.
- Ten combinations were tried with two threshold rules, so small differences between them should not be read as real.

## Improved model: source-to-sink features, unchanged setting

Produced by `scripts/08_improve_model.py`; every variant is in `unchanged/improved_model.csv`. `src/data/source_sink.py` follows user input to
dangerous calls inside a function and gives the counts to logistic regression. The scores come from nested cross-validation: settings and
threshold are chosen on the four training folds only, and the test fold is used once. Training uses four folds here, three in the tables above.

| Features | Macro-F1 | Vuln precision | Vuln recall | Vuln F1 | False-positive rate | Vuln AUC | CWE type macro-F1 |
|---|---|---|---|---|---|---|---|
| Words only (TF-IDF) | 0.281 | 0.522 | 0.298 | 0.380 | 0.112 | 0.649 | 0.367 |
| Words + characters | 0.291 | 0.548 | 0.326 | 0.409 | 0.110 | 0.688 | 0.361 |
| Words + source-to-sink | 0.358 | 0.556 | 0.337 | 0.420 | 0.110 | 0.697 | 0.430 |
| Source-to-sink + length only | 0.341 | 0.547 | 0.330 | 0.412 | 0.112 | 0.704 | 0.480 |
| **Chosen on the training folds** | **0.352** | 0.565 | 0.346 | 0.429 | 0.109 | 0.702 | 0.465 |
| Chosen, OR Bandit (all CWEs) | 0.367 | 0.580 | 0.380 | 0.459 | 0.113 | - | - |
| Chosen, OR Bandit (five CWEs) | 0.354 | 0.567 | 0.349 | 0.432 | 0.109 | - | - |

- The macro-F1 gain over words only is real: 95% interval +0.022 to +0.113, resampling repositories.
- The gain is mostly in naming the CWE. For vulnerable against safe, the AUC gain over function length alone is not proven (-0.042 to +0.074).
- About two in three vulnerable functions are still missed at this threshold.
- The success criterion for false positives (at most five points above Bandit) is not met: 0.113 against 0.007.
- The hybrid finds 167 of 439 vulnerable functions: 152 by the model and 15 more by Bandit alone. Bandit finds 35 in total.
- Paired setting (`paired/improved_model.csv`): 0.225 with words, 0.246 with the chosen features. This gain is not proven (-0.019 to +0.073).
- The saved model uses words + source-to-sink with C = 1, chosen by the same rule on all five folds.

## Data problem fixed in the unchanged setting

In the first version of this dataset (1,648 functions), 59% of the vulnerable functions and none of the safe ones started with
indentation, because the two came from different extraction steps. The rule "indented = vulnerable" alone scored F1 0.745. Test code was
also present only on the vulnerable side. `src/data/clean.py` now gives all code the same layout, and test code and code that is not
valid Python 3 are removed. The vulnerable functions went from 576 to 439. Do not use the older `all_folds.csv` for this setting.
