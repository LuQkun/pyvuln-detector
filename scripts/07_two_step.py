"""Phase 5: test a two-step detector on the unchanged setting.

Step 1 decides vulnerable or safe, step 2 names the CWE, and Bandit (medium or high) can be added with a logical OR.
The threshold of step 1 is chosen on the validation fold of each round only, then applied to that round's test fold.
Two rules: 'fpr10' = lowest threshold with at most 10% false positives; 'macro' = threshold with the best macro-F1.
Usage: python scripts/07_two_step.py
"""
import importlib, json, sys
from pathlib import Path
import numpy as np
import pandas as pd
from joblib import Parallel, delayed
from sklearn.metrics import f1_score

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
compare = importlib.import_module("scripts.05_compare_algorithms")

RES = Path("results/unchanged")
LR, LENGTH = "Logistic regression (TF-IDF)", "Function length only (sanity check)"


def fit_round(name, df, k):
    """Class probabilities for every function, from a model trained without the test and validation folds of round k."""
    train = df[~df.fold.isin([k, (k + 1) % 5])]
    return compare.models()[name].fit(train.code, train.class_id).predict_proba(df.code)


def threshold(rule, score, name, y):
    """Choose on validation data. A function is flagged when its score is above the threshold."""
    options = np.unique(np.r_[-np.inf, score])
    if rule == "fpr10":
        return min(t for t in options if (score[y == 0] > t).mean() <= 0.10)
    return max(options, key=lambda t: f1_score(y, np.where(score > t, name, 0), average="macro", zero_division=0))


def main():
    df = pd.read_csv("data/processed/unchanged/all_folds.csv", dtype={"method_change_id": str})
    n, y = len(df), df.class_id.values
    cb = pd.read_csv(RES / "cv_predictions.csv", dtype={"method_change_id": str})
    names, chunks = [LR, LENGTH], np.array_split(df.code.values, 6)
    done = Parallel(n_jobs=8)([delayed(fit_round)(m, df, k) for m in names for k in range(5)]
                              + [delayed(compare.bandit_cwes)(list(c)) for c in chunks])
    prob = {m: done[i * 5:i * 5 + 5] for i, m in enumerate(names)}
    bandit = np.array([any(sev in ("MEDIUM", "HIGH") for _, sev in f) for part, _ in done[10:] for f in part])
    prob["CodeBERT"] = []
    for k in range(5):
        p = cb[cb.fold == k].set_index("method_change_id")[[f"prob_{c}" for c in range(6)]].reindex(df.method_change_id).values
        assert not np.isnan(p[df.fold.isin([k, (k + 1) % 5])]).any()
        prob["CodeBERT"].append(p)
    short = {"LR": prob[LR], "Length": prob[LENGTH], "CodeBERT": prob["CodeBERT"]}

    def score(det, k):
        return np.mean([1 - short[d][k][:, 0] for d in det.split("+")], axis=0)

    rows, preds = [], {}
    for rule in ("fpr10", "macro"):
        for det, namer in [("CodeBERT", "CodeBERT"), ("LR", "LR"), ("LR", "CodeBERT"), ("LR+CodeBERT", "CodeBERT"), ("Length", "CodeBERT")]:
            pred, pred_b = np.zeros(n, int), np.zeros(n, int)
            for k in range(5):
                val, test = (df.fold == (k + 1) % 5).values, (df.fold == k).values
                s = score(det, k)
                name = np.nan_to_num(short[namer][k])[:, 1:].argmax(1) + 1    # CodeBERT has no scores for its training folds
                t = threshold(rule, s[val], name[val], y[val])
                pred[test] = np.where(s > t, name, 0)[test]
                pred_b[test] = np.where((s > t) | bandit, name, 0)[test]
            for label, p in ((f"{det} detects, {namer} names", pred), (f"{det} detects, {namer} names, OR Bandit", pred_b)):
                preds[rule, label] = p
                rows.append({"rule": rule, **compare.row(label, df, p)})
    out = pd.DataFrame(rows).drop(columns=["vuln_auc", "cwe_type_macro_f1"]).round(3)
    out.to_csv(RES / "two_step_comparison.csv", index=False)
    print(out.to_string(index=False))

    # Is the two-step design really better? Resample whole repositories, because functions of one repository are alike.
    rng, repos = np.random.default_rng(42), df.repo_url.values
    groups = [np.flatnonzero(repos == r) for r in np.unique(repos)]
    samples = [np.concatenate([groups[g] for g in rng.integers(len(groups), size=len(groups))]) for _ in range(400)]
    print("\n95% interval of the macro-F1 difference (above 0 = first one is better)")
    two = "LR detects, CodeBERT names"
    for rule in ("fpr10", "macro"):
        for a, b in [(two, "LR detects, LR names"), (two, "CodeBERT detects, CodeBERT names"), (two, "Length detects, CodeBERT names"),
                     (two + ", OR Bandit", two)]:
            d = [f1_score(y[i], preds[rule, a][i], average="macro", zero_division=0)
                 - f1_score(y[i], preds[rule, b][i], average="macro", zero_division=0) for i in samples]
            print(f"{rule}: [{a}] - [{b}]: {np.percentile(d, 2.5):+.3f} to {np.percentile(d, 97.5):+.3f}")


if __name__ == "__main__":
    main()
