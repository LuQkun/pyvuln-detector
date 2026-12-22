"""Phase 5b: does the logistic regression model improve with source-to-sink features, character patterns or function length?

Nested cross-validation on the same five project-grouped folds. For each test fold, the other four folds are used to choose the
settings and the threshold (inner cross-validation, at most 10% false positives), then to train the model. The test fold is used once.
The rule for choosing is fixed in advance: highest macro-F1 at that threshold on the inner folds.
Usage: python scripts/08_improve_model.py [--setting paired]
"""
import argparse, importlib, itertools, json, sys, warnings
from pathlib import Path
import numpy as np
import pandas as pd
from joblib import Parallel, delayed
from scipy.sparse import csr_matrix, hstack
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score, roc_auc_score
from sklearn.preprocessing import MaxAbsScaler

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
warnings.filterwarnings("ignore", category=SyntaxWarning)
from src.data.clean import normalise_layout
from src.data.source_sink import FEATURES, features
compare = importlib.import_module("scripts.05_compare_algorithms")
threshold = importlib.import_module("scripts.07_two_step").threshold

SETS = {"words": "W", "words + length": "WL", "words + flow": "WF", "words + flow + length": "WFL", "words + characters": "WC",
        "words + characters + flow + length": "WCFL", "flow + length only": "FL"}
CS = (1, 10)


def matrices(parts, codes, dense, train, rows):
    """Feature matrix for the rows, with every vocabulary and scale learned from the training rows only."""
    a, b = [], []
    for v in [compare.tfidf()] * ("W" in parts) + [TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=3, max_features=50000,
                                                                    sublinear_tf=True)] * ("C" in parts):
        a.append(v.fit_transform(codes[train])); b.append(v.transform(codes[rows]))
    for key in "FL":
        if key in parts:
            s = MaxAbsScaler().fit(dense[key][train])
            a.append(csr_matrix(s.transform(dense[key][train]))); b.append(csr_matrix(s.transform(dense[key][rows])))
    return hstack(a).tocsr(), hstack(b).tocsr()


def fit(name, left_out, codes, dense, y, fold):
    """Train without the left-out folds; return class probabilities for those folds, one set for each C."""
    train, rows = np.flatnonzero(~np.isin(fold, left_out)), np.flatnonzero(np.isin(fold, left_out))
    a, b = matrices(SETS[name], codes, dense, train, rows)
    return {(name, c, left_out): (rows, LogisticRegression(class_weight="balanced", C=c, max_iter=2000).fit(a, y[train]).predict_proba(b)) for c in CS}


def flow_row(code):
    code = normalise_layout(code)
    try:
        return features(code) if code else [0.0] * len(FEATURES)
    except SyntaxError:                          # the paired data still has Python 2 code and mixed tabs
        return [0.0] * len(FEATURES)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--setting", choices=["paired", "unchanged"], default="unchanged")
    a = p.parse_args()
    res = Path("results") / a.setting
    df = pd.read_csv(Path("data/processed") / a.setting / "all_folds.csv")
    codes, y, fold = df.code.values, df.class_id.values, df.fold.values
    dense = {"F": np.array([flow_row(c) for c in codes]), "L": compare.size_features(codes)}
    splits = [(k,) for k in range(5)] + list(itertools.combinations(range(5), 2))
    done = {}
    jobs = [delayed(fit)(s, o, codes, dense, y, fold) for s in SETS for o in splits]
    chunks = np.array_split(codes, 6)
    out = Parallel(n_jobs=8)([delayed(compare.bandit_cwes)(list(c)) for c in chunks] + jobs)
    for d in out[6:]:
        done.update(d)
    found = [f for part, _ in out[:6] for f in part]
    five = {"CWE-22", "CWE-79", "CWE-94", "CWE-601", "CWE-918"}
    bandit = {"all": np.array([any(s in ("MEDIUM", "HIGH") for _, s in f) for f in found]),
              "five": np.array([any(s in ("MEDIUM", "HIGH") and c in five for c, s in f) for f in found])}

    def inner(name, c, k):
        """Scores for the four training folds of round k, each from a model that saw neither that fold nor the test fold."""
        p = np.full((len(y), 6), np.nan)
        for j in range(5):
            if j != k:
                rows, pr = done[name, c, tuple(sorted((j, k)))]
                p[rows[fold[rows] == j]] = pr[fold[rows] == j]
        keep = fold != k
        s, cwe = 1 - p[keep, 0], p[keep, 1:].argmax(1) + 1
        t = threshold("fpr10", s, None, y[keep])
        return f1_score(y[keep], np.where(s > t, cwe, 0), average="macro", zero_division=0), t

    tuned = {(n, c, k): inner(n, c, k) for n in SETS for c in CS for k in range(5)}
    rows_out, preds = [], {}

    def evaluate(label, pick):
        prob, pred = np.zeros((len(y), 6)), np.zeros(len(y), int)
        for k in range(5):
            n, c = pick(k)
            rows, pr = done[n, c, (k,)]
            prob[rows] = pr
            pred[rows] = np.where(1 - pr[:, 0] > tuned[n, c, k][1], pr[:, 1:].argmax(1) + 1, 0)
        cwe = prob[:, 1:].argmax(1) + 1
        rows_out.append(compare.row(label, df, pred, 1 - prob[:, 0], cwe))
        preds[label] = pred, 1 - prob[:, 0]
        for b, hit in bandit.items():
            both = np.where(hit & (pred == 0), cwe, pred)
            preds[f"{label}, OR Bandit ({b} CWEs)"] = both, None
            rows_out.append(compare.row(f"{label}, OR Bandit ({b} CWEs)", df, both))
        return prob, pred

    for n in SETS:
        evaluate(n, lambda k, n=n: (n, max(CS, key=lambda c: tuned[n, c, k][0])))
    best = lambda k: max(((n, c) for n in SETS for c in CS), key=lambda q: tuned[(*q, k)][0])
    prob, pred = evaluate("CHOSEN on the inner folds", best)
    print("Chosen for each test fold:", [best(k) for k in range(5)])
    table = pd.DataFrame(rows_out).round(3)
    table.to_csv(res / "improved_model.csv", index=False)
    pd.DataFrame({"method_change_id": df.method_change_id, "class_id": y, "fold": fold, "risk": (1 - prob[:, 0]).round(4),
                  "cwe": prob[:, 1:].argmax(1) + 1, "pred_id": pred}).to_csv(res / "improved_predictions.csv", index=False)
    print(table.drop(columns=["accuracy"]).to_string(index=False))

    # Resample whole repositories, because functions of one repository are alike.
    rng, top = np.random.default_rng(42), "CHOSEN on the inner folds"
    groups = [np.flatnonzero(df.repo_url.values == r) for r in df.repo_url.unique()]
    samples = [np.concatenate([groups[g] for g in rng.integers(len(groups), size=len(groups))]) for _ in range(1000)]
    length = compare.cross_validate(compare.models()["Function length only (sanity check)"], df, 6)
    preds["length only"] = None, 1 - length[:, 0]
    f1 = lambda q, i: f1_score(y[i], preds[q][0][i], average="macro", zero_division=0)
    auc = lambda q, i: roc_auc_score(y[i] > 0, preds[q][1][i])
    print("\n95% interval of the difference (above 0 = first one is better)")
    for label, m, one, two in [("macro-F1", f1, top, "words"), ("AUC", auc, top, "words"), ("AUC", auc, top, "length only"),
                               ("macro-F1", f1, top + ", OR Bandit (all CWEs)", top), ("macro-F1", f1, top + ", OR Bandit (five CWEs)", top)]:
        d = [m(one, i) - m(two, i) for i in samples]
        print(f"{label}: [{one}] - [{two}]: {np.percentile(d, 2.5):+.3f} to {np.percentile(d, 97.5):+.3f}")

    if a.setting == "unchanged":                 # settings of the saved model: same rule, on the scores of all five folds
        final = {}
        for n, c in itertools.product(SETS, CS):
            prob = np.zeros((len(y), 6))
            for k in range(5):
                rows, pr = done[n, c, (k,)]
                prob[rows] = pr
            t = threshold("fpr10", 1 - prob[:, 0], None, y)
            score = f1_score(y, np.where(1 - prob[:, 0] > t, prob[:, 1:].argmax(1) + 1, 0), average="macro", zero_division=0)
            final[n, c] = score, t
        n, c = max(final, key=lambda q: final[q][0])
        json.dump({"features": n, "C": c, "threshold": round(float(final[n, c][1]), 4)}, open(res / "production_choice.json", "w"), indent=2)
        print("\nSaved model settings:", n, c, final[n, c])


if __name__ == "__main__":
    main()
