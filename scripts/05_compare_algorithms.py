"""Phase 4b: compare algorithms on the same project-grouped folds as CodeBERT (test = fold k, val = fold k+1, train = rest).

Two sanity checks (always SAFE, function length only) show what can be scored without learning anything about security.
Bandit scans the same functions. CodeBERT is added when results/<setting>/cv_predictions.csv exists (from the notebook).
Usage: python scripts/05_compare_algorithms.py --setting unchanged
"""
import argparse, json, subprocess, sys, tempfile
from pathlib import Path
import numpy as np
import pandas as pd
from joblib import Parallel, delayed
from sklearn.dummy import DummyClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler
from sklearn.svm import LinearSVC

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.data.clean import normalise_layout

SEED = 42


def tfidf():
    return TfidfVectorizer(token_pattern=r"[A-Za-z_]\w*|[^\s\w]", ngram_range=(1, 2), min_df=2, sublinear_tf=True)


def size_features(codes):
    return np.log1p([[len(c), c.count("\n") + 1] for c in codes])


def models():
    return {
        "Always SAFE (sanity check)": DummyClassifier(strategy="most_frequent"),
        "Function length only (sanity check)": make_pipeline(FunctionTransformer(size_features), StandardScaler(),
                                                             LogisticRegression(class_weight="balanced")),
        "Logistic regression (TF-IDF)": make_pipeline(tfidf(), LogisticRegression(class_weight="balanced", C=10, max_iter=2000)),
        "Linear SVM (TF-IDF)": make_pipeline(tfidf(), LinearSVC(class_weight="balanced", random_state=SEED)),
        "Random forest (TF-IDF)": make_pipeline(tfidf(), RandomForestClassifier(500, class_weight="balanced_subsample",
                                                                               min_samples_leaf=2, n_jobs=4, random_state=SEED)),
    }


def cross_validate(model, df, n_cls):
    """Class scores for every function, each predicted by the round in which it was in the test fold."""
    scores = np.zeros((len(df), n_cls))
    folds = sorted(df["fold"].unique())
    for k in folds:
        train = ~df["fold"].isin([k, (k + 1) % len(folds)])
        test = df["fold"] == k
        assert not set(df[train].repo_url) & set(df[test].repo_url)
        model.fit(df[train].code, df[train].class_id)
        out = model.decision_function(df[test].code) if hasattr(model, "decision_function") else model.predict_proba(df[test].code)
        scores[test.values] = out
    return scores


def bandit_cwes(codes):
    """For each function, the set of (CWE id, severity) that Bandit reports when it scans that function alone,
    and the number of functions Bandit could not parse."""
    with tempfile.TemporaryDirectory() as tmp:
        for i, code in enumerate(codes):
            Path(tmp, f"f{i}.py").write_text(normalise_layout(code) or code.strip(), encoding="utf-8")
        run = subprocess.run([sys.executable, "-m", "bandit", "-r", tmp, "-f", "json", "-q"], capture_output=True, text=True, encoding="utf-8")
        report = json.loads(run.stdout)
    found = [set() for _ in codes]
    for issue in report["results"]:
        found[int(Path(issue["filename"]).stem[1:])].add((f"CWE-{issue['issue_cwe'].get('id')}", issue["issue_severity"]))
    return found, len(report["errors"])


def row(name, df, pred, vuln_score=None, type_pred=None):
    """All scores are pooled over the five test folds; the +/- is the spread of macro-F1 between folds."""
    y, yb, pb = df.class_id.values, (df.class_id != 0).values, pred != 0
    labels = sorted(df.class_id.unique())
    per_fold = [f1_score(y[df.fold == k], pred[df.fold == k], labels=labels, average="macro", zero_division=0) for k in sorted(df.fold.unique())]
    return {"algorithm": name, "accuracy": accuracy_score(y, pred), "macro_f1": f1_score(y, pred, average="macro", zero_division=0),
            "macro_f1_fold_sd": np.std(per_fold),
            "vuln_precision": precision_score(yb, pb, zero_division=0), "vuln_recall": recall_score(yb, pb), "vuln_f1": f1_score(yb, pb),
            "vuln_fpr": (pb & ~yb).sum() / (~yb).sum(), "vuln_auc": np.nan if vuln_score is None else roc_auc_score(yb, vuln_score),
            "cwe_type_macro_f1": np.nan if type_pred is None else f1_score(y[yb], type_pred[yb], average="macro", zero_division=0)}


def from_scores(name, df, s):
    vuln = s[:, 1:]
    return row(name, df, s.argmax(1), vuln.max(1) - s[:, 0], vuln.argmax(1) + 1)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--setting", choices=["paired", "unchanged"], required=True)
    a = p.parse_args()
    res = Path("results") / a.setting
    df = pd.read_csv(Path("data/processed") / a.setting / "all_folds.csv")
    label_map = json.load(open(res / "label_map.json"))["label_map"]
    n_cls = len(label_map)

    # Independent jobs side by side: one per algorithm, plus Bandit (the slowest part) in six chunks.
    chunks = np.array_split(df["code"].values, 6)
    jobs = [delayed(cross_validate)(m, df, n_cls) for m in models().values()] + [delayed(bandit_cwes)(list(c)) for c in chunks]
    done = Parallel(n_jobs=8)(jobs)
    scores, scans = done[:-len(chunks)], done[-len(chunks):]
    rows = [from_scores(name, df, s) for name, s in zip(models(), scores)]
    found = [f for part, _ in scans for f in part]
    print(f"Bandit: {sum(n for _, n in scans)} of {len(df)} functions could not be parsed")
    target = [next((label_map[c] for c, _ in sorted(f) if c in label_map), 0) for f in found]
    rows.append(row("Bandit (five selected CWEs)", df, np.array(target)))
    anyb = np.array([any(sev in ("MEDIUM", "HIGH") for _, sev in f) for f in found])
    r = row("Bandit (any CWE, medium or high)", df, anyb.astype(int))
    r.update(accuracy=np.nan, macro_f1=np.nan, macro_f1_fold_sd=np.nan)      # vulnerable or not only, no CWE class
    rows.append(r)

    cb = res / "cv_predictions.csv"
    if cb.exists():
        t = pd.read_csv(cb, dtype={"method_change_id": str}); t = t[t.split == "test"].set_index("method_change_id")
        t = t.loc[df.method_change_id.astype(str)]                            # KeyError = predictions are from other data
        assert (t.class_id.values == df.class_id.values).all() and len(t) == len(df)
        rows.append(from_scores("CodeBERT (fine-tuned)", df, t[[f"prob_{c}" for c in range(n_cls)]].values))

    out = pd.DataFrame(rows).round(3)
    out.to_csv(res / "algorithm_comparison.csv", index=False)
    print(f"\nSetting: {a.setting}, {len(df)} functions\n{out.to_string(index=False)}")


if __name__ == "__main__":
    main()
