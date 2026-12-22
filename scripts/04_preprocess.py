"""Phase 3: filter to selected CWEs, clean, deduplicate and split by project (no leakage).

Classes: one class per selected CWE = function before the fix; SAFE (id 0) comes from --safe-source:
  patched   = the same functions after the fix (hard, paired setting)
  unchanged = functions in the same files that the fix did not touch (scripts/02b_extract_unchanged_functions.py)
  both      = patched + unchanged
Usage: python scripts/04_preprocess.py --cwes CWE-79 CWE-22 --safe-source unchanged --outdir data/processed/unchanged --resdir results/unchanged
"""
import argparse, json, re, sys
from pathlib import Path
import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.utils.class_weight import compute_class_weight

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.data.clean import is_test, normalise_layout

def norm(code: str) -> str:
    return re.sub(r"\s+", " ", code).strip()

def split_by_project(df, test_size, val_size, seed, min_eval):
    """Stratified group split by repo_url: no repo in two splits, and classes spread across splits.
    Tries several seeds and keeps the split with the largest minimum class count in val and test."""
    n_cls = df["class_id"].nunique()
    k1 = max(2, round(1 / test_size))
    k2 = max(2, round(1 / (val_size / (1 - test_size))))
    y, g = df["class_id"].values, df["repo_url"].values
    best, best_min = None, -1
    for s in range(seed, seed + 200):
        tv, te = next(iter(StratifiedGroupKFold(n_splits=k1, shuffle=True, random_state=s).split(df, y, g)))
        tv_df, te_df = df.iloc[tv], df.iloc[te]
        tr, va = next(iter(StratifiedGroupKFold(n_splits=k2, shuffle=True, random_state=s).split(
            tv_df, tv_df["class_id"].values, tv_df["repo_url"].values)))
        tr_df, va_df = tv_df.iloc[tr], tv_df.iloc[va]
        cnt = lambda d: d["class_id"].value_counts().reindex(range(n_cls), fill_value=0)
        m = min(cnt(va_df).min(), cnt(te_df).min())
        if m > best_min:
            best, best_min = (tr_df, va_df, te_df, s), m
        if m >= min_eval:
            break
    if best_min < min_eval:
        print(f"WARNING: smallest class in val/test has {best_min} samples (< {min_eval}). Consider other CWEs.")
    return best

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--cwes", nargs="+", required=True, help="selected CWEs, e.g. CWE-89 CWE-78")
    p.add_argument("--csv", default="data/processed/python_functions_raw.csv")
    p.add_argument("--outdir", default="data/processed")
    p.add_argument("--resdir", default="results")
    p.add_argument("--min-chars", type=int, default=20)
    p.add_argument("--test-size", type=float, default=0.15)
    p.add_argument("--val-size", type=float, default=0.15)
    p.add_argument("--min-eval", type=int, default=5, help="min samples per class in val and test")
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--max-per-repo", type=int, default=0, help="cap vulnerable functions per repository per CWE (0 = no cap)")
    p.add_argument("--max-safe-per-repo", type=int, default=0, help="cap SAFE functions per repository (0 = no cap)")
    p.add_argument("--cv-folds", type=int, default=5, help="project-grouped stratified folds written to all_folds.csv")
    p.add_argument("--safe-source", choices=["patched", "unchanged", "both"], default="patched",
                   help="where SAFE examples come from (see module docstring)")
    p.add_argument("--unchanged-csv", default="data/processed/python_unchanged_functions.csv")
    a = p.parse_args()
    selected = set(a.cwes)
    log = []
    def step(name, d):
        if len(d) == 0:
            raise SystemExit(f"No rows left after: {name}. Check --cwes and the input CSV.")
        log.append((name, len(d), int((d["class"] != "SAFE").sum()) if "class" in d else int((d["label"] == 1).sum()))); print(f"{name:<55}{len(d):>8}")

    df = pd.read_csv(a.csv)
    df["source"] = np.where(df["label"] == 1, "vulnerable", "patched")
    print(f"{'Step':<55}{'Rows':>8}"); step("Loaded raw functions", df)
    if a.safe_source != "patched":
        if a.safe_source == "unchanged":
            df = df[df["label"] == 1]; step("Dropped after-fix (patched) SAFE rows", df)
        df = pd.concat([df, pd.read_csv(a.unchanged_csv)], ignore_index=True)
        step("Added unchanged functions as SAFE candidates", df)
    df = df.dropna(subset=["code"]); df["code"] = df["code"].astype(str)
    df = df[df["code"].map(norm).str.len() >= a.min_chars]; step(f"Removed empty / very short code (<{a.min_chars} chars)", df)

    if a.safe_source != "patched":
        # The two sources differ in indentation, test code and Python 2 code. Remove these differences, or the
        # model can tell SAFE from vulnerable without looking at the weakness. The paired setting has one source.
        paths = pd.read_csv("data/processed/file_paths.csv", dtype=str).set_index("file_change_id")["path"]
        df["path"] = df["file_change_id"].astype(str).map(paths)
        if df["path"].isna().any():
            raise SystemExit("Some files have no path. Run scripts/02c_extract_file_paths.py again.")
        df = df[[not is_test(n, p) for n, p in zip(df["name"], df["path"])]]; step("Removed test functions and test files", df)
        df["code"] = df["code"].map(normalise_layout)
        df = df.dropna(subset=["code"]); step("Normalised indentation, removed code that is not Python 3", df)

    df["sel"] = df["cwe_ids"].fillna("").str.split(",").map(lambda l: sorted(set(l) & selected))
    df = df[df["sel"].map(len) >= 1]; step("Kept rows linked to the selected CWEs", df)
    ambiguous = (df["label"] == 1) & (df["sel"].map(len) > 1)
    print(f"  (ambiguous vulnerable rows with >1 selected CWE: {int(ambiguous.sum())})")
    df = df[~ambiguous].copy(); step("Removed ambiguous multi-CWE vulnerable rows", df)
    df["class"] = np.where(df["label"] == 1, df["sel"].map(lambda l: l[0]), "SAFE")

    df["key"] = df["code"].map(norm)
    n_cls = df.groupby("key")["class"].transform("nunique")
    df = df[n_cls == 1]; step("Removed identical code with conflicting labels", df)
    df = df.drop_duplicates(subset=["key", "class"]); step("Removed exact duplicate functions", df)

    if a.max_per_repo or a.max_safe_per_repo:
        df = df.sample(frac=1, random_state=a.seed)          # shuffle, so the cap keeps a random subset
        vul, safe = df[df["class"] != "SAFE"], df[df["class"] == "SAFE"]
        if a.max_per_repo:
            vul = vul.groupby(["class", "repo_url"]).head(a.max_per_repo)
        if a.max_safe_per_repo:
            safe = safe.groupby("repo_url").head(a.max_safe_per_repo)
        ids = pd.concat([vul, safe])["method_change_id"]          # numeric CVEfixes ids first, then "u..." unchanged ids
        order = pd.DataFrame({"n": pd.to_numeric(ids, errors="coerce"), "s": ids.astype(str)}).sort_values(["n", "s"]).index
        df = pd.concat([vul, safe]).loc[order].reset_index(drop=True)
        step(f"Capped per repository (vulnerable<={a.max_per_repo or 'none'}, safe<={a.max_safe_per_repo or 'none'})", df)
    counts = df["class"].value_counts()
    missing = [c for c in sorted(selected) if counts.get(c, 0) == 0]
    if missing:
        raise SystemExit(f"No usable samples left for: {missing}. Remove them from --cwes.")
    classes = ["SAFE"] + sorted(selected)
    label_map = {c: i for i, c in enumerate(classes)}
    df["class_id"] = df["class"].map(label_map)
    df = df.dropna(subset=["class_id"]); df["class_id"] = df["class_id"].astype(int)

    # repository concentration per class (explains unstable splits)
    rows = []
    for c in classes:
        sub = df[df["class"] == c]; top = sub["repo_url"].value_counts()
        rows.append(dict(cls=c, functions=len(sub), repos=len(top), top_repo=top.index[0], top_repo_functions=int(top.iloc[0]),
                         top_repo_share=round(top.iloc[0] / len(sub), 2)))
    conc = pd.DataFrame(rows); out0 = Path(a.resdir); out0.mkdir(parents=True, exist_ok=True)
    conc.to_csv(out0 / "repo_concentration.csv", index=False)
    print("\nRepository concentration (share of a class held by its largest repository):")
    print(conc[["cls", "functions", "repos", "top_repo_functions", "top_repo_share"]].to_string(index=False))

    # project-grouped stratified K-fold (recommended for final evaluation on small data)
    y_all, g_all = df["class_id"].values, df["repo_url"].values
    best_fold, best_m = None, -1
    for s in range(a.seed, a.seed + 200):
        fold = np.zeros(len(df), dtype=int)
        for i, (_, te_idx) in enumerate(StratifiedGroupKFold(n_splits=a.cv_folds, shuffle=True, random_state=s).split(df, y_all, g_all)):
            fold[te_idx] = i
        m = pd.crosstab(fold, y_all).reindex(columns=range(len(classes)), fill_value=0).values.min()
        if m > best_m:
            best_fold, best_m = fold.copy(), m
    df["fold"] = best_fold
    ct = pd.crosstab(df["fold"], df["class"]).reindex(columns=classes, fill_value=0)
    ct["repos"] = df.groupby("fold")["repo_url"].nunique()
    print(f"\n{a.cv_folds}-fold project-grouped split (smallest class in any fold: {best_m}):\n{ct.to_string()}")
    Path(a.outdir).mkdir(parents=True, exist_ok=True)
    df[["method_change_id", "repo_url", "name", "code", "class", "class_id", "source", "fold"]].to_csv(Path(a.outdir) / "all_folds.csv", index=False)
    print("\nSAFE rows by source:", df.loc[df["class"] == "SAFE", "source"].value_counts().to_dict())
    ct.to_csv(out0 / "fold_distribution.csv")

    tr, va, te, used_seed = split_by_project(df, a.test_size, a.val_size, a.seed, a.min_eval)
    cols = ["method_change_id", "repo_url", "name", "code", "class", "class_id", "source"]
    out = Path(a.outdir); res = Path(a.resdir); out.mkdir(parents=True, exist_ok=True); res.mkdir(exist_ok=True)
    for name, d in (("train", tr), ("val", va), ("test", te)):
        d[cols].to_csv(out / f"{name}.csv", index=False)

    # leakage check
    assert not (set(tr.repo_url) & set(va.repo_url) | set(tr.repo_url) & set(te.repo_url) | set(va.repo_url) & set(te.repo_url)), "repo overlap!"
    dist = pd.concat({n: d["class"].value_counts() for n, d in (("train", tr), ("val", va), ("test", te))}, axis=1).reindex(classes).fillna(0).astype(int)
    dist["total"] = dist.sum(axis=1); dist.loc["TOTAL"] = dist.sum()
    dist.to_csv(res / "class_distribution.csv")
    repos = {n: d["repo_url"].nunique() for n, d in (("train", tr), ("val", va), ("test", te))}
    print(f"\nStratified split by project (seed {used_seed}); repositories per split: {repos}\n\n{dist.to_string()}")

    w = compute_class_weight("balanced", classes=np.arange(len(classes)), y=tr["class_id"].values)
    json.dump({"label_map": label_map, "class_weights": {str(i): float(x) for i, x in enumerate(w)}, "seed": used_seed},
              open(res / "label_map.json", "w"), indent=2)
    pd.DataFrame(log, columns=["step", "rows", "vulnerable_rows"]).to_csv(res / "preprocessing_steps.csv", index=False)
    print("\nSaved all_folds.csv and train/val/test CSVs to", out, "and label_map.json, class_distribution.csv, preprocessing_steps.csv to", res)

if __name__ == "__main__":
    main()
