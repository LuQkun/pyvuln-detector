"""Draw a random sample of functions for the two team members to check by hand (output: a CSV file, not committed)."""
import pandas as pd

SEED, PER_CWE, SAFE, OUT = 42, 8, 20, "data/processed/label_check.csv"

folds = pd.read_csv("data/processed/unchanged/all_folds.csv", dtype={"method_change_id": str})
raw = pd.concat(pd.read_csv(f"data/processed/{f}.csv", dtype=str, usecols=["method_change_id", "commit_hash", "filename", "cve_ids"])
                for f in ("python_functions_raw", "python_unchanged_functions")).drop_duplicates("method_change_id")
df = folds.merge(raw, on="method_change_id", how="left", validate="one_to_one")
assert df["commit_hash"].notna().all(), "some functions have no commit"
parts = [g.sample(SAFE if c == "SAFE" else PER_CWE, random_state=SEED) for c, g in df.groupby("class")]
s = pd.concat(parts).sample(frac=1, random_state=SEED).reset_index(drop=True)
pd.DataFrame({
    "No": range(1, len(s) + 1), "Dataset label": s["class"], "Function": s["name"], "File": s["filename"], "CVE": s["cve_ids"],
    "Fix commit": s["repo_url"].str.removesuffix(".git") + "/commit/" + s["commit_hash"],
    "Question": ["Is this function free of the five weaknesses?" if c == "SAFE" else f"Does this function contain {c}?" for c in s["class"]],
    "Code": s["code"].str[:32000], "Member 1": "", "Member 2": "", "Agreed answer": "", "Notes": "",
}).to_csv(OUT, index=False, encoding="utf-8-sig")
print(OUT, len(s), s["class"].value_counts().to_dict())
