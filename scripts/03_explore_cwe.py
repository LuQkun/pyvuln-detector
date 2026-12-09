"""Count samples per CWE to help choose 5-8 CWEs. Saves results/cwe_counts.csv and results/cwe_counts.png."""
import argparse, re
from pathlib import Path
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--csv", default="data/processed/python_functions_raw.csv")
    p.add_argument("--outdir", default="results")
    p.add_argument("--min-vuln", type=int, default=100, help="min vulnerable functions for a candidate CWE")
    p.add_argument("--min-repos", type=int, default=10, help="min distinct repositories for a candidate CWE")
    a = p.parse_args()
    df = pd.read_csv(a.csv)
    out = Path(a.outdir); out.mkdir(exist_ok=True)

    print("=== Overview ===")
    print(f"Functions: {len(df)} | Repositories: {df['repo_url'].nunique()}")
    print(df["label"].value_counts().rename({1: "vulnerable", 0: "fixed"}).to_string())
    print(f"Exact duplicate code rows: {df.duplicated(subset=['code']).sum()}")
    words = df["code"].str.split().str.len()
    print(f"Function length (words): median {words.median():.0f}, 95th pct {words.quantile(.95):.0f}")

    vuln = df[df["label"] == 1].copy()
    vuln["cwe"] = vuln["cwe_ids"].str.split(",")
    vuln = vuln.explode("cwe")
    vuln = vuln[vuln["cwe"].str.match(r"^CWE-\d+$", na=False)]   # drops NVD-CWE-Other / noinfo
    counts = (vuln.groupby("cwe")
              .agg(vulnerable_functions=("method_change_id", "nunique"),
                   repositories=("repo_url", "nunique"),
                   cves=("cve_ids", "nunique"))
              .sort_values("vulnerable_functions", ascending=False))
    counts["candidate"] = (counts["vulnerable_functions"] >= a.min_vuln) & (counts["repositories"] >= a.min_repos)
    counts.to_csv(out / "cwe_counts.csv")
    print("\n=== Top 20 CWEs (vulnerable functions) ===")
    print(counts.head(20).to_string())
    print(f"\nCandidates (>= {a.min_vuln} functions and >= {a.min_repos} repos): {int(counts['candidate'].sum())}")

    top = counts.head(15)
    plt.figure(figsize=(9, 5))
    plt.barh(top.index[::-1], top["vulnerable_functions"][::-1])
    plt.xlabel("Vulnerable functions"); plt.title("Python vulnerable functions per CWE (CVEfixes)")
    plt.tight_layout(); plt.savefig(out / "cwe_counts.png", dpi=150)
    print(f"Saved {out/'cwe_counts.csv'} and {out/'cwe_counts.png'}")

if __name__ == "__main__":
    main()
