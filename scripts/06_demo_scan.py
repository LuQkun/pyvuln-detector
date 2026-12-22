"""FYP1 demo (no user interface): scan one .py file and print the result for each function.

Flow: read file -> split into functions (ast) -> same clean-up as training -> model + Bandit -> hybrid decision.
The scanned code is parsed only, never run. The model is logistic regression, because CodeBERT gave no clear gain over it in
07_two_step.py. It is trained when the script starts, on folds 0-3. Fold 4 sets the threshold: at most 10% false positives.
Usage: python scripts/06_demo_scan.py examples/demo_views.py
"""
import argparse, ast, importlib, json, subprocess, sys
from pathlib import Path
import pandas as pd

sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parents[1])]
from src.data.clean import normalise_layout, top_functions

models = importlib.import_module("05_compare_algorithms").models
threshold = importlib.import_module("07_two_step").threshold
NAMES = {"CWE-22": "Path traversal", "CWE-79": "Cross-site scripting (XSS)", "CWE-94": "Code injection",
         "CWE-601": "Open redirect", "CWE-918": "Server-side request forgery (SSRF)", "CWE-78": "OS command injection",
         "CWE-89": "SQL injection"}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("file", type=Path)
    a = p.parse_args()
    if a.file.suffix != ".py" or not a.file.is_file():
        raise SystemExit("Give the path of one .py file.")
    source = a.file.read_text(encoding="utf-8-sig")
    try:
        functions = top_functions(ast.parse(source))
    except (SyntaxError, ValueError, RecursionError) as e:
        raise SystemExit(f"Not valid Python 3 code: {e}")
    if not functions:
        raise SystemExit("No functions found in this file.")

    root = Path(__file__).resolve().parents[1]
    data = pd.read_csv(root / "data/processed/unchanged/all_folds.csv")
    train, val = data[data["fold"] != 4], data[data["fold"] == 4]
    model = models()["Logistic regression (TF-IDF)"].fit(train["code"], train["class"])
    safe = list(model.classes_).index("SAFE")
    limit = threshold("fpr10", 1 - model.predict_proba(val["code"])[:, safe], None, val["class_id"].values)
    codes = [normalise_layout(ast.get_source_segment(source, f)) for f in functions]
    probs = pd.DataFrame(model.predict_proba(codes), columns=model.classes_)

    run = subprocess.run([sys.executable, "-m", "bandit", str(a.file), "-f", "json", "-q"], capture_output=True, text=True, encoding="utf-8")
    issues = [i for i in json.loads(run.stdout)["results"] if i["issue_severity"] in ("MEDIUM", "HIGH")]

    print(f"\n{a.file}: {len(functions)} functions (flagged when the risk score is above {limit:.0%}, or by Bandit)\n")
    print(f"{'Function':<18}{'Result':<12}{'Weakness':<46}{'Found by'}")
    for f, (_, pr) in zip(functions, probs.iterrows()):
        risk, top = 1 - pr["SAFE"], pr.drop("SAFE").idxmax()
        flagged = bool(risk > limit)
        rule = next((f"CWE-{i['issue_cwe'].get('id')}" for i in issues if f.lineno <= i["line_number"] <= f.end_lineno), None)
        by = [f"model (risk {risk:.0%})"] * flagged + ["Bandit"] * (rule is not None)
        cwe = top if flagged else rule
        label = f"{cwe} {NAMES.get(cwe, '')}" if cwe else ""
        print(f"{f.name:<18}{'VULNERABLE' if cwe else 'no finding':<12}{label:<46}{' + '.join(by) or f'(risk {risk:.0%})'}")


if __name__ == "__main__":
    main()
