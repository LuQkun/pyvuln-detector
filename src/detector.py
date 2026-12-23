"""Scan Python source code: production model OR Bandit, with evidence and fix advice for each function.

The scanned code is parsed only. It is never run, imported or written to disk.
"""
import ast, hashlib, json, subprocess, sys
from pathlib import Path

import joblib

from src.data.clean import normalise_layout, top_functions
from src.data.source_sink import find_flows

ROOT = Path(__file__).resolve().parents[1]
MODEL, META = ROOT / "models/production.joblib", ROOT / "models/production.json"
BANDIT_SECONDS = 60
ADVICE = json.loads((ROOT / "src/remediation/knowledge_base.json").read_text(encoding="utf-8"))


class ScanError(ValueError):
    """The input cannot be scanned; the message can be shown to the user."""


def load_model():
    """Return (model, details). The hash is checked first, because opening a changed joblib file could run code."""
    if not MODEL.is_file() or not META.is_file():
        raise ScanError("No saved model. Run: python scripts/09_train_final_model.py")
    meta = json.loads(META.read_text(encoding="utf-8"))
    if hashlib.sha256(MODEL.read_bytes()).hexdigest() != meta["sha256"]:
        raise ScanError("The model file does not match its recorded hash, so it was not loaded.")
    return joblib.load(MODEL), meta


def advice_for(cwe):
    return ADVICE.get(cwe) or {"name": "Other weakness reported by Bandit", "owasp": "", "why": "", "example": "",
                               "fix": f"Read https://cwe.mitre.org/data/definitions/{cwe.removeprefix('CWE-')}.html"}


def run_bandit(source):
    try:
        run = subprocess.run([sys.executable, "-m", "bandit", "-", "-f", "json", "-q"], input=source, capture_output=True, text=True,
                             encoding="utf-8", timeout=BANDIT_SECONDS)
        results = json.loads(run.stdout)["results"]
    except subprocess.TimeoutExpired:
        raise ScanError("The scan took too long. Try a smaller file.") from None
    except (ValueError, KeyError):
        raise ScanError("Bandit could not scan this code.") from None
    return [i for i in results if i["issue_severity"] in ("MEDIUM", "HIGH")]


def scan(source, model, threshold, max_functions=None):
    """One result per function, in file order."""
    try:
        return _scan(source, model, threshold, max_functions)
    except RecursionError:
        raise ScanError("This code is nested too deeply to scan.") from None


def _scan(source, model, threshold, max_functions):
    try:
        functions = top_functions(ast.parse(source))
    except (SyntaxError, ValueError, MemoryError) as e:
        line = getattr(e, "lineno", None)
        raise ScanError("Not valid Python 3 code." + (f" Check line {line}." if line else "")) from None
    if not functions:
        raise ScanError("No functions found in this file.")
    if max_functions and len(functions) > max_functions:
        raise ScanError(f"This file has {len(functions)} functions. The limit is {max_functions}.")
    codes = [normalise_layout(ast.get_source_segment(source, f)) for f in functions]
    issues, classes, out = run_bandit(source), list(model.classes_), []
    for fn, code, p in zip(functions, codes, model.predict_proba(codes)):
        prob = dict(zip(classes, p))
        risk = 1 - prob.pop("SAFE")
        by_model = bool(risk > threshold)
        issue = next((i for i in issues if fn.lineno <= i["line_number"] <= fn.end_lineno), None)
        rule = f"CWE-{issue['issue_cwe'].get('id')}" if issue else None
        cwe = max(prob, key=prob.get) if by_model else rule
        evidence = []
        if by_model:
            evidence = [(fn.lineno + f.line - 1, f"{'user input' if f.source == 'request' else 'a parameter'} reaches {f.sink}()")
                        for f in find_flows(code) if f.cwe == cwe and f.source]
        if issue:
            evidence.append((issue["line_number"], f"Bandit {issue['test_id']}, {issue['issue_text'].splitlines()[0]}"))
        out.append({"function": fn.name, "line": fn.lineno, "end_line": fn.end_lineno, "risk": float(risk), "cwe": cwe,
                    "evidence": [f"line {n}: {text}" for n, text in evidence], "evidence_lines": sorted({n for n, _ in evidence}),
                    "found_by": [n for n, hit in (("model", by_model), ("Bandit", issue)) if hit]})
    return out
