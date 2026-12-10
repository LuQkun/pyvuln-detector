"""Extract unchanged Python functions from files touched by vulnerability-fixing commits.

These are functions in the same file (before the fix) that the fix did not change, so they are used
as an extra source of SAFE examples. Unlike the after-fix versions of vulnerable functions, they are
not near-copies of vulnerable code, which is closer to what a scanner sees in practice.

A function is skipped when:
- its name matches any method changed in that file, or its lines overlap a changed method;
- it is nested inside another function (it is part of its parent);
- it is a test function, or the file is a test file;
- the file cannot be parsed as Python 3 (e.g. Python 2 code).

Usage: python scripts/02b_extract_unchanged_functions.py
"""
import argparse
import ast
import csv
import re
import sqlite3
from collections import defaultdict
from pathlib import Path

FILES = """
SELECT f.file_change_id, f.filename, f.old_path, f.hash AS commit_hash, f.code_before,
       MIN(fx.repo_url) AS repo_url,
       GROUP_CONCAT(DISTINCT fx.cve_id) AS cve_ids,
       GROUP_CONCAT(DISTINCT c.cwe_id) AS cwe_ids
FROM file_change f
JOIN fixes fx ON fx.hash = f.hash
JOIN cwe_classification c ON c.cve_id = fx.cve_id
WHERE f.programming_language = 'Python' AND f.code_before IS NOT NULL
GROUP BY f.file_change_id
"""
CHANGED = """
SELECT m.file_change_id, m.name, m.start_line, m.end_line, m.before_change
FROM method_change m JOIN file_change f ON f.file_change_id = m.file_change_id
WHERE f.programming_language = 'Python'
"""
TEST_PATH = re.compile(r"(^|/)(tests?|testing)/|(^|/)test_[^/]*\.py$|_tests?\.py$|(^|/)conftest\.py$", re.I)
COLUMNS = ["method_change_id", "file_change_id", "name", "code", "filename", "commit_hash",
           "repo_url", "cve_ids", "cwe_ids", "label", "source"]


def top_functions(tree):
    """Module-level functions and class methods, without functions nested inside other functions."""
    out = []

    def visit(node):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                out.append(child)
            elif isinstance(child, ast.ClassDef):
                visit(child)

    visit(tree)
    return out


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--db", default="data/raw/CVEfixes.db")
    p.add_argument("--out", default="data/processed/python_unchanged_functions.csv")
    a = p.parse_args()

    conn = sqlite3.connect(a.db)
    conn.execute("PRAGMA temp_store=FILE")
    conn.execute("PRAGMA cache_size=-262144")

    print("Reading changed methods (full table scan, may take several minutes)...")
    changed_names, changed_lines = defaultdict(set), defaultdict(list)
    for fid, name, start, end, before in conn.execute(CHANGED):
        changed_names[fid].add(str(name).split(".")[-1])
        if str(before).lower() in ("true", "1", "1.0") and start and end:
            changed_lines[fid].append((int(start), int(end)))

    print("Reading Python files from fix commits...")
    stats = defaultdict(int)
    out = Path(a.out); out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=COLUMNS); w.writeheader()
        for fid, filename, old_path, commit, code, repo, cves, cwes in conn.execute(FILES):
            stats["files"] += 1
            if TEST_PATH.search((old_path or filename or "").replace("\\", "/")):
                stats["test files skipped"] += 1; continue
            try:
                tree = ast.parse(code)
            except (SyntaxError, ValueError, RecursionError):
                stats["files not parseable as Python 3"] += 1; continue
            for fn in top_functions(tree):
                stats["functions seen"] += 1
                lo, hi = fn.lineno, fn.end_lineno
                if fn.name in changed_names[fid] or any(lo <= e and s <= hi for s, e in changed_lines[fid]):
                    stats["changed by the fix (skipped)"] += 1; continue
                if fn.name.startswith("test"):
                    stats["test functions skipped"] += 1; continue
                src = ast.get_source_segment(code, fn)
                if not src:
                    continue
                w.writerow(dict(method_change_id=f"u{fid}:{lo}", file_change_id=fid, name=fn.name, code=src,
                                filename=filename, commit_hash=commit, repo_url=repo, cve_ids=cves, cwe_ids=cwes,
                                label=0, source="unchanged"))
                stats["unchanged functions written"] += 1
    conn.close()
    for k, v in stats.items():
        print(f"{k:<35}{v:>8,}")
    print("Output:", out)


if __name__ == "__main__":
    main()
