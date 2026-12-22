"""FYP1 demo (no user interface): scan one .py file, then print the result and the fix advice for each function.

Needs the saved model: python scripts/09_train_final_model.py
Usage: python scripts/06_demo_scan.py examples/demo_views.py [--brief]
"""
import argparse, sys, warnings
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
warnings.filterwarnings("ignore", category=SyntaxWarning)
from src.detector import ScanError, advice_for, load_model, scan


def main():
    p = argparse.ArgumentParser()
    p.add_argument("file", type=Path)
    p.add_argument("--brief", action="store_true", help="table only, without evidence and advice")
    a = p.parse_args()
    if a.file.suffix != ".py" or not a.file.is_file():
        raise SystemExit("Give the path of one .py file.")
    try:
        model, meta = load_model()
        results = scan(a.file.read_text(encoding="utf-8-sig"), model, meta["threshold"])
    except UnicodeDecodeError:
        raise SystemExit("The file is not UTF-8 text.")
    except ScanError as e:
        raise SystemExit(str(e))

    print(f"\n{a.file}: {len(results)} functions (flagged when the risk score is above {meta['threshold']:.3f}, or by Bandit)\n")
    print(f"{'Function':<24}{'Score':<7}{'Result':<13}{'Weakness':<46}{'Found by'}")
    for r in results:
        weakness = f"{r['cwe']} {advice_for(r['cwe'])['name']}" if r["cwe"] else "-"
        print(f"{r['function'][:23]:<24}{r['risk']:<7.3f}{'VULNERABLE' if r['cwe'] else 'no finding':<13}{weakness:<46}{' + '.join(r['found_by']) or '-'}")
    if a.brief:
        return
    for r in results:
        if r["cwe"]:
            k = advice_for(r["cwe"])
            print(f"\n{r['function']} (line {r['line']}): {r['cwe']} {k['name']}" + (f" | OWASP {k['owasp']}" if k["owasp"].startswith("A") else ""))
            for label, text in (("Evidence", "\n".join(r["evidence"]) or "word pattern only"), ("Why", k["why"]), ("Fix", k["fix"]), ("Example", k["example"])):
                for i, line in enumerate(text.splitlines()):
                    print(f"  {label if i == 0 else '':<10}{line}")


if __name__ == "__main__":
    main()
