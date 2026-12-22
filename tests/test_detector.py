import ast, json

import pytest

from src import detector
from src.detector import ADVICE, ScanError, load_model, scan


class StubModel:
    classes_ = ["CWE-22", "CWE-601", "CWE-79", "CWE-918", "CWE-94", "SAFE"]

    def predict_proba(self, codes):
        return [[.7, .05, .05, .05, .05, .1] if "send_file" in c else [.02] * 5 + [.9] for c in codes]


CODE = '''def download():
    return send_file(request.args.get("name"))

def ping(host):
    return subprocess.check_output("ping " + host, shell=True)

def add(a, b):
    return a + b
'''


def test_model_bandit_and_safe_function():
    a, b, c = scan(CODE, StubModel(), 0.6)
    assert (a["cwe"], a["found_by"]) == ("CWE-22", ["model"]) and "line 2: user input reaches send_file()" in a["evidence"]
    assert (b["cwe"], b["found_by"]) == ("CWE-78", ["Bandit"])
    assert c["cwe"] is None and c["evidence"] == []


@pytest.mark.parametrize("bad", ["def f(:", "x = 1", "", "def f():\n  x = '\0'", "x = " + "(" * 5000])
def test_bad_input_gives_a_clear_error(bad):
    with pytest.raises(ScanError):
        scan(bad, StubModel(), 0.6)


def test_scanned_code_is_never_run(tmp_path):
    target = tmp_path / "ran.txt"
    scan(f"open({str(target)!r}, 'w').write('x')\ndef f():\n    return 1\n", StubModel(), 0.6)
    assert not target.exists()


def test_changed_model_file_is_not_loaded(tmp_path, monkeypatch):
    (tmp_path / "m.joblib").write_bytes(b"changed")
    (tmp_path / "m.json").write_text(json.dumps({"sha256": "0" * 64}))
    monkeypatch.setattr(detector, "MODEL", tmp_path / "m.joblib")
    monkeypatch.setattr(detector, "META", tmp_path / "m.json")
    with pytest.raises(ScanError, match="hash"):
        load_model()


def test_advice_is_complete_and_examples_are_valid_python():
    for cwe in ("CWE-22", "CWE-79", "CWE-94", "CWE-601", "CWE-918", "CWE-78", "CWE-89"):
        entry = ADVICE[cwe]
        assert all(entry[k] for k in ("name", "owasp", "why", "fix", "example"))
        ast.parse("def f():\n" + "\n".join("    " + line for line in entry["example"].splitlines()))
