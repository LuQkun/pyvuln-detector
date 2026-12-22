import ast

from src.data.clean import is_test, normalise_layout

BODY = "def view(self, x):\n        if x:\n            return 1\n        return 2"


def test_same_method_from_both_sources_becomes_identical():
    from_cvefixes, from_ast = "    " + BODY, BODY
    assert normalise_layout(from_cvefixes) == normalise_layout(from_ast)
    assert normalise_layout(BODY) == "def view(self, x):\n    if x:\n        return 1\n    return 2"


def test_module_function_is_unchanged():
    code = "def f(a):\n    return a"
    assert normalise_layout(code) == code


def test_low_indented_comment_and_one_liner_survive():
    out = normalise_layout("    def f(self):\n        x = 1\n# note\n        return x")
    assert "# note" in out and ast.parse(out)
    assert normalise_layout("def f(): return 1") == "def f(): return 1"


def test_invalid_python3_is_rejected():
    assert normalise_layout("def f():\n    print 'x'") is None


def test_is_test():
    assert is_test("test_login", "app/views.py") and is_test("helper", "pkg/tests/utils.py")
    assert not is_test("attest", "app/latest.py")
