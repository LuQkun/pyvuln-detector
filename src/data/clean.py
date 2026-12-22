"""Shared clean-up for function source code. Training data and scanned code must both pass through here,
so the model never sees a formatting difference between them."""
import ast
import re

TEST_PATH = re.compile(r"(^|/)(tests?|testing)/|(^|/)test_[^/]*\.py$|_tests?\.py$|(^|/)conftest\.py$", re.I)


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


def is_test(name: str, path: str) -> bool:
    """True for test functions and any function in a test file."""
    return str(name).split(".")[-1].startswith("test") or bool(TEST_PATH.search(str(path).replace("\\", "/")))


def normalise_layout(code: str) -> str | None:
    """Put `def` at column 0 and the first body statement at column 4, keeping relative indentation.

    CVEfixes keeps a method's original indentation while ast.get_source_segment drops it from the first line.
    Without this step the indentation alone reveals which source (and so which label) a function came from.
    Returns None when the code is not valid Python 3.
    """
    code = code.replace("\r\n", "\n").strip()
    try:
        fn = ast.parse(code).body[0]
    except (SyntaxError, ValueError, RecursionError, IndexError):
        return None
    if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return None
    lines = code.split("\n")
    extra = fn.body[0].col_offset - 4 if fn.body[0].lineno > fn.lineno else 0
    if extra > 0:
        for i in range(1, len(lines)):
            pad = len(lines[i]) - len(lines[i].lstrip())
            lines[i] = lines[i][min(extra, pad):]
    return "\n".join(line.rstrip() for line in lines)
