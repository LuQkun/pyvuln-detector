"""Follow user input (source) to dangerous calls (sinks) inside one function, using the syntax tree only.

The code is parsed, never run. A variable is tracked when it is assigned from a source or from another tracked variable.
Two kinds of source are kept apart: 'request' (data that clearly comes from a web request or the keyboard) and
'parameter' (a function argument, which may or may not be user input).
Limits: one function at a time, no branches, and a clean-up call is only counted, not proven to be correct.
"""
import ast
from typing import NamedTuple

import numpy as np

CWES = ["CWE-22", "CWE-601", "CWE-79", "CWE-918", "CWE-94"]
REQUEST_FIELDS = {"args", "form", "values", "json", "data", "files", "cookies", "headers", "GET", "POST", "FILES", "META", "COOKIES",
                  "body", "params", "query_params", "path_params", "query", "match_info", "view_args", "query_string"}
INPUT_CALLS = {"input", "raw_input", "get_argument", "get_arguments", "get_query_argument", "get_body_argument", "get_json"}
SINKS = {
    "CWE-22": {"open", "send_file", "send_from_directory", "FileResponse", "extract", "extractall", "remove", "unlink", "rmtree", "copyfile",
               "copy", "move", "rename", "read_text", "write_text", "read_bytes", "write_bytes", "listdir", "scandir", "makedirs", "Path", "join"},
    "CWE-601": {"redirect", "HttpResponseRedirect", "HttpResponsePermanentRedirect", "RedirectResponse", "HTTPFound", "HTTPSeeOther",
                "HTTPMovedPermanently", "HTTPTemporaryRedirect"},
    "CWE-79": {"HttpResponse", "Response", "HTMLResponse", "make_response", "mark_safe", "Markup", "SafeString", "SafeText", "HTML",
               "render_template_string"},
    "CWE-918": {"urlopen", "urlretrieve", "Request", "create_connection"},
    "CWE-94": {"eval", "exec", "compile", "execfile", "__import__", "import_module", "from_string", "render_template_string", "Template"},
}
HTTP_CLIENTS = {"requests", "httpx", "session", "aiohttp", "client", "http", "http_client", "urllib3"}
HTTP_VERBS = {"get", "post", "put", "patch", "delete", "head", "options", "request", "fetch", "stream"}
GUARDS = {
    "CWE-22": {"secure_filename", "safe_join", "realpath", "abspath", "commonpath", "commonprefix", "is_relative_to", "basename", "resolve"},
    "CWE-601": {"url_has_allowed_host_and_scheme", "is_safe_url", "urlparse", "urlsplit", "url_for", "reverse"},
    "CWE-79": {"escape", "conditional_escape", "format_html", "clean", "strip_tags", "jsonify", "escapejs"},
    "CWE-918": {"ip_address", "gethostbyname", "getaddrinfo", "urlparse", "urlsplit", "is_private", "is_loopback"},
    "CWE-94": {"literal_eval", "safe_load", "SandboxedEnvironment"},
}


class Flow(NamedTuple):
    cwe: str
    sink: str       # for example 'requests.get'
    line: int       # line inside the function, starting at 1
    source: str     # 'request', 'parameter' or '' when the argument is not tracked


def dotted(node) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{dotted(node.value)}.{node.attr}"
    if isinstance(node, (ast.Call, ast.Subscript, ast.Await)):
        return dotted(getattr(node, "func", None) or node.value)
    return ""


def _reads_request(n) -> bool:
    return isinstance(n, ast.Attribute) and n.attr in REQUEST_FIELDS and dotted(n.value).split(".")[-1] in ("request", "req")


def _source(n, tracked) -> str:
    """The source that this one node is, without the nodes inside it."""
    if _reads_request(n) or isinstance(n, ast.Call) and dotted(n.func).split(".")[-1] in INPUT_CALLS:
        return "request"
    return tracked.get(n.id, "") if isinstance(n, ast.Name) else ""


def _origin(expr, tracked) -> str:
    """The strongest source that an expression contains."""
    found = ""
    for n in ast.walk(expr):
        source = _source(n, tracked)
        if source == "request":
            return source
        found = found or source
    return found


def _html_with_tracked_value(fn, tracked) -> int:
    """Count string expressions that hold both HTML text and a tracked value. Each node is read once, inner nodes first,
    because reading every nested expression again would take minutes on one very long expression."""
    has, count = {}, 0
    for n in reversed(list(ast.walk(fn))):
        value = bool(_source(n, tracked))
        html = isinstance(n, ast.Constant) and isinstance(n.value, str) and "<" in n.value and ">" in n.value
        for child in ast.iter_child_nodes(n):
            child_value, child_html = has.get(child, (False, False))
            value, html = value or child_value, html or child_html
        has[n] = value, html
        count += isinstance(n, (ast.JoinedStr, ast.BinOp)) and value and html
    return count


def _track(fn) -> dict:
    a = fn.args
    params = a.posonlyargs + a.args + a.kwonlyargs + [x for x in (a.vararg, a.kwarg) if x]
    tracked = {p.arg: "parameter" for p in params if p.arg not in ("self", "cls", "request", "req")}
    links = []
    for n in ast.walk(fn):
        if isinstance(n, ast.Assign):
            links += [(t, n.value) for t in n.targets]
        elif isinstance(n, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)) and n.value is not None:
            links.append((n.target, n.value))
        elif isinstance(n, (ast.For, ast.AsyncFor, ast.comprehension)):
            links.append((n.target, n.iter))
        elif isinstance(n, ast.withitem) and n.optional_vars is not None:
            links.append((n.optional_vars, n.context_expr))
    for _ in range(5):                                   # repeat, because a loop can use a variable before it is assigned
        before = dict(tracked)
        for target, value in links:
            origin = _origin(value, tracked)
            for t in ast.walk(target):
                if origin and isinstance(t, ast.Name) and isinstance(t.ctx, ast.Store) and tracked.get(t.id) != "request":
                    tracked[t.id] = origin
        if tracked == before:
            break
    return tracked


def _sink_cwes(name) -> list:
    parts = name.split(".")
    if parts[-1] == "join":
        return ["CWE-22"] if "path" in parts else []     # os.path.join, not ", ".join
    if parts[-1] == "write" and parts[0] == "self":      # Tornado: self.write(html)
        return ["CWE-79"]
    out = [c for c in CWES if parts[-1] in SINKS[c]]
    if len(parts) > 1 and parts[-1] in HTTP_VERBS and any(p.lower().strip("_") in HTTP_CLIENTS for p in parts[:-1]):
        out.append("CWE-918")
    return out


def _function(code):
    return next(n for n in ast.walk(ast.parse(code)) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)))


def find_flows(code: str) -> list[Flow]:
    """Every sink call in the function, with the kind of source that reaches it."""
    fn = _function(code)
    tracked, flows = _track(fn), []
    for n in ast.walk(fn):
        if isinstance(n, ast.Call):
            name = dotted(n.func)
            cwes = _sink_cwes(name)
            if cwes:
                origins = {_origin(x, tracked) for x in [*n.args, *(k.value for k in n.keywords)]}
                source = "request" if "request" in origins else "parameter" if "parameter" in origins else ""
                flows += [Flow(c, name, n.lineno, source) for c in cwes]
    return sorted(flows, key=lambda f: f.line)


FEATURES = [f"{c} {k}" for c in CWES for k in ("sinks", "from parameter", "from request", "guards")] + ["HTML text with tracked value", "reads request", "parameters"]


def features(code: str) -> list[float]:
    """Counts for the classifier, on a log scale."""
    fn = _function(code)
    tracked, flows = _track(fn), find_flows(code)
    calls = [dotted(n.func).split(".")[-1] for n in ast.walk(fn) if isinstance(n, ast.Call)]
    row = []
    for c in CWES:
        mine = [f.source for f in flows if f.cwe == c]
        row += [len(mine), mine.count("parameter"), mine.count("request"), sum(name in GUARDS[c] for name in calls)]
    reads = sum(_reads_request(n) for n in ast.walk(fn))
    return list(np.log1p(row + [_html_with_tracked_value(fn, tracked), reads, sum(v == "parameter" for v in tracked.values())]))
