from src.data.source_sink import FEATURES, features, find_flows


def flows(code):
    return {(f.cwe, f.source) for f in find_flows(code)}


def test_request_value_is_followed_through_variables():
    code = "def f():\n    n = request.args.get('n')\n    p = os.path.join('/srv', n)\n    return send_file(p)"
    assert [(f.cwe, f.sink, f.line, f.source) for f in find_flows(code)] == [
        ("CWE-22", "os.path.join", 3, "request"), ("CWE-22", "send_file", 4, "request")]


def test_parameter_is_a_weaker_source():
    assert flows("def f(url):\n    return requests.get(url)") == {("CWE-918", "parameter")}


def test_fixed_value_is_not_tracked():
    assert flows("def f():\n    return redirect('/home')") == {("CWE-601", "")}


def test_dictionary_get_and_string_join_are_not_sinks():
    assert flows("def f(d):\n    return ', '.join(d.get('x'))") == set()


def test_loop_and_with_targets():
    code = "def f():\n    for u in request.json['urls']:\n        with urlopen(u) as r:\n            eval(r.read())"
    assert flows(code) == {("CWE-918", "request"), ("CWE-94", "request")}


def test_code_is_only_parsed():
    find_flows("def f(x):\n    raise SystemExit(eval(x))")


def test_feature_row_length_and_guard():
    row = features("def f(u):\n    return redirect(u) if is_safe_url(u) else None")
    assert len(row) == len(FEATURES) and row[FEATURES.index("CWE-601 guards")] > 0
