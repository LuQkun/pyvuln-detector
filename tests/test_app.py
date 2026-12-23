import io, logging, re, time
from concurrent.futures import ThreadPoolExecutor

import pytest

from src import app as web
from src.data.source_sink import features
from tests.test_detector import CODE, StubModel

SECRET = "hunter2-secret-value"


def paste(client, code):
    return client.post("/scan", data={"code": code})


def upload(client, data, name="code.py"):
    return client.post("/scan", data={"code": "", "file": (io.BytesIO(data), name)})


def test_fr1_pasted_code_gives_a_result_for_each_function(client):
    page = paste(client, CODE).get_data(as_text=True)
    assert "2 of 3 functions flagged" in page
    assert all(text in page for text in ("CWE-22", "Path traversal", "A01:2021", "CWE-78", "No finding", "Line 2: user input reaches send_file()"))
    assert re.findall(r'class="hit"><td class="n">(\d+)', page) == ["2", "5"]


def test_fr2_uploaded_file_is_used_and_windows_line_ends_work(client):
    page = upload(client, b"\xef\xbb\xbf" + CODE.replace("\n", "\r\n").encode()).get_data(as_text=True)
    assert "2 of 3 functions flagged" in page and re.findall(r'class="hit"><td class="n">(\d+)', page) == ["2", "5"]


@pytest.mark.parametrize("name, data, message", [("notes.txt", CODE.encode(), "ends with .py"), ("a.py", b"\xff\xfe\x00", "not UTF-8"), ("a.py", b"", "Paste some code")])
def test_fr6_wrong_files(client, name, data, message):
    r = upload(client, data, name)
    assert r.status_code == 400 and message in r.get_data(as_text=True)


@pytest.mark.parametrize("code, message", [("  \n", "Paste some code"), ("x = 1\ndef f(:", "Not valid Python 3 code. Check line 2."), ("x = 1", "No functions found"),
                                           ("def f(): pass\n" * (web.MAX_FUNCTIONS + 1), "The limit is 200"), ("def f():\n    return " + "(" * 5000, "Not valid Python"),
                                           ("def f():\n    return " + "-" * 50000 + "1", ""), ("def f():\n    return a" + ".b" * 40000, "")])
def test_fr6_bad_or_hostile_code_gives_an_error_page(client, code, message):
    r = paste(client, code)
    assert r.status_code == 400 and 'role="alert"' in r.get_data(as_text=True) and message in r.get_data(as_text=True)


@pytest.mark.parametrize("send", [lambda c, big: paste(c, big), lambda c, big: upload(c, big.encode())])
@pytest.mark.parametrize("size", [web.MAX_BYTES + 1, web.MAX_BYTES * 4])
def test_fr6_too_large_input_is_refused(client, send, size):
    r = send(client, "#" * size)
    assert r.status_code == 413 and "too large" in r.get_data(as_text=True)


def test_submitted_html_is_escaped(client):
    attack = "</textarea><script>alert(1)</script>"
    for code in (f'def f():\n    return "{attack}"\n', f'def ping(h):\n    # {attack}\n    return subprocess.call(h, shell=True)\n', attack):
        page = paste(client, code).get_data(as_text=True)
        assert "<script>alert" not in page and "&lt;script&gt;alert" in page


def test_every_page_has_the_security_headers(client):
    for r in (client.get("/"), client.get("/how-it-works"), client.get("/missing"), paste(client, CODE), paste(client, "")):
        assert "script-src 'self'" in r.headers["Content-Security-Policy"] and "unsafe" not in r.headers["Content-Security-Policy"]
        assert r.headers["X-Content-Type-Options"] == "nosniff" and r.headers["Cache-Control"] == "no-store"


def test_log_has_counts_but_never_the_code(client, caplog, capfd, monkeypatch):
    code = CODE + f"\ndef login():\n    password = '{SECRET}\\d'\n"
    with caplog.at_level(logging.INFO):
        assert paste(client, code).status_code == 200
        paste(client, f"def f(: {SECRET}")
        assert "functions=4 flagged=2" in caplog.text
        monkeypatch.setattr(web, "scan", lambda *a: 1 / 0 if a else None)
        r = paste(client, code)
    assert r.status_code == 500 and "ZeroDivisionError" not in r.get_data(as_text=True) and "ZeroDivisionError" in caplog.text
    assert SECRET not in caplog.text + "".join(capfd.readouterr())


def test_deeply_nested_code_that_the_model_cannot_read(client, monkeypatch):
    monkeypatch.setattr(StubModel, "predict_proba", lambda self, codes: [features(c) for c in codes])
    r = paste(client, "def f(x):\n    return x" + ".get(x)" * 900)
    assert r.status_code == 400 and "nested too deeply" in r.get_data(as_text=True)


def test_scans_are_limited_per_minute(make_app, join):
    client = join(make_app(RATELIMIT_ENABLED=True).test_client())
    codes = [paste(client, "").status_code for _ in range(11)]
    assert codes == [400] * 10 + [429]
    assert paste(join(client.application.test_client(), "somebody_else"), "").status_code == 400     # the limit is for each account


def test_only_a_few_scans_run_at_once(client, monkeypatch):
    inside, most = [], []

    def slow(*_):
        inside.append(1)
        most.append(len(inside))
        time.sleep(.2)
        inside.pop()
        return []
    monkeypatch.setattr(web, "scan", slow)
    cookie = client.get_cookie("pyvuln").value

    def send(_):
        c = client.application.test_client()
        c.set_cookie("pyvuln", cookie)
        return paste(c, CODE).status_code
    with ThreadPoolExecutor(6) as pool:
        assert set(pool.map(send, range(6))) == {200}
    assert max(most) == web.MAX_SCANS_AT_ONCE


def test_sample_code_loads(client):
    assert "def fetch_preview" in client.get("/?sample=1").get_data(as_text=True)


def test_visitor_sees_the_sample_result_but_cannot_scan(make_app):
    visitor = make_app().test_client()
    assert "Sign in to scan your own code" in visitor.get("/").get_data(as_text=True)
    assert "of 8 functions flagged" in visitor.get("/sample").get_data(as_text=True)
    r = paste(visitor, CODE)
    assert r.status_code == 302 and r.location == "/signin"


def test_other_host_names_are_not_served(client):
    r = client.get("/how-it-works", base_url="http://127.0.0.1")
    assert r.status_code == 302 and r.location == "http://localhost/how-it-works"
    assert client.post("/scan", data={"code": CODE}, base_url="http://evil.example").status_code == 400
