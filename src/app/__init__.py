"""Flask web application: paste or upload Python code and see the result for each function.

Run on this computer: python -m flask --app src.app run     then open http://localhost:5000
Submitted code is held in memory for one request. It is never run, saved or written to the log.
"""
import functools, logging, os, secrets, threading, time, warnings
from pathlib import Path

from flask import Flask, g, jsonify, redirect, render_template, request
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFError, CSRFProtect
from werkzeug.exceptions import HTTPException

from src.app import accounts
from src.detector import ROOT, ScanError, advice_for, load_model, scan

MAX_BYTES = 100 * 1024  # below the 500 KB at which Werkzeug starts writing uploads to a temporary file
MAX_FUNCTIONS = 200
MAX_SCANS_AT_ONCE, WAIT_SECONDS = 2, 20
SAMPLE = ROOT / "examples/demo_views.py"
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; "
                               "base-uri 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "Cache-Control": "no-store",
}
MESSAGES = {
    404: "This page does not exist.",
    405: "Open the scan page to submit code.",
    413: f"The code is too large. The limit is {MAX_BYTES // 1024} KB.",
    429: "Too many tries in a short time. Wait a while, then try again.",
}


def read_input():
    """The submitted source code: the uploaded file if there is one, otherwise the text box."""
    upload = request.files.get("file")
    if not upload or not upload.filename:
        return request.form.get("code", "")
    if not upload.filename.lower().endswith(".py"):
        raise ScanError("Choose a file that ends with .py")
    try:
        return upload.read().decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ScanError("The file is not UTF-8 text.") from None


def secret_key(folder):
    """The key that signs cookies and encrypts authenticator secrets. It is made once and is never in Git."""
    if os.environ.get("PYVULN_SECRET_KEY"):
        return os.environ["PYVULN_SECRET_KEY"]
    path = Path(folder) / "secret_key"
    if not path.exists():
        with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            f.write(secrets.token_hex(32))
    return path.read_text()


def create_app(model=None, threshold=None, instance_path=None, **config):
    if model is None:
        model, meta = load_model()
        threshold = meta["threshold"]
    warnings.filterwarnings("ignore", category=SyntaxWarning)  # these warnings would print parts of the submitted code
    app = Flask(__name__, instance_path=str(instance_path or ROOT / "instance"))
    os.makedirs(app.instance_path, exist_ok=True)
    origin = config.setdefault("ORIGIN", os.environ.get("PYVULN_ORIGIN", "http://localhost:5000"))  # the public address; passkeys are tied to it
    https = origin.startswith("https://")
    app.config.update({"SECRET_KEY": secret_key(app.instance_path), "DATABASE": os.path.join(app.instance_path, "pyvuln.db"),
                       "MAX_CONTENT_LENGTH": MAX_BYTES + 4096,  # 4 KB more for the form fields around the file
                       "SESSION_COOKIE_NAME": "__Host-pyvuln" if https else "pyvuln", "SESSION_COOKIE_SECURE": https,
                       "SESSION_COOKIE_HTTPONLY": True, "SESSION_COOKIE_SAMESITE": "Lax", "WTF_CSRF_TIME_LIMIT": None, **config})
    app.logger.setLevel(logging.INFO)
    headers = {**HEADERS, **({"Strict-Transport-Security": "max-age=31536000"} if https else {})}
    slots = threading.BoundedSemaphore(MAX_SCANS_AT_ONCE)

    @app.before_request
    def one_address_only():
        if request.host != origin.split("//")[1]:   # a passkey for localhost does not work on 127.0.0.1, and a false Host header is refused
            return redirect(origin + request.full_path.rstrip("?")) if request.method == "GET" else page("Open the site at " + origin, status=400)

    CSRFProtect(app)
    app.limiter = Limiter(get_remote_address, app=app, storage_uri="memory://", default_limits=["300 per minute"])  # kept on the app: its decorators hold only a weak reference
    accounts.register(app, app.limiter)

    def page(error=None, code="", status=200):
        return render_template("index.html", error=error, code=code, max_kb=MAX_BYTES // 1024, max_functions=MAX_FUNCTIONS), status

    def results_page(source, sample=False):
        start = time.perf_counter()
        if not slots.acquire(timeout=WAIT_SECONDS):
            raise ScanError("The site is busy. Try again in a minute.")
        try:
            results = scan(source, model, threshold, MAX_FUNCTIONS)
        finally:
            slots.release()
        lines = source.split("\n")
        for r in results:
            r["code"] = list(enumerate(lines[r["line"] - 1:r["end_line"]], r["line"]))
            r["advice"] = advice_for(r["cwe"]) if r["cwe"] else None
        seconds, flagged = time.perf_counter() - start, [r for r in results if r["cwe"]]
        app.logger.info("scan done: user=%s bytes=%d functions=%d flagged=%d seconds=%.1f", g.user["id"] if g.user else "sample",
                        len(source), len(results), len(flagged), seconds)
        return {"results": results, "flagged": flagged, "threshold": threshold, "seconds": seconds, "sample": sample}

    sample_results = functools.cache(lambda: results_page(SAMPLE.read_text(encoding="utf-8"), sample=True))

    @app.get("/")
    def index():
        return page(code=SAMPLE.read_text(encoding="utf-8") if "sample" in request.args else "")

    @app.get("/sample")
    def sample():
        """The result for the sample file. It needs no account, because it scans no code from the visitor."""
        return render_template("results.html", **sample_results())

    @app.post("/scan")
    @app.limiter.limit("10 per minute", key_func=lambda: f"user:{g.user['id']}" if g.user else get_remote_address())
    @accounts.signed_in
    def scan_code():
        source = ""
        try:
            source = read_input().replace("\r\n", "\n").replace("\r", "\n")
            if not source.strip():
                raise ScanError("Paste some code or choose a .py file first.")
            if len(source.encode("utf-8", "replace")) > MAX_BYTES:
                return page(MESSAGES[413], status=413)
            return render_template("results.html", **results_page(source))
        except ScanError as e:
            app.logger.info("scan rejected: user=%d bytes=%d", g.user["id"], len(source))
            return page(str(e), source, 400)

    @app.get("/how-it-works")
    def how_it_works():
        return render_template("how.html", threshold=threshold)

    def error_page(message, status):
        if request.is_json:
            return jsonify(error=message), status
        g.setdefault("user", None)
        return page(message, status=status)

    @app.errorhandler(HTTPException)
    def http_error(e):
        text = "This page was open for too long. Try again." if isinstance(e, CSRFError) else MESSAGES.get(e.code, "This request could not be completed.")
        return error_page(text, e.code)

    @app.errorhandler(Exception)
    def server_error(e):
        app.logger.error("server error: %s", type(e).__name__)  # the type only: a message or traceback may quote the submitted code
        return error_page("Something went wrong. Your code was not saved.", 500)

    @app.after_request
    def add_headers(response):
        response.headers.update({k: v for k, v in headers.items() if k != "Cache-Control" or request.endpoint != "static"})
        return response

    return app
