"""Accounts: a passkey, or a password with an authenticator app. No e-mail address is collected, so no code is ever sent by e-mail.

What is stored: user name, password hash (scrypt), public keys of passkeys, encrypted authenticator secret, hashed recovery codes.
Every SQL value is passed as a parameter, never joined into the query text.
"""
import base64, functools, hashlib, hmac, json, re, secrets, sqlite3, time

import pyotp, segno, webauthn
from cryptography.fernet import Fernet
from flask import abort, current_app, flash, g, jsonify, redirect, render_template, request, session, url_for
from flask_limiter.util import get_remote_address
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (AuthenticatorSelectionCriteria, PublicKeyCredentialDescriptor, ResidentKeyRequirement,
                                      UserVerificationRequirement)
from werkzeug.security import check_password_hash, generate_password_hash

LOGIN_SECONDS, STEP_SECONDS, RECENT_SECONDS = 12 * 3600, 600, 600
RECOVERY_CODES = 8
USER_NAME = re.compile(r"[A-Za-z0-9_-]{3,30}")
WRONG = "The details do not match. Check them and try again."      # the same text for every cause, so user names cannot be guessed
DUMMY_HASH = generate_password_hash(secrets.token_hex())           # checked for unknown users, so the answer takes equally long
SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, handle BLOB NOT NULL UNIQUE,
  password TEXT, totp TEXT, totp_step INTEGER NOT NULL DEFAULT 0, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS passkeys(id BLOB PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users ON DELETE CASCADE,
  public_key BLOB NOT NULL, sign_count INTEGER NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS recovery(hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS tokens(hash TEXT PRIMARY KEY, kind TEXT NOT NULL, user_id INTEGER REFERENCES users ON DELETE CASCADE,
  data TEXT NOT NULL, created REAL NOT NULL, expires REAL NOT NULL);
"""


class AccountError(ValueError):
    """The message can be shown to the user."""


def connect(path):
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    return db


def db():
    if "db" not in g:
        g.db = connect(current_app.config["DATABASE"])
    return g.db


def one(sql, *values):
    return db().execute(sql, values).fetchone()


def write(sql, *values):
    """Run one change and return the number of changed rows."""
    with db():
        return db().execute(sql, values).rowcount


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def cipher():
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(current_app.secret_key.encode()).digest()))


# Tokens: signed-in sessions, passkey challenges and half-finished sign-ups. They live in the database, not in the cookie,
# so signing out really ends a session and a challenge can be used only once. The database holds only the hash of a token.
def issue(kind, data, seconds, user_id=None):
    token, now = secrets.token_urlsafe(32), time.time()
    write("DELETE FROM tokens WHERE expires < ?", now)
    write("INSERT INTO tokens VALUES (?, ?, ?, ?, ?, ?)", sha(token), kind, user_id, cipher().encrypt(json.dumps(data).encode()).decode(), now, now + seconds)
    return token


def read(kind, token):
    row = one("SELECT * FROM tokens WHERE hash = ? AND kind = ? AND expires > ?", sha(token or ""), kind, time.time())
    return json.loads(cipher().decrypt(row["data"])) if row else None


def take(kind, token):
    """Read a token and remove it. Only one request can get it."""
    data = read(kind, token)
    return data if data is not None and write("DELETE FROM tokens WHERE hash = ?", sha(token)) else None


def load_user():
    g.user = one("SELECT users.*, tokens.created AS signed_in FROM tokens JOIN users ON users.id = tokens.user_id "
                 "WHERE tokens.hash = ? AND kind = 'login' AND expires > ?", sha(session.get("login", "")), time.time())


def sign_in(user_id, method):
    """Start a new session and return the address of the next page."""
    after = session.get("after", "index")
    write("DELETE FROM tokens WHERE hash = ?", sha(session.get("login", "")))
    session.clear()
    session["login"] = issue("login", {}, LOGIN_SECONDS, user_id)
    current_app.logger.info("sign-in ok: user=%d method=%s", user_id, method)
    return url_for(after)


def failed(method):
    current_app.logger.warning("sign-in failed: method=%s", method)
    raise AccountError(WRONG)


def signed_in(view=None, *, recent=False):
    """Only for signed-in users. With recent=True the sign-in must be new, so an open computer is not enough to take the account."""
    if view is None:
        return functools.partial(signed_in, recent=recent)

    @functools.wraps(view)
    def check(*args, **kwargs):
        if g.user and not (recent and time.time() - g.user["signed_in"] > RECENT_SECONDS):
            return view(*args, **kwargs)
        if recent and g.user:
            session["after"] = "account"
        message = "Sign in again to change your account." if g.user else "Sign in first."
        flash(message)
        if request.is_json:
            return jsonify(error=message, next=url_for("signin")), 401
        return redirect(url_for("signin"))
    return check


def new_name(name):
    name = str(name or "").strip()
    if not USER_NAME.fullmatch(name):
        raise AccountError("Use 3 to 30 letters, numbers, - or _ for the user name.")
    if one("SELECT 1 FROM users WHERE name = ?", name):
        raise AccountError("This user name is taken.")
    return name


def new_password(form, name):
    password = form.get("password", "")
    if not 12 <= len(password) <= 128:
        raise AccountError("Use 12 to 128 characters for the password. A few random words work well.")
    if name.lower() in password.lower() or len(set(password)) < 5:
        raise AccountError("This password is easy to guess. Choose another one.")
    if password != form.get("again"):
        raise AccountError("The two passwords are not the same. Type them again.")
    return generate_password_hash(password)


def add_user(name, handle, password=None, totp=None, totp_step=0):
    try:
        with db():
            return db().execute("INSERT INTO users(name, handle, password, totp, totp_step, created) VALUES (?, ?, ?, ?, ?, ?)",
                                (name, handle, password, totp, totp_step, time.time())).lastrowid
    except sqlite3.IntegrityError:
        raise AccountError("This user name is taken.") from None


def new_recovery_codes(user_id):
    """Replace the codes. They are shown once, for ten minutes, and only their hashes stay."""
    raw = [secrets.token_hex(10) for _ in range(RECOVERY_CODES)]     # 80 random bits each
    with db():
        db().execute("DELETE FROM recovery WHERE user_id = ?", (user_id,))
        db().executemany("INSERT INTO recovery VALUES (?, ?)", [(sha(c), user_id) for c in raw])
    session["codes"] = issue("codes", ["-".join(c[i:i + 5] for i in range(0, 20, 5)) for c in raw], STEP_SECONDS, user_id)


def totp_step(secret, code):
    """The 30-second step that a six-digit code belongs to, or None. One step early or late is accepted for clock differences."""
    now, totp = time.time(), pyotp.TOTP(secret)
    return next((int(now // 30) + i for i in (0, -1, 1) if hmac.compare_digest(totp.at(int(now), i).encode(), code.encode())), None)


def second_factor(user, code):
    code = re.sub(r"[\s-]", "", code).lower()
    if len(code) != 6:
        return bool(write("DELETE FROM recovery WHERE hash = ? AND user_id = ?", sha(code), user["id"]))
    step = totp_step(cipher().decrypt(user["totp"]).decode(), code)
    return bool(step and write("UPDATE users SET totp_step = ? WHERE id = ? AND totp_step < ?", step, user["id"], step))   # each code works once


def relying_party():
    origin = current_app.config["ORIGIN"]
    return {"expected_origin": origin, "expected_rp_id": origin.split("//")[1].split(":")[0]}


def register(app, limiter):
    """Add the account pages to the app."""
    with connect(app.config["DATABASE"]) as first:
        first.executescript(SCHEMA)
    app.before_request(load_user)

    @app.teardown_appcontext
    def close(_):
        if "db" in g:
            g.pop("db").close()

    def user_name():
        body = request.get_json(silent=True) if request.is_json else request.form
        return "name:" + str(body.get("name", "") if hasattr(body, "get") else "").strip().lower()

    by_address = limiter.limit("20 per minute", key_func=get_remote_address, methods=["POST"])
    by_name = limiter.limit("10 per 15 minutes", key_func=user_name, methods=["POST"])    # slows down guessing from many addresses
    sign_ups = limiter.limit("20 per hour", key_func=get_remote_address, methods=["POST"])

    def form_page(template, action, **values):
        """Show a form. When it is sent, run the action, which returns the next address or raises AccountError."""
        if request.method == "GET":
            return render_template(template, **values)
        try:
            return redirect(action(), 303)
        except AccountError as e:
            return render_template(template, error=str(e), name=request.form.get("name", ""), **values), 400

    # --- password and authenticator app
    @app.route("/signup", methods=["GET", "POST"])
    @sign_ups
    def signup():
        def start():
            name = new_name(request.form.get("name"))
            data = {"name": name, "password": new_password(request.form, name), "totp": pyotp.random_base32()}
            session["step"] = issue("signup", data, STEP_SECONDS)
            return url_for("signup_app")
        return redirect(url_for("index")) if g.user else form_page("signup.html", start)

    @app.route("/signup/app", methods=["GET", "POST"])
    @by_address
    def signup_app():
        data = read("signup", session.get("step"))
        if not data:
            flash("That took too long. Start again.")
            return redirect(url_for("signup"))

        def finish():
            step = totp_step(data["totp"], re.sub(r"\s", "", request.form.get("code", "")))
            if not step:
                raise AccountError("This code does not match. Wait for a new code in the app and check the clock of your phone.")
            if take("signup", session.get("step")) is None:
                raise AccountError("Start again.")
            user_id = add_user(data["name"], secrets.token_bytes(32), data["password"], cipher().encrypt(data["totp"].encode()).decode(), step)
            sign_in(user_id, "sign-up")
            new_recovery_codes(user_id)
            return url_for("codes")
        link = pyotp.TOTP(data["totp"]).provisioning_uri(data["name"], issuer_name="PyVuln")
        return form_page("signup_app.html", finish, secret=" ".join(re.findall("....", data["totp"])),
                         qr=segno.make(link, micro=False).svg_inline(scale=5, light="#fff", title="QR code for your authenticator app"))

    @app.route("/signin", methods=["GET", "POST"])
    @by_address
    @by_name
    def signin():
        def check():
            user = one("SELECT * FROM users WHERE name = ?", request.form.get("name", "").strip())
            known = user and user["password"]
            right = check_password_hash(known or DUMMY_HASH, request.form.get("password", "")[:200])
            if not (known and right and second_factor(user, request.form.get("code", ""))):
                failed("password")
            return sign_in(user["id"], "password and code")
        return redirect(url_for("index")) if g.user and "after" not in session else form_page("signin.html", check)

    @app.route("/recover", methods=["GET", "POST"])
    @by_address
    @by_name
    def recover():
        """For a lost passkey. An account with a password uses its recovery code on the sign-in page, together with the password."""
        def check():
            user = one("SELECT * FROM users WHERE name = ? AND password IS NULL", request.form.get("name", "").strip())
            code = re.sub(r"[\s-]", "", request.form.get("code", "")).lower()
            if not user or not write("DELETE FROM recovery WHERE hash = ? AND user_id = ?", sha(code), user["id"]):
                failed("recovery code")
            sign_in(user["id"], "recovery code")
            flash("You are signed in. Add a new passkey now, and remove the one you lost.")
            return url_for("account")
        return form_page("recover.html", check)

    # --- passkeys (WebAuthn)
    def passkey_step(view):
        @functools.wraps(view)
        def run():
            try:
                body = request.get_json(silent=True)
                return view(body if isinstance(body, dict) else {})
            except AccountError as e:
                return jsonify(error=str(e)), 400
            except (WebAuthnException, ValueError, KeyError, TypeError, AttributeError) as e:
                app.logger.warning("passkey refused: %s", type(e).__name__)
                return jsonify(error="This passkey could not be checked. Try again."), 400
        return run

    def recent_if_signed_in(view):
        @functools.wraps(view)
        def run():
            return signed_in(view, recent=True)() if g.user else view()
        return run

    def options_json(options):
        return app.response_class(webauthn.options_to_json(options), mimetype="application/json")

    @app.post("/passkey/new/options")
    @by_address
    @recent_if_signed_in
    @passkey_step
    def passkey_new_options(body):
        user = g.user
        name, handle = (user["name"], user["handle"]) if user else (new_name(body.get("name")), secrets.token_bytes(32))
        mine = db().execute("SELECT id FROM passkeys WHERE user_id = ?", (user["id"],)).fetchall() if user else []
        options = webauthn.generate_registration_options(
            rp_id=relying_party()["expected_rp_id"], rp_name="PyVuln", user_name=name, user_id=handle,
            authenticator_selection=AuthenticatorSelectionCriteria(resident_key=ResidentKeyRequirement.REQUIRED,
                                                                   user_verification=UserVerificationRequirement.REQUIRED),
            exclude_credentials=[PublicKeyCredentialDescriptor(id=p["id"]) for p in mine])
        session["step"] = issue("passkey-new", {"challenge": bytes_to_base64url(options.challenge), "name": name, "handle": bytes_to_base64url(handle),
                                                "user": user["id"] if user else None}, STEP_SECONDS)
        return options_json(options)

    @app.post("/passkey/new")
    @sign_ups
    @recent_if_signed_in
    @passkey_step
    def passkey_new(body):
        step = take("passkey-new", session.pop("step", None))
        if not step or step["user"] != (g.user["id"] if g.user else None):
            raise AccountError("That took too long. Try again.")
        made = webauthn.verify_registration_response(credential=body, expected_challenge=base64url_to_bytes(step["challenge"]),
                                                     require_user_verification=True, **relying_party())
        if one("SELECT 1 FROM passkeys WHERE id = ?", made.credential_id):
            raise AccountError("This passkey is already in use.")
        user_id = step["user"] or add_user(step["name"], base64url_to_bytes(step["handle"]))
        write("INSERT INTO passkeys VALUES (?, ?, ?, ?, ?)", made.credential_id, user_id, made.credential_public_key, made.sign_count, time.time())
        if step["user"]:
            app.logger.info("passkey added: user=%d", user_id)
            return jsonify(next=url_for("account"))
        sign_in(user_id, "sign-up")
        new_recovery_codes(user_id)
        return jsonify(next=url_for("codes"))

    @app.post("/passkey/signin/options")
    @by_address
    @passkey_step
    def passkey_signin_options(body):
        options = webauthn.generate_authentication_options(rp_id=relying_party()["expected_rp_id"], user_verification=UserVerificationRequirement.REQUIRED)
        session["step"] = issue("passkey-signin", {"challenge": bytes_to_base64url(options.challenge)}, STEP_SECONDS)
        return options_json(options)

    @app.post("/passkey/signin")
    @by_address
    @passkey_step
    def passkey_signin(body):
        step = take("passkey-signin", session.pop("step", None))
        if not step:
            raise AccountError("That took too long. Try again.")
        key = one("SELECT passkeys.*, handle FROM passkeys JOIN users ON users.id = user_id WHERE passkeys.id = ?", base64url_to_bytes(body["rawId"]))
        if not key or base64url_to_bytes(body["response"]["userHandle"]) != key["handle"]:
            failed("passkey")
        used = webauthn.verify_authentication_response(credential=body, expected_challenge=base64url_to_bytes(step["challenge"]), credential_public_key=key["public_key"],
                                                       credential_current_sign_count=key["sign_count"], require_user_verification=True, **relying_party())
        write("UPDATE passkeys SET sign_count = ? WHERE id = ?", used.new_sign_count, key["id"])
        return jsonify(next=sign_in(key["user_id"], "passkey"))

    # --- the account page
    @app.get("/account")
    @signed_in
    def account():
        keys = db().execute("SELECT id, created FROM passkeys WHERE user_id = ? ORDER BY created", (g.user["id"],)).fetchall()
        return render_template("account.html", keys=[(k["id"].hex(), time.strftime("%d %B %Y", time.localtime(k["created"]))) for k in keys],
                               left=one("SELECT count(*) AS n FROM recovery WHERE user_id = ?", g.user["id"])["n"])

    @app.get("/account/codes")
    @signed_in
    def codes():
        shown = read("codes", session.get("codes"))
        return render_template("codes.html", codes=shown) if shown else redirect(url_for("account"))

    @app.post("/account/codes")
    @signed_in(recent=True)
    def codes_new():
        new_recovery_codes(g.user["id"])
        return redirect(url_for("codes"), 303)

    @app.route("/account/password", methods=["GET", "POST"])
    @by_address
    @signed_in(recent=True)
    def password():
        if not g.user["password"]:
            return redirect(url_for("account"))

        def change():
            write("UPDATE users SET password = ? WHERE id = ?", new_password(request.form, g.user["name"]), g.user["id"])
            write("DELETE FROM tokens WHERE user_id = ? AND hash != ?", g.user["id"], sha(session["login"]))   # sign out every other device
            app.logger.info("password changed: user=%d", g.user["id"])
            flash("Your password was changed. Other devices were signed out.")
            return url_for("account")
        return form_page("password.html", change)

    @app.post("/account/passkey/remove")
    @signed_in(recent=True)
    def passkey_remove():
        try:
            key = bytes.fromhex(request.form.get("key", ""))
        except ValueError:
            abort(400)
        # one statement, so two requests at the same time cannot remove the last way to sign in
        done = write("DELETE FROM passkeys WHERE id = ? AND user_id = ? AND (? OR (SELECT count(*) FROM passkeys WHERE user_id = ?) > 1)",
                     key, g.user["id"], g.user["password"] is not None, g.user["id"])
        flash("The passkey was removed." if done else "This is your only way to sign in. Add another passkey first.")
        return redirect(url_for("account"), 303)

    @app.post("/signout")
    @signed_in
    def signout():
        if "all" in request.form:
            write("DELETE FROM tokens WHERE user_id = ?", g.user["id"])
        write("DELETE FROM tokens WHERE hash = ?", sha(session["login"]))
        session.clear()
        return redirect(url_for("index"), 303)

    @app.post("/account/delete")
    @signed_in(recent=True)
    def account_delete():
        if request.form.get("name", "").strip().lower() != g.user["name"].lower():
            flash("The user name does not match, so nothing was deleted.")
            return redirect(url_for("account"), 303)
        write("DELETE FROM users WHERE id = ?", g.user["id"])        # keys, codes and sessions go with it
        app.logger.info("account deleted: user=%d", g.user["id"])
        session.clear()
        flash("Your account was deleted.")
        return redirect(url_for("index"), 303)
