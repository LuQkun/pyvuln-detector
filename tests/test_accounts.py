"""Accounts and attacks on them. A small software passkey makes real signatures, so the real checks run."""
import hashlib, json, os, re, sqlite3, time

import cbor2, pyotp, pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from webauthn.helpers import base64url_to_bytes as unb64, bytes_to_base64url as b64

from src.app import accounts

PASSWORD = "correct horse battery"


class Passkey:
    def __init__(self):
        self.key, self.id, self.count = ec.generate_private_key(ec.SECP256R1()), os.urandom(16), 0

    def data(self, kind, options, origin, verified):
        self.count += 1
        client = json.dumps({"type": kind, "challenge": options["challenge"], "origin": origin}).encode()
        flags = 0x01 | (0x04 if verified else 0) | (0x40 if kind == "webauthn.create" else 0)
        return client, hashlib.sha256(b"localhost").digest() + bytes([flags]) + self.count.to_bytes(4, "big")

    def reply(self, **response):
        return {"id": b64(self.id), "rawId": b64(self.id), "type": "public-key", "clientExtensionResults": {}, "response": {k: b64(v) for k, v in response.items()}}

    def create(self, options, origin="http://localhost", verified=True):
        self.handle = unb64(options["user"]["id"])
        client, auth = self.data("webauthn.create", options, origin, verified)
        n = self.key.public_key().public_numbers()
        public = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")})
        auth += bytes(16) + len(self.id).to_bytes(2, "big") + self.id + public
        return self.reply(clientDataJSON=client, attestationObject=cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth}))

    def get(self, options, origin="http://localhost", verified=True, signer=None):
        client, auth = self.data("webauthn.get", options, origin, verified)
        signature = (signer or self.key).sign(auth + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
        return self.reply(clientDataJSON=client, authenticatorData=auth, signature=signature, userHandle=self.handle)


@pytest.fixture
def app(make_app):
    return make_app()


@pytest.fixture
def web(app):
    return app.test_client()


def passkey_signup(web, name="aina"):
    key = Passkey()
    r = web.post("/passkey/new", json=key.create(web.post("/passkey/new/options", json={"name": name}).json))
    assert r.json == {"next": "/account/codes"}, r.json
    return key


def passkey_signin(web, key, **how):
    return web.post("/passkey/signin", json=key.get(web.post("/passkey/signin/options", json={}).json, **how))


def password_signup(web, name="aina"):
    web.post("/signup", data={"name": name, "password": PASSWORD, "again": PASSWORD})
    secret = re.search(r'class="secret">([A-Z2-7 ]+)<', web.get("/signup/app").get_data(as_text=True))[1].replace(" ", "")
    r = web.post("/signup/app", data={"code": pyotp.TOTP(secret).now()})
    assert r.location == "/account/codes", r.get_data(as_text=True)
    return pyotp.TOTP(secret), codes(web)


def codes(web):
    return re.findall(r"<li><code>([0-9a-f-]+)", web.get("/account/codes").get_data(as_text=True))


def signin(web, code, name="aina", password=PASSWORD):
    return web.post("/signin", data={"name": name, "password": password, "code": code})


def next_code(totp):
    return totp.at(int(time.time()) + 30)      # the code of the sign-up step was used already


def signed_in(web):
    return web.get("/account").status_code == 200


# --- the normal way
def test_passkey_sign_up_and_sign_in(app, web):
    key = passkey_signup(web)
    assert signed_in(web) and len(codes(web)) == 8
    other = app.test_client()
    assert passkey_signin(other, key).json == {"next": "/"} and signed_in(other)


def test_password_needs_the_app_code_and_a_code_works_once(app, web):
    totp, _ = password_signup(web)
    code = next_code(totp)
    a, b = app.test_client(), app.test_client()
    for wrong in (signin(a, "000000"), signin(a, ""), signin(a, code, password="wrong password 1"), signin(a, code, name="nobody")):
        assert wrong.status_code == 400 and accounts.WRONG in wrong.get_data(as_text=True)      # the same answer every time
    assert signin(a, code).status_code == 303 and signed_in(a)
    assert signin(b, code).status_code == 400 and not signed_in(b)


def test_recovery_codes_work_once_and_new_ones_replace_them(app, web):
    _, saved = password_signup(web)
    a = app.test_client()
    assert signin(a, saved[0]).status_code == 303
    assert signin(app.test_client(), saved[0]).status_code == 400
    a.post("/account/codes")
    assert signin(app.test_client(), saved[1]).status_code == 400 and signin(app.test_client(), codes(a)[0]).status_code == 303


def test_recovery_code_alone_works_only_for_an_account_without_a_password(app, web):
    _, saved = password_signup(web)
    a, b = app.test_client(), app.test_client()
    assert a.post("/recover", data={"name": "aina", "code": saved[0]}).status_code == 400
    passkey_signup(b, "farah")
    code = codes(b)[0]
    assert a.post("/recover", data={"name": "farah", "code": code}).location == "/account"
    assert app.test_client().post("/recover", data={"name": "farah", "code": code}).status_code == 400


# --- attacks
@pytest.mark.parametrize("how", [{"origin": "http://pyvuln-login.example"}, {"verified": False}, {"signer": ec.generate_private_key(ec.SECP256R1())}])
def test_passkey_from_a_fake_site_without_pin_or_with_a_false_signature_is_refused(app, web, how):
    key, other = passkey_signup(web), app.test_client()
    assert passkey_signin(other, key, **how).status_code == 400 and not signed_in(other)


def test_passkey_reply_cannot_be_used_again(app, web):
    key, other = passkey_signup(web), app.test_client()
    reply = key.get(other.post("/passkey/signin/options", json={}).json)
    assert other.post("/passkey/signin", json=reply).status_code == 200
    other.post("/signout")
    other.post("/passkey/signin/options", json={})
    assert other.post("/passkey/signin", json=reply).status_code == 400 and not signed_in(other)


@pytest.mark.parametrize("body", [None, [], "x", {}, {"rawId": 5}, {"rawId": "AA", "response": None}, {"rawId": "AA", "response": {"userHandle": "AA"}}])
def test_broken_passkey_messages_are_refused(web, body):
    for url in ("/passkey/new", "/passkey/signin"):
        web.post(url + "/options", json={"name": "aina"})
        assert web.post(url, json=body).status_code == 400


@pytest.mark.parametrize("text", ["' OR '1'='1", "aina' --", "aina'; DROP TABLE users; --", "\" OR 1=1 --", "aina' UNION SELECT 1,2,3,4,5,6,7 --"])
def test_sql_injection_does_nothing(app, web, text):
    totp, saved = password_signup(web)
    other = app.test_client()
    replies = [signin(other, next_code(totp), name=text), signin(other, text), signin(other, next_code(totp), password=text),
               other.post("/recover", data={"name": text, "code": text}), other.post("/signup", data={"name": text, "password": PASSWORD, "again": PASSWORD}),
               other.post("/passkey/new/options", json={"name": text})]
    assert [r.status_code for r in replies] == [400] * 6 and not signed_in(other)
    assert signin(other, next_code(totp)).status_code == 303                                     # the table and the account are still there


def test_guessing_is_slowed_down_for_each_user_name_and_address(make_app):
    web = make_app(RATELIMIT_ENABLED=True).test_client()

    def guess(name, address):
        return web.post("/signin", data={"name": name, "password": "x", "code": "1"}, environ_overrides={"REMOTE_ADDR": address}).status_code
    assert [guess("aina", f"10.0.0.{i}") for i in range(11)] == [400] * 10 + [429]               # many addresses, one account
    assert guess(" AINA", "10.0.1.1") == 429 and guess("farah", "10.0.1.1") == 400
    assert [guess(f"user{i}", "10.0.2.1") for i in range(21)] == [400] * 20 + [429]              # one address, many accounts


def test_every_changing_request_needs_the_csrf_token(make_app, join):
    web = join(make_app(WTF_CSRF_ENABLED=True).test_client())
    changing = [r.rule for r in web.application.url_map.iter_rules() if "POST" in r.methods]
    assert len(changing) >= 13
    for url in changing:
        assert web.post(url, data={"name": "tester"}).status_code == web.post(url, json={}).status_code == 400, url
    token = re.search(r'csrf-token" content="([^"]+)', web.get("/account").get_data(as_text=True))[1]
    assert signed_in(web) and web.post("/signout", data={"csrf_token": token}).status_code == 303 and not signed_in(web)


def test_a_copied_cookie_stops_working_after_sign_out(app, web):
    passkey_signup(web)
    copy = web.get_cookie("pyvuln").value
    thief = app.test_client()
    thief.set_cookie("pyvuln", copy)
    assert signed_in(thief)
    web.post("/signout")
    assert not signed_in(thief)


def test_cookie_flags(make_app, join):
    flags = make_app().test_client().post("/passkey/signin/options", json={}).headers["Set-Cookie"]
    assert "HttpOnly" in flags and "SameSite=Lax" in flags
    r = make_app(ORIGIN="https://pyvuln.example").test_client().post("/passkey/signin/options", json={}, base_url="https://pyvuln.example")
    assert r.headers["Set-Cookie"].startswith("__Host-pyvuln=") and "Secure" in r.headers["Set-Cookie"] and "Strict-Transport-Security" in r.headers


def test_account_changes_need_a_new_sign_in(app, web):
    key = passkey_signup(web)
    with app.app_context():
        accounts.write("UPDATE tokens SET created = created - 3600")
    assert signed_in(web)
    for url in ("/account/codes", "/account/passkey/remove", "/account/delete", "/account/password"):
        assert web.post(url, data={"name": "aina"}).location == "/signin"
    assert web.post("/passkey/new/options", json={}).status_code == 401
    assert "Sign in again" in web.get("/signin").get_data(as_text=True)
    assert passkey_signin(web, key).json == {"next": "/account"} and web.post("/passkey/new/options", json={}).status_code == 200


def test_one_user_cannot_change_another_and_the_last_passkey_stays(app, web, join):
    key, other = passkey_signup(web), app.test_client()
    passkey_signup(other, "farah")
    other.post("/account/passkey/remove", data={"key": key.id.hex()})
    assert passkey_signin(app.test_client(), key).status_code == 200
    web.post("/account/passkey/remove", data={"key": key.id.hex()})                              # the only one
    assert passkey_signin(app.test_client(), key).status_code == 200
    second = Passkey()
    assert web.post("/passkey/new", json=second.create(web.post("/passkey/new/options", json={}).json)).json == {"next": "/account"}
    web.post("/account/passkey/remove", data={"key": key.id.hex()})
    assert passkey_signin(app.test_client(), key).status_code == 400 and passkey_signin(app.test_client(), second).status_code == 200


def test_new_password_signs_out_other_devices(app, web):
    totp, saved = password_signup(web)
    other = app.test_client()
    signin(other, saved[0])
    assert web.post("/account/password", data={"password": "short"}).status_code == 400
    assert web.post("/account/password", data={"password": "purple tractor lamp", "again": "purple tractor lamp"}).location == "/account"
    assert signed_in(web) and not signed_in(other)
    assert signin(other, saved[1]).status_code == 400 and signin(other, saved[1], password="purple tractor lamp").status_code == 303


@pytest.mark.parametrize("name, password", [("ab", PASSWORD), ("a b c", PASSWORD), ("<b>aina</b>", PASSWORD), ("aina", "short"), ("aina", "my-aina-password"), ("aina", "a" * 20), ("taken", PASSWORD)])
def test_bad_sign_up_details(app, web, join, name, password):
    join(app.test_client(), "Taken")
    r = web.post("/signup", data={"name": name, "password": password, "again": password})
    assert r.status_code == 400 and "<b>aina" not in r.get_data(as_text=True)


def test_the_two_passwords_must_be_the_same(app, web):
    for again in ({}, {"again": PASSWORD + "x"}):
        r = web.post("/signup", data={"name": "aina", "password": PASSWORD, **again})
        assert r.status_code == 400 and "not the same" in r.get_data(as_text=True)
    password_signup(web)
    assert web.post("/account/password", data={"password": "purple tractor lamp", "again": "purple tractor lamb"}).status_code == 400


def test_a_user_name_belongs_to_one_person(app, web):
    key, other = passkey_signup(web), app.test_client()
    for name in ("aina", "AINA", " Aina "):
        r = other.post("/signup", data={"name": name, "password": PASSWORD, "again": PASSWORD})
        assert r.status_code == 400 and "taken" in r.get_data(as_text=True)
        assert "taken" in other.post("/passkey/new/options", json={"name": name}).json["error"]
    late = app.test_client()                                                                     # both start before either one finishes
    options = [c.post("/passkey/new/options", json={"name": "farah"}).json for c in (other, late)]
    assert [c.post("/passkey/new", json=Passkey().create(o)).status_code for c, o in zip((other, late), options)] == [200, 400]
    assert passkey_signin(app.test_client(), key).status_code == 200


def test_the_database_and_the_log_hold_no_secret(app, web, tmp_path, caplog):
    caplog.set_level("INFO")
    totp, saved = password_signup(web)
    signin(app.test_client(), "123456", password="Wrong secret 42")
    signin(app.test_client(), saved[0])
    with web.session_transaction() as s:
        login = s["login"]
    dump = "\n".join(sqlite3.connect(tmp_path / "pyvuln.db").iterdump())
    for secret in (PASSWORD, totp.secret, saved[1], saved[1].replace("-", ""), login, "Wrong secret 42"):
        assert secret not in dump and secret not in caplog.text
    assert "scrypt:" in dump and "sign-in failed" in caplog.text


def test_delete_removes_everything(app, web, tmp_path):
    key = passkey_signup(web)
    web.post("/account/delete", data={"name": "wrong"})
    assert signed_in(web)
    web.post("/account/delete", data={"name": "aina"})
    assert not signed_in(web) and passkey_signin(app.test_client(), key).status_code == 400
    db = sqlite3.connect(tmp_path / "pyvuln.db")
    assert [db.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in ("users", "passkeys", "recovery")] == [0, 0, 0]
