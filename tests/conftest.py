import pytest

from src import app as web
from src.app import accounts
from tests.test_detector import StubModel


@pytest.fixture
def make_app(tmp_path):
    def make(**config):
        return web.create_app(StubModel(), 0.6, instance_path=tmp_path, **{"ORIGIN": "http://localhost", "RATELIMIT_ENABLED": False, "WTF_CSRF_ENABLED": False, **config})
    return make


@pytest.fixture
def join():
    """Give a client an account and sign it in, without the sign-up pages."""
    def join(client, name="tester"):
        with client.application.test_request_context("/"):
            user_id = accounts.add_user(name, name.encode())
            token = accounts.issue("login", {}, 3600, user_id)
        with client.session_transaction() as s:
            s["login"] = token
        return client
    return join


@pytest.fixture
def client(make_app, join):
    return join(make_app().test_client())
