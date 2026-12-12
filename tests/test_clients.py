"""Several OIDC clients behind one application, chosen by host name."""

import datetime
from typing import Any, Dict, Iterator, List, Tuple
from unittest import mock
from urllib.parse import parse_qs, urlparse

import pytest
import requests

from py_oidc_auth import ClientSettings, OIDCAuth, Token
from py_oidc_auth.clients import normalise_host
from py_oidc_auth.exceptions import InvalidRequest

from .conftest import CLIENT_ID, DISCOVERY_URL, _available_backends, serve

OTHER = ClientSettings(
    "no-such-client", client_secret="other-secret", scopes=["email"]
)
"""The client of the host ``localhost``; Keycloak doesn't know it."""


def resolve(host: str) -> Any:
    return {"localhost": OTHER}.get(host)


def make_auth(**kwargs: Any) -> OIDCAuth:
    settings: Dict[str, Any] = dict(
        client_id=CLIENT_ID,
        discovery_url=DISCOVERY_URL,
        scopes="profile email",
        proxy="http://default.example.org",
        broker_mode=True,
        broker_store_url="memory://",
        client_resolver=resolve,
    )
    settings.update(kwargs)
    return OIDCAuth(**settings)


class TestSettings:
    @pytest.mark.parametrize(
        "host,expected",
        [
            ("Example.org:443", "example.org"),
            ("example.org.", "example.org"),
            ("[::1]:7777", "::1"),
            ("::1", "::1"),
            (" HOST ", "host"),
        ],
    )
    def test_normalise_host(self, host: str, expected: str) -> None:
        assert normalise_host(host) == expected

    def test_secret_not_in_repr(self) -> None:
        assert "other-secret" not in repr(OTHER)

    def test_needs_broker_mode(self) -> None:
        with pytest.raises(ValueError, match="broker_mode=True"):
            make_auth(broker_mode=False)

    def test_client_for(self) -> None:
        auth = make_auth()
        assert auth.client_for("LOCALHOST:7777") is OTHER
        for host in (None, "", "127.0.0.1"):
            default = auth.client_for(host)
            assert default.client_id == CLIENT_ID
            assert default.scopes is None
        plain = OIDCAuth(client_id="x", client_secret="s")
        assert plain.client_for("localhost") == ClientSettings("x", "s")

    def test_scopes_per_client(self) -> None:
        auth = make_auth()
        assert auth.requested_scopes(None, OTHER) == ["email"]
        assert auth.requested_scopes(None) == ["profile", "email"]
        with pytest.raises(InvalidRequest):
            auth.requested_scopes("profile", OTHER)


Call = Tuple[str, Dict[str, str], Dict[str, str]]


@pytest.fixture()
def calls() -> Iterator[Tuple[OIDCAuth, List[Call]]]:
    """An auth whose provider calls are recorded instead of sent."""
    auth = make_auth()
    recorded: List[Call] = []

    async def fake(
        method: str,
        endpoint_key: str,
        *,
        data: Any = None,
        headers: Any = None,
    ) -> Dict[str, Any]:
        recorded.append((endpoint_key, dict(data or {}), dict(headers or {})))
        return {
            "device_code": "d",
            "user_code": "u",
            "verification_uri": "https://idp/device",
            "expires_in": 60,
            "access_token": "a",
            "token_type": "Bearer",
            "scope": "openid",
        }

    with mock.patch.object(auth, "make_oidc_request", fake):
        yield auth, recorded


class TestProviderCalls:
    """What is sent to the identity provider for each client."""

    @pytest.mark.asyncio
    async def test_device_flow(self, calls: Tuple[OIDCAuth, List[Call]]) -> None:
        auth, recorded = calls
        await auth.device_flow(host="localhost")
        _, data, headers = recorded[-1]
        assert headers["Authorization"].startswith("Basic ")
        assert "email" in data["scope"].split() and "profile" not in data["scope"]
        await auth.device_flow(host="127.0.0.1")
        _, data, headers = recorded[-1]
        assert data["client_id"] == CLIENT_ID
        assert "Authorization" not in headers

    @pytest.mark.asyncio
    async def test_token_uses_the_client_and_its_proxy(
        self, calls: Tuple[OIDCAuth, List[Call]]
    ) -> None:
        auth, recorded = calls
        other = ClientSettings("c", proxy="https://localhost.example.org")
        with mock.patch.object(auth, "client_resolver", lambda host: other):
            await auth.token("/auth/token", code="x", host="localhost")
        _, data, _ = recorded[-1]
        assert data["client_id"] == "c"
        assert data["redirect_uri"] == "https://localhost.example.org/auth/token"
        await auth.token("/auth/token", code="x")
        _, data, _ = recorded[-1]
        assert data["redirect_uri"] == "http://default.example.org/auth/token"

    @pytest.mark.asyncio
    async def test_broker_paths_pass_the_host_on(self) -> None:
        auth = make_auth()
        broker = await auth._ensure_broker_ready()
        jwt, jti = broker.mint(sub="jane", email=None, roles=[])
        later = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(
            hours=1
        )
        await broker.save_session(
            jti=jti,
            sub="jane",
            refresh_token="idp-refresh",
            expires_at=int(later.timestamp()),
        )
        token = mock.AsyncMock(return_value="idp-token")
        mint = mock.AsyncMock(
            return_value=Token(
                access_token="b",
                token_type="Bearer",
                expires=1,
                refresh_token="b",
                refresh_expires=1,
                scope="openid",
            )
        )
        with mock.patch.object(auth, "token", token), mock.patch.object(
            auth, "mint_and_store", mint
        ):
            await auth.broker_token("/t", refresh_token=jwt, host="localhost")
            assert token.call_args.kwargs["host"] == "localhost"
            assert token.call_args.kwargs["refresh_token"] == "idp-refresh"
            await auth.broker_token("/t", device_code="dc", host="localhost")
            assert token.call_args.kwargs["host"] == "localhost"
            await auth.callback(
                code="c", state="s|http://localhost/cb|verifier", host="localhost"
            )
            assert token.call_args.kwargs["host"] == "localhost"


@pytest.fixture(scope="module", params=_available_backends())
def multi_server(request: pytest.FixtureRequest) -> str:
    """Each backend, with ``localhost`` mapped to the client OTHER."""
    return serve(request.param, make_auth())


class TestAdapters:
    """Every adapter hands the request's host to the auth methods.

    The server listens on 127.0.0.1: requests to ``127.0.0.1`` use the
    default client, requests to ``localhost`` use OTHER, which Keycloak
    answers with 401 (invalid_client).
    """

    @staticmethod
    def as_localhost(url: str) -> str:
        return url.replace("127.0.0.1", "localhost")

    def test_login(self, multi_server: str) -> None:
        for url, client in (
            (multi_server, CLIENT_ID),
            (self.as_localhost(multi_server), OTHER.client_id),
        ):
            res = requests.get(
                f"{url}/api/test/auth/v2/login",
                params={"redirect_uri": "http://localhost/callback"},
                allow_redirects=False,
            )
            assert res.status_code in (302, 303, 307)
            query = parse_qs(urlparse(res.headers["location"]).query)
            assert query["client_id"] == [client]

    def test_logout(self, multi_server: str) -> None:
        for url, client in (
            (multi_server, CLIENT_ID),
            (self.as_localhost(multi_server), OTHER.client_id),
        ):
            res = requests.get(
                f"{url}/api/test/auth/v2/logout",
                params={"post_logout_redirect_uri": "http://localhost/"},
                allow_redirects=False,
            )
            query = parse_qs(urlparse(res.headers["location"]).query)
            assert query["client_id"] == [client]

    def test_device_flow(self, multi_server: str) -> None:
        default = requests.post(f"{multi_server}/api/test/auth/v2/device")
        other = requests.post(
            f"{self.as_localhost(multi_server)}/api/test/auth/v2/device"
        )
        assert default.status_code == 200
        assert other.status_code == 401

    def test_token(self, multi_server: str) -> None:
        data = {"device_code": "bogus"}
        default = requests.post(f"{multi_server}/api/test/auth/v2/token", data=data)
        other = requests.post(
            f"{self.as_localhost(multi_server)}/api/test/auth/v2/token", data=data
        )
        assert default.status_code == 400
        assert other.status_code == 401

    def test_callback(self, multi_server: str) -> None:
        params = {"code": "bogus", "state": "s|http://localhost/cb|verifier"}
        default = requests.get(
            f"{multi_server}/api/test/auth/v2/callback", params=params
        )
        other = requests.get(
            f"{self.as_localhost(multi_server)}/api/test/auth/v2/callback",
            params=params,
        )
        assert default.status_code == 400
        assert other.status_code == 401
