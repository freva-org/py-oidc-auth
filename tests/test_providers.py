"""Several identity providers, their sessions, and token exchange."""

import base64
import json
import time
from typing import Any, Dict, Iterator, List, Optional, Tuple, cast
from unittest import mock

import jwt as pyjwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from py_oidc_auth import (
    ClientSettings,
    IdentityProvider,
    InMemoryBrokerStore,
    OIDCAuth,
    SQLAlchemyBrokerStore,
    Token,
)
from py_oidc_auth.auth_base import exchanged_token
from py_oidc_auth.exceptions import InvalidRequest


class Issuer:
    """A fake identity provider: a key pair and an issuer URL."""

    def __init__(self, name: str) -> None:
        self.url = f"https://{name}.example.org/realms/main"
        self.kid = f"{name}-key"
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def provider(self, **kwargs: Any) -> IdentityProvider:
        return IdentityProvider(
            "", issuer=self.url, jwks_uri=f"{self.url}/certs", **kwargs
        )

    def jwk(self) -> Dict[str, Any]:
        jwk: Dict[str, Any] = json.loads(
            pyjwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key())
        )
        return {**jwk, "kid": self.kid, "alg": "RS256", "use": "sig"}

    def token(self, signer: Optional["Issuer"] = None, **claims: Any) -> str:
        signer = signer or self
        payload = {
            "iss": self.url,
            "sub": "u-1",
            "preferred_username": "jane",
            "aud": "hpc-gateway",
            "azp": "freva",
            "exp": int(time.time()) + 300,
            "iat": int(time.time()),
            **claims,
        }
        return pyjwt.encode(
            payload, signer.key, algorithm="RS256", headers={"kid": signer.kid}
        )


A, B, C = Issuer("idp-a"), Issuer("idp-b"), Issuer("idp-c")


async def seed_keys(auth: OIDCAuth, *issuers: Issuer) -> None:
    """Give each provider of *auth* the key of its issuer, no HTTP."""
    for state in auth._providers.values():
        await auth._ensure_auth_initialized(state)
        assert state.verifier is not None
        cache = state.verifier._jwks_cache
        cache._keys = {i.kid: i.jwk() for i in issuers if i.url == state.issuer}
        cache._fetched_at = time.monotonic()
        cache._fetch = mock.AsyncMock()  # type: ignore[method-assign]


@pytest.fixture()
async def gateway() -> OIDCAuth:
    """A resource server that trusts providers A and B, not C."""
    auth = OIDCAuth(
        providers=[
            A.provider(
                audience="hpc-gateway",
                allowed_clients=["freva"],
                claims={"roles": ["hpc-user"]},
            ),
            B.provider(audience="hpc-gateway"),
        ]
    )
    await seed_keys(auth, A, B)
    return auth


class TestSettings:
    def test_key(self) -> None:
        assert IdentityProvider("https://x/.well-known").key == "https://x/.well-known"
        assert IdentityProvider("", issuer="https://x").key == "https://x"

    def test_client_default(self) -> None:
        assert ClientSettings("c").provider is None

    def test_one_state_per_provider(self) -> None:
        auth = OIDCAuth(providers=[A.provider(), A.provider(audience="other")])
        assert list(auth._providers) == [A.url]

    def test_claims_match(self) -> None:
        """A provider's setting wins; without one it inherits the app's."""
        inherit, own = A.provider(), B.provider(claims_match="all")
        auth = OIDCAuth(claims_match="any", providers=[inherit, own])
        assert auth._state(inherit).config.claims_match == "any"
        assert auth._state(own).config.claims_match == "all"
        with pytest.raises(ValueError, match="claims_match"):
            OIDCAuth(providers=[A.provider(claims_match="most")])


class TestValidation:
    async def test_tokens_of_each_provider(self, gateway: OIDCAuth) -> None:
        token = await gateway._get_token(A.token(roles=["hpc-user"]))
        assert token.iss == A.url and token.azp == "freva"
        token = await gateway._get_token(B.token(azp="anyone"))
        assert token.iss == B.url

    async def test_untrusted_issuer(self, gateway: OIDCAuth) -> None:
        with pytest.raises(InvalidRequest) as exc:
            await gateway._get_token(C.token())
        assert exc.value.status_code == 401
        assert "Untrusted token issuer" in exc.value.detail

    async def test_forged_with_another_providers_key(self, gateway: OIDCAuth) -> None:
        with pytest.raises(InvalidRequest) as exc:
            await gateway._get_token(A.token(signer=B, roles=["hpc-user"]))
        assert exc.value.status_code == 401

    async def test_allowed_clients(self, gateway: OIDCAuth) -> None:
        with pytest.raises(InvalidRequest) as exc:
            await gateway._get_token(A.token(azp="intruder", roles=["hpc-user"]))
        assert "intruder" in exc.value.detail

    async def test_claims_of_the_provider(self, gateway: OIDCAuth) -> None:
        with pytest.raises(InvalidRequest) as exc:
            await gateway._get_token(A.token(roles=["other"]))
        assert exc.value.status_code == 401
        # Explicit claims of a route apply on top, never instead.
        with pytest.raises(InvalidRequest):
            await gateway._get_token(B.token(), effective_claims={"roles": ["admin"]})
        with pytest.raises(InvalidRequest):
            await gateway._get_token(A.token(roles=["admin"]), effective_claims={})
        with pytest.raises(InvalidRequest):
            await gateway._get_token(
                A.token(roles=["admin"]), effective_claims={"roles": ["admin"]}
            )
        both = A.token(roles=["admin", "hpc-user"])
        token = await gateway._get_token(both, effective_claims={"roles": ["admin"]})
        assert token.iss == A.url

    async def test_audience(self, gateway: OIDCAuth) -> None:
        with pytest.raises(InvalidRequest):
            await gateway._get_token(B.token(aud="freva"))

    async def test_no_provider_at_all(self) -> None:
        auth = OIDCAuth()
        for token in (None, B.token()):
            with pytest.raises(InvalidRequest) as exc:
                await auth._get_token(token)
            assert exc.value.status_code == 503

    def test_issuer_from_nowhere(self) -> None:
        state = OIDCAuth()._state(IdentityProvider("", jwks_uri="https://x/certs"))
        assert state.configured and state.expected_issuer() is None

    async def test_garbage(self, gateway: OIDCAuth) -> None:
        with pytest.raises(InvalidRequest) as exc:
            await gateway._get_token("not-a-jwt")
        assert exc.value.status_code == 401

    async def test_explicit_provider(self) -> None:
        provider = B.provider()
        auth = OIDCAuth(providers=[A.provider()])
        auth._state(provider)
        await seed_keys(auth, A, B)
        token = await auth._get_token(B.token(), provider=provider)
        assert token.iss == B.url
        with pytest.raises(InvalidRequest):
            await auth._get_token(A.token(), provider=provider)

    async def test_listed_provider_wins_over_the_default(self) -> None:
        """The default and a listed provider share an issuer."""
        auth = OIDCAuth(
            client_id="x",
            issuer=B.url,
            jwks_uri=f"{B.url}/certs",
            providers=[B.provider(allowed_clients=["freva"])],
        )
        await seed_keys(auth, B)
        await auth._ensure_auth_initialized()
        assert auth._verifier is not None
        auth._verifier._jwks_cache._keys = {B.kid: B.jwk()}
        auth._verifier._jwks_cache._fetched_at = time.monotonic()
        assert (await auth._get_token(B.token())).azp == "freva"
        with pytest.raises(InvalidRequest) as exc:
            await auth._get_token(B.token(azp="intruder"))
        assert "intruder" in exc.value.detail

    async def test_litestar_required(self) -> None:
        litestar = pytest.importorskip("litestar")
        from litestar.testing import TestClient

        from py_oidc_auth import LitestarOIDCAuth

        auth = LitestarOIDCAuth(providers=[B.provider(audience="hpc-gateway")])
        await seed_keys(auth, B)

        @litestar.get("/jobs", dependencies={"token": auth.required()})
        async def jobs(token: Any) -> Dict[str, Any]:
            return {"user": token.preferred_username}

        app = litestar.Litestar(route_handlers=[jobs])
        with TestClient(app) as client:
            ok = client.get("/jobs", headers={"Authorization": f"Bearer {B.token()}"})
            assert ok.status_code == 200 and ok.json() == {"user": "jane"}
            refused = client.get(
                "/jobs", headers={"Authorization": f"Bearer {C.token()}"}
            )
            assert refused.status_code == 401


def broker_auth(**kwargs: Any) -> OIDCAuth:
    partner = A.provider()
    clients = {
        "partner.example.org": ClientSettings(
            "freva", client_secret="s3cret", provider=partner
        ),
        "public.example.org": ClientSettings("freva-public", provider=partner),
    }
    return OIDCAuth(
        broker_mode=True,
        broker_store_obj=InMemoryBrokerStore(),
        broker_audience="myapp",
        client_resolver=clients.get,
        **kwargs,
    )


def idp_token(access: str, refresh: Optional[str] = "idp-refresh") -> Token:
    return Token(
        access_token=access,
        token_type="Bearer",
        expires=int(time.time()) + 300,
        refresh_token=refresh,
        refresh_expires=int(time.time()) + 3600,
        scope="openid",
    )


async def login(auth: OIDCAuth, host: str = "partner.example.org") -> str:
    """Mint a broker JWT for a login at provider A on *host*."""
    provider = auth.client_for(host).provider
    auth._state(provider)
    await seed_keys(auth, A)
    with mock.patch.object(auth, "make_oidc_request", mock.AsyncMock(return_value={})):
        minted = await auth.mint_and_store(
            idp_token(A.token(aud=None)), provider=provider
        )
    return minted.access_token


def jti_of(jwt: str) -> str:
    return str(pyjwt.decode(jwt, options={"verify_signature": False})["jti"])


class TestSessions:
    async def test_records_the_issuer(self) -> None:
        auth = broker_auth()
        jwt = await login(auth)
        broker = await auth._ensure_broker_ready()
        session = await broker.session(jti_of(jwt))
        assert session["issuer"] == A.url
        assert session["refresh_token"] == "idp-refresh"

    async def test_refresh_goes_to_the_sessions_provider(self) -> None:
        auth = broker_auth()
        jwt = await login(auth)
        fresh = idp_token(A.token(aud=None), refresh="next")
        with (
            mock.patch.object(
                auth, "token", mock.AsyncMock(return_value=fresh)
            ) as token,
            mock.patch.object(
                auth, "make_oidc_request", mock.AsyncMock(return_value={})
            ),
        ):
            # Another host: the session still knows its provider.
            await auth.broker_refresh(jwt, "/t", host="elsewhere.example.org")
        assert token.await_args.kwargs["provider"].key == A.url

    async def test_default_sessions_record_no_issuer(self) -> None:
        auth = broker_auth()
        broker = await auth._ensure_broker_ready()
        await broker.save_session("j", "u", "r", int(time.time()) + 60)
        provider = await auth._session_provider(
            await broker.session("j"), "partner.example.org"
        )
        assert provider is not None and provider.key == A.url
        assert await auth._session_provider({"issuer": ""}, None) is None

    async def test_provider_gone(self) -> None:
        auth = broker_auth()
        with pytest.raises(InvalidRequest) as exc:
            await auth._session_provider({"issuer": C.url}, None)
        assert exc.value.status_code == 401


@pytest.fixture()
def exchange_calls() -> Iterator[Tuple[OIDCAuth, List[Dict[str, Any]]]]:
    auth = broker_auth()
    calls: List[Dict[str, Any]] = []

    async def fake(
        method: str,
        endpoint_key: str,
        *,
        data: Any = None,
        headers: Any = None,
        provider: Any = None,
    ) -> Dict[str, Any]:
        calls.append(
            {
                "key": endpoint_key,
                "data": data,
                "headers": headers,
                "provider": provider,
            }
        )
        if data and data.get("grant_type", "").endswith("token-exchange"):
            return {
                "access_token": "for-the-gateway",
                "token_type": "Bearer",
                "expires_in": 600,
                "scope": "profile hpc-gateway-aud",
                "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
            }
        if data and data.get("grant_type") == "refresh_token":
            return {
                "access_token": A.token(aud=None),
                "token_type": "Bearer",
                "expires_in": 300,
                "refresh_token": "rotated",
                "refresh_expires_in": 3600,
                "scope": "openid",
            }
        return {}

    with mock.patch.object(auth, "make_oidc_request", fake):
        yield auth, calls


class TestExchange:
    async def test_exchange(
        self, exchange_calls: Tuple[OIDCAuth, List[Dict[str, Any]]]
    ) -> None:
        auth, calls = exchange_calls
        jwt = await login(auth)
        token = await auth.exchange_token(
            jwt, "hpc-gateway", scope="hpc-gateway-aud", host="partner.example.org"
        )
        assert token.access_token == "for-the-gateway"
        assert token.refresh_token is None and token.expires > time.time()
        refresh, exchange = calls[-2:]
        assert refresh["data"]["refresh_token"] == "idp-refresh"
        data = exchange["data"]
        assert data["grant_type"] == "urn:ietf:params:oauth:grant-type:token-exchange"
        assert data["audience"] == "hpc-gateway"
        assert data["scope"] == "hpc-gateway-aud"
        assert data["requested_token_type"].endswith("access_token")
        assert data["subject_token"] != "idp-refresh"
        assert exchange["headers"]["Authorization"].startswith("Basic ")
        assert "client_id" not in data
        assert exchange["provider"].key == A.url
        # The rotated refresh token is kept for the next exchange.
        broker = await auth._ensure_broker_ready()
        session = await broker.session(jti_of(jwt))
        assert session["refresh_token"] == "rotated"
        assert session["issuer"] == A.url

    async def test_idp_token(
        self, exchange_calls: Tuple[OIDCAuth, List[Dict[str, Any]]]
    ) -> None:
        auth, calls = exchange_calls
        jwt = await login(auth)
        token = await auth.idp_token(jwt, host="partner.example.org")
        claims = pyjwt.decode(token.access_token, options={"verify_signature": False})
        assert claims["iss"] == A.url
        assert token.refresh_token is None and token.refresh_expires is None
        assert [c["data"]["grant_type"] for c in calls if c["data"]] == [
            "refresh_token"
        ]
        assert calls[-1]["provider"].key == A.url
        broker = await auth._ensure_broker_ready()
        assert (await broker.session(jti_of(jwt)))["refresh_token"] == "rotated"
        with pytest.raises(RuntimeError):
            await OIDCAuth(providers=[A.provider()]).idp_token(jwt)

    async def test_public_client(
        self, exchange_calls: Tuple[OIDCAuth, List[Dict[str, Any]]]
    ) -> None:
        auth, calls = exchange_calls
        jwt = await login(auth, "public.example.org")
        await auth.exchange_token(jwt, "hpc-gateway", host="public.example.org")
        assert calls[-1]["data"]["client_id"] == "freva-public"
        assert "scope" not in calls[-1]["data"]

    async def test_needs_a_refresh_token(
        self, exchange_calls: Tuple[OIDCAuth, List[Dict[str, Any]]]
    ) -> None:
        auth, _ = exchange_calls
        jwt = await login(auth)
        broker = await auth._ensure_broker_ready()
        await broker.save_session(jti_of(jwt), "u", "", int(time.time()) + 60)
        with pytest.raises(InvalidRequest) as exc:
            await auth.exchange_token(jwt, "hpc-gateway")
        assert exc.value.status_code == 401

    async def test_session_gone(
        self, exchange_calls: Tuple[OIDCAuth, List[Dict[str, Any]]]
    ) -> None:
        auth, _ = exchange_calls
        jwt = await login(auth)
        broker = await auth._ensure_broker_ready()
        await broker.delete_session(jti_of(jwt))
        with pytest.raises(InvalidRequest) as exc:
            await auth.exchange_token(jwt, "hpc-gateway")
        assert "re-authenticate" in exc.value.detail

    async def test_invalid_jwt(self) -> None:
        auth = broker_auth()
        with pytest.raises(InvalidRequest) as exc:
            await auth.exchange_token("garbage", "hpc-gateway")
        assert exc.value.status_code == 401

    async def test_needs_broker_mode(self) -> None:
        with pytest.raises(RuntimeError):
            await OIDCAuth(providers=[A.provider()]).exchange_token("x", "y")

    def test_exchanged_token(self) -> None:
        token = exchanged_token({"access_token": "a", "expires_in": 60}, now=1000)
        assert token.expires == 1060 and token.token_type == "Bearer"
        assert token.scope == "" and token.refresh_token is None
        with pytest.raises(InvalidRequest) as exc:
            exchanged_token({"error": "invalid_target"})
        assert exc.value.status_code == 502


@pytest.fixture()
async def resource_server() -> Tuple[OIDCAuth, List[Dict[str, Any]]]:
    """A service that exchanges tokens freva sends: own client at A, none at B.

    The token endpoint answers an exchange with whatever the test puts into
    ``calls[0]`` (``{"answer": ...}``), or with a token for the service.
    """
    auth = OIDCAuth(
        providers=[
            A.provider(
                audience="hpc-gateway",
                allowed_clients=["freva"],
                claims={"roles": ["hpc-user"]},
                client_id="hpc-gateway",
                client_secret="gw-secret",
            ),
            B.provider(audience="hpc-gateway"),
        ]
    )
    await seed_keys(auth, A, B)
    calls: List[Dict[str, Any]] = [{}]

    async def fake(
        method: str,
        endpoint_key: str,
        *,
        data: Any = None,
        headers: Any = None,
        provider: Any = None,
    ) -> Dict[str, Any]:
        calls.append(
            {
                "key": endpoint_key,
                "data": data,
                "headers": headers,
                "provider": provider,
            }
        )
        answer = calls[0].get("answer")
        if answer is not None:
            return cast(Dict[str, Any], answer)
        return {
            "access_token": A.token(azp="hpc-gateway", roles=["hpc-user"]),
            "token_type": "Bearer",
            "expires_in": 300,
        }

    auth.make_oidc_request = fake  # type: ignore[method-assign]
    return auth, calls


class TestSubjectExchange:
    async def test_exchange_and_verify(
        self, resource_server: Tuple[OIDCAuth, List[Dict[str, Any]]]
    ) -> None:
        auth, calls = resource_server
        # The subject token's claims are not checked: the exchanged one has them.
        subject = A.token()
        exchanged = await auth.exchange_subject_token(subject)
        call = calls[-1]
        assert call["key"] == "token_endpoint" and call["provider"].key == A.url
        data = call["data"]
        assert data["grant_type"] == "urn:ietf:params:oauth:grant-type:token-exchange"
        assert data["subject_token"] == subject
        assert data["subject_token_type"].endswith("access_token")
        assert data["requested_token_type"].endswith("access_token")
        assert "audience" not in data and "scope" not in data
        assert "client_id" not in data
        basic = base64.b64decode(call["headers"]["Authorization"].split()[1])
        assert basic == b"hpc-gateway:gw-secret"
        assert exchanged.refresh_token is None
        user = await auth.verify_token(exchanged.access_token, check_client=False)
        assert user.azp == "hpc-gateway" and user.preferred_username == "jane"
        # The exchanged token's client is the service, not an allowed caller.
        with pytest.raises(InvalidRequest) as exc:
            await auth.verify_token(exchanged.access_token)
        assert "hpc-gateway" in exc.value.detail

    async def test_audience_and_scope(
        self, resource_server: Tuple[OIDCAuth, List[Dict[str, Any]]]
    ) -> None:
        auth, calls = resource_server
        await auth.exchange_subject_token(
            A.token(), audience="hpc-gateway", scope="hpc-ldap"
        )
        assert calls[-1]["data"]["audience"] == "hpc-gateway"
        assert calls[-1]["data"]["scope"] == "hpc-ldap"

    async def test_exchanged_token_needs_the_claims(
        self, resource_server: Tuple[OIDCAuth, List[Dict[str, Any]]]
    ) -> None:
        auth, calls = resource_server
        calls[0]["answer"] = {"access_token": A.token(azp="hpc-gateway")}
        exchanged = await auth.exchange_subject_token(A.token())
        with pytest.raises(InvalidRequest) as exc:
            await auth.verify_token(exchanged.access_token, check_client=False)
        assert exc.value.status_code == 401

    @pytest.mark.parametrize(
        "subject",
        [
            A.token(azp="climateclaw"),  # a caller A does not allow
            A.token(aud="freva"),  # not for the service
            A.token(signer=B),  # forged
            A.token(exp=int(time.time()) - 10),  # expired
            C.token(),  # untrusted issuer
            "not-a-jwt",
        ],
    )
    async def test_refused_before_the_provider_is_asked(
        self, resource_server: Tuple[OIDCAuth, List[Dict[str, Any]]], subject: str
    ) -> None:
        auth, calls = resource_server
        with pytest.raises(InvalidRequest) as exc:
            await auth.exchange_subject_token(subject)
        assert exc.value.status_code == 401
        assert len(calls) == 1

    async def test_provider_without_own_client(
        self, resource_server: Tuple[OIDCAuth, List[Dict[str, Any]]]
    ) -> None:
        auth, calls = resource_server
        with pytest.raises(InvalidRequest) as exc:
            await auth.exchange_subject_token(B.token())
        assert exc.value.status_code == 500 and B.url in exc.value.detail
        assert len(calls) == 1

    async def test_provider_refuses(
        self, resource_server: Tuple[OIDCAuth, List[Dict[str, Any]]]
    ) -> None:
        auth, calls = resource_server
        calls[0]["answer"] = {"error": "invalid_request"}
        with pytest.raises(InvalidRequest) as exc:
            await auth.exchange_subject_token(A.token())
        assert exc.value.status_code == 502

    async def test_default_provider_and_public_client(self) -> None:
        auth = OIDCAuth(client_id="svc", issuer=A.url, jwks_uri=f"{A.url}/certs")
        await auth._ensure_auth_initialized()
        assert auth._verifier is not None
        auth._verifier._jwks_cache._keys = {A.kid: A.jwk()}
        auth._verifier._jwks_cache._fetched_at = time.monotonic()
        seen: List[Dict[str, Any]] = []

        async def fake(*args: Any, **kwargs: Any) -> Dict[str, Any]:
            seen.append(kwargs)
            return {"access_token": "x", "expires_in": 60}

        auth.make_oidc_request = fake  # type: ignore[method-assign]
        await auth.exchange_subject_token(A.token())
        assert seen[0]["data"]["client_id"] == "svc"
        assert "Authorization" not in seen[0]["headers"]
        assert seen[0]["provider"] is None

    def test_secret_not_in_repr(self) -> None:
        provider = A.provider(client_id="hpc-gateway", client_secret="gw-secret")
        assert "gw-secret" not in repr(provider)


class TestSQLStore:
    async def test_adds_the_issuer_column(self, tmp_path: Any) -> None:
        url = f"sqlite+aiosqlite:///{tmp_path / 'broker.sqlite'}"
        engine = create_async_engine(url)
        async with engine.begin() as conn:
            await conn.execute(
                text(
                    "CREATE TABLE broker_sessions (jti VARCHAR(36) PRIMARY KEY, "
                    "sub VARCHAR(255) NOT NULL, refresh_token TEXT NOT NULL, "
                    "user_info TEXT NOT NULL, expires_at DATETIME NOT NULL)"
                )
            )
            await conn.execute(
                text(
                    "INSERT INTO broker_sessions VALUES "
                    "('old', 'u', 'r', '{\"a\": 1}', '2999-01-01 00:00:00')"
                )
            )
        await engine.dispose()

        store = SQLAlchemyBrokerStore(url=url)
        await store.setup()
        old = await store.get_session("old")
        assert old["issuer"] == "" and old["refresh_token"] == "r"
        assert old["user_info"] == '{"a": 1}'
        await store.save_session(
            "new", "u", "r2", int(time.time()) + 60, "{}", issuer=A.url
        )
        assert (await store.get_session("new"))["issuer"] == A.url

        again = SQLAlchemyBrokerStore(url=url)
        await again.setup()
        assert (await again.get_session("new"))["issuer"] == A.url

    async def test_another_worker_added_it(self, tmp_path: Any) -> None:
        """Two workers see the column missing; the second ALTER fails."""
        from py_oidc_auth.broker import store as store_module

        url = f"sqlite+aiosqlite:///{tmp_path / 'broker.sqlite'}"
        await SQLAlchemyBrokerStore(url=url).setup()
        real = store_module.inspect
        seen: List[int] = []

        def stale(conn: Any) -> Any:
            inspector = real(conn)
            if not seen:
                seen.append(1)
                columns = [c for c in inspector.get_columns("broker_sessions")]
                return mock.Mock(
                    get_columns=lambda _: [c for c in columns if c["name"] != "issuer"]
                )
            return inspector

        with mock.patch.object(store_module, "inspect", stale):
            await SQLAlchemyBrokerStore(url=url).setup()
        assert seen == [1]
