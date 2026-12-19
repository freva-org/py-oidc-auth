"""Framework independent OpenID Connect client.

The :class:`~py_oidc_auth.auth_base.OIDCAuth` class implements the common
OpenID Connect and OAuth 2 flows used by the framework adapters.

It is intentionally framework independent.
The FastAPI, Flask, Quart, Tornado, Litestar, and Django integrations expose
HTTP endpoints and decorators that call into this class.

Supported flows

* Authorization code flow with PKCE
* Refresh token flow
* Device authorization flow, with PKCE when the client asks for it
* Userinfo lookup
* Provider initiated logout (end session)

Quick start

.. code-block:: python

    from py_oidc_auth.auth_base import OIDCAuth

    auth = OIDCAuth(
        client_id="my client",
        client_secret="secret",
        discovery_url="https://idp.example.org/realms/demo/.well-known/openid-configuration",
        scopes="openid profile email",
        offline_access=True,
        broker_mode=True,
        broker_store_url="postgresql+asyncpg://user:pw@db/myapp",
        broker_audience="myapp-api",
        trusted_issuers=["https://other-instance.example.org"],
    )

    login_url = await auth.login(
        redirect_uri="https://app.example.org/auth/callback",
        prompt="login",
        offline_access=True,
    )

    token_payload = await auth.callback(code="...", state="...")

The value returned by :meth:`OIDCAuth.login` is a URL that you redirect the
browser to.
The code and state values are sent back to your callback endpoint by the
identity provider.

PKCE
----

PKCE only protects a login when the code verifier stays with the party that
started it. Clients should therefore make their own verifier and pass only
its S256 challenge (and their own ``state``) to :meth:`OIDCAuth.login`. The
provider then redirects to the client, which checks ``state`` and redeems
the code at the token endpoint with its verifier:

.. code-block:: python

    url = await auth.login(
        redirect_uri="http://localhost:53100/callback",
        prompt="none",
        code_challenge=challenge,  # base64url(sha256(verifier)), no padding
        state=client_state,
    )
    # ... the browser comes back to the client with code and state ...
    token = await auth.token("/auth/v2/token", code=code,
                             redirect_uri="http://localhost:53100/callback",
                             code_verifier=verifier)

Without a challenge, :meth:`OIDCAuth.login` falls back to the old behaviour:
it makes the verifier itself and carries it in ``state``, so that
:meth:`OIDCAuth.callback` can redeem the code. That keeps older clients
working but gives no PKCE protection, because whoever sees the redirect sees
code and verifier together. Set ``require_client_pkce=True`` to refuse it.

"""

import asyncio
import base64
import datetime
import hashlib
import json
import logging
import re
import secrets
from dataclasses import dataclass
from typing import (
    Any,
    Dict,
    Iterable,
    List,
    Optional,
    Sequence,
    Set,
    Tuple,
    Union,
    cast,
)
from urllib.parse import urlencode, urljoin

import httpx
import jwt as pyjwt

from .broker.issuer import TokenBroker
from .broker.store import BrokerStore, create_broker_store
from .clients import (
    ClientResolver,
    ClientSettings,
    IdentityProvider,
    normalise_host,
)
from .exceptions import InvalidRequest
from .schema import (
    DeviceStartResponse,
    IDToken,
    Payload,
    PromptField,
    Token,
    UserInfo,
)
from .token_validation import TokenVerifier
from .utils import (
    OIDCConfig,
    check_claims_match,
    get_username,
    oidc_request,
    process_payload,
    query_user,
    token_field_matches,
)

logger = logging.getLogger(__name__)

# base64url(sha256(verifier)) without padding: always 43 characters.
_S256_CHALLENGE = re.compile(r"[A-Za-z0-9_-]{43}")

_GRANT_TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
_TOKEN_TYPE_ACCESS = "urn:ietf:params:oauth:token-type:access_token"


def exchanged_token(answer: Dict[str, Any], now: Optional[float] = None) -> Token:
    """Turn a provider's token exchange answer into a :class:`Token`.

    :param answer: The JSON answer of the token endpoint.
    :param now: The current Unix time (for tests).
    :raises InvalidRequest: 502 if the answer has no access token.
    """
    if not answer.get("access_token"):
        raise InvalidRequest(502, detail="Token exchange answered without a token.")
    now = (
        datetime.datetime.now(datetime.timezone.utc).timestamp() if now is None else now
    )
    return Token(
        access_token=str(answer["access_token"]),
        token_type=str(answer.get("token_type") or "Bearer"),
        expires=int(now + int(answer.get("expires_in") or 300)),
        refresh_token=None,
        refresh_expires=None,
        scope=str(answer.get("scope") or ""),
    )


@dataclass
class _ProviderState:
    """A trusted identity provider: settings, discovery document, verifier.

    ``spec`` is ``None`` for the default provider (the constructor's
    ``discovery_url``).
    """

    config: OIDCConfig
    spec: Optional[IdentityProvider] = None
    issuer: Optional[str] = None
    jwks_uri: Optional[str] = None
    verifier: Optional[TokenVerifier] = None

    @property
    def configured(self) -> bool:
        """Say whether there is anything to load keys from."""
        return bool(self.config.discovery_url or self.jwks_uri)

    def expected_issuer(self) -> Optional[str]:
        """Return the issuer its tokens carry (may load the discovery doc)."""
        if self.issuer:
            return self.issuer
        if not self.config.discovery_url:
            return None
        return cast(Optional[str], self.config.oidc_overview.get("issuer"))

    def allows(self, token: IDToken) -> bool:
        """Check the token's client against the provider's allowed clients."""
        if self.spec is None or self.spec.allowed_clients is None:
            return True
        return bool(token.azp) and token.azp in self.spec.allowed_clients


def _pkce_pair() -> Tuple[str, str]:
    """Return a new PKCE ``(verifier, S256 challenge)`` pair."""
    verifier = secrets.token_urlsafe(32)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        .decode()
        .rstrip("=")
    )
    return verifier, challenge


def _check_challenge(code_challenge: str, method: Optional[str]) -> None:
    """Accept S256 challenges only; ``plain`` would hand out the verifier.

    :raises InvalidRequest: 400 for another method or a malformed challenge.
    """
    if (method or "S256") != "S256":
        raise InvalidRequest(
            400, detail="Only code_challenge_method=S256 is supported."
        )
    if not _S256_CHALLENGE.fullmatch(code_challenge):
        raise InvalidRequest(
            400, detail="code_challenge must be an unpadded base64url S256 hash."
        )


def _split_legacy_state(state: str) -> Tuple[str, str]:
    """Return ``(redirect_uri, verifier)`` from a legacy mode ``state``.

    ``state`` is ``<client state>|<redirect_uri>|<verifier>``. The first part
    and the verifier never contain ``|`` (:meth:`OIDCAuth.login` refuses such
    a client state and the verifier is base64url), the redirect URI may.

    :raises InvalidRequest: 400 if ``state`` does not have that form.
    """
    _, sep, rest = state.partition("|")
    redirect_uri, sep2, verifier = rest.rpartition("|")
    if not (sep and sep2 and redirect_uri and verifier):
        raise InvalidRequest(400, detail="Invalid state format")
    return redirect_uri, verifier


def _set_request_header(
    client_id: str,
    client_secret: Optional[str],
    data: Dict[str, str],
    header: Dict[str, str],
) -> None:
    """Populate request headers for token and device requests.

    Confidential clients usually authenticate to the token endpoint via HTTP
    Basic authentication.
    Public clients do not have a client secret and therefore send the
    client id in the form body.

    :param client_id: OAuth client identifier.
    :param client_secret: Client secret for confidential clients.
    :param data: Form data that will be sent to the provider.
    :param header: Header mapping that will be sent to the provider.
    """
    header["Content-Type"] = "application/x-www-form-urlencoded"
    if client_secret:
        basic = base64.b64encode(f"{client_id}:{client_secret}".encode()).decode()
        header["Authorization"] = f"Basic {basic}"
    else:
        data["client_id"] = client_id


def _role_claims(claims: IDToken) -> Dict[str, Any]:
    """Get the IDP's role-bearing claims, to carry into a broker token.

    Without them a broker token holds only the flat ``roles`` list, and a
    claim path such as ``resource_access.my-app.roles`` could not be checked
    against it.
    """
    from .broker.issuer import ROLE_CLAIMS

    return {
        name: getattr(claims, name)
        for name in ROLE_CLAIMS
        if getattr(claims, name, None)
    }


class OIDCAuth:
    """Async OIDC client with a minimal, stable API.

    Instances of this class hold configuration and a lazy initialized
    :class:`~py_oidc_auth.token_validation.TokenVerifier`.

    :param client_id: OIDC client identifier.
    :param discovery_url: URL of the provider discovery document.
    :param client_secret: Client secret for confidential clients.
    :param scopes: Default scopes as a space separated string.
    :param proxy: Public base URL of your application.
    :param claims: Optional claim constraints for token validation.
    :param claims_match: How the values listed for one claim combine:
        ``"all"`` (default) requires every one, ``"any"`` at least one.
        Different claims must always all match. ``required()`` and
        ``optional()`` can override it per route.
    :param audience: Optional audience constraints for token validation.
    :param offline_access: If true, include ``offline_access``
                           in scope to request a `refresh token`.
    :param timeout_sec: HTTP timeout for discovery and provider calls.
    :param jwks_uri: Use this jwks uri instead of the one provided by the
                     discovery-url
    :param issuer: Use this issuer instead of the one provided by the
                   disovery-url
    :param broker_mode: Enable token broker mode.  When ``True``, the library
        mints its own RS256-signed JWTs instead of passing IDP tokens through.
        ``required()`` and ``optional()`` verify against the broker JWKS.
        A token endpoint **must** be configured in ``create_auth_router`` when
        broker mode is enabled.
    :param broker_store_url: Connection URL for the broker storage backend.
        Defaults to a local SQLite file.  Supported schemes:
        ``memory://``, ``mongodb://``, ``sqlite+aiosqlite:///``,
        ``postgresql+asyncpg://``, ``mysql+aiomysql://``.
    :param broker_store_obj: A pre-instantiated
        :class:`~py_oidc_auth.broker.store.BrokerStore`. Use this when you want
        to share an existing database connection rather than have the library
        create its own. Takes precedence over ``broker_store_url``. For
        example, pass a :class:`~py_oidc_auth.broker.store.MongoDBBrokerStore`
        built from your application's existing Motor/pymongo client, or a
        :class:`~py_oidc_auth.broker.store.SQLAlchemyBrokerStore` built from
        your existing async engine.
    :param broker_audience: ``aud`` claim written into minted JWTs.
        Defaults to ``py-oidc-auth``.
    :param trusted_issuers: List of peer instance base URLs whose JWTs are
        accepted for cross-instance federation.
    :param broker_jwks_path: Path appended to peer URLs when fetching JWKS.
    :param require_client_pkce: Refuse logins and device flows that bring no
        ``code_challenge`` of their own, refuse to redeem a code or device
        code without ``code_verifier``, and disable :meth:`callback`. Without
        it, such logins fall back to a server made verifier carried in
        ``state``, which keeps old clients working but protects nothing.
    :param allowed_scopes: Space separated scopes a client may ask for at
        login besides *scopes*, ``openid`` and ``offline_access``.  Clients
        can only narrow the configured scopes otherwise.
    :param client_resolver: Choose the OIDC client by host name: called
        with the host of each login, token, device and logout request, it
        returns the :class:`~py_oidc_auth.clients.ClientSettings` of that
        host or ``None`` for the default client (*client_id*,
        *client_secret*). Needs ``broker_mode=True``. A client may have an
        identity provider of its own. See :mod:`py_oidc_auth.clients`.
    :param providers: Further trusted identity providers
        (:class:`~py_oidc_auth.clients.IdentityProvider`). Tokens are checked
        against the provider their ``iss`` claim names, with its keys,
        audience, claims and allowed clients; tokens of other issuers are
        refused. For applications that accept the tokens of several
        providers, e.g. resource servers behind several Keycloaks.

    Example
    -------
    .. code-block:: python

        from py_oidc_auth import OIDCAuth

        auth = OIDCAuth(
            client_id="my client",
            discovery_url="https://idp.example.org/.well-known/openid-configuration",
            client_secret="secret",
            scopes="myscope profile email",
            appname="my-app",
            audience="my-aud",
            broker_mode=True,
            broker_store_url="postgresql+asyncpg://user:pw@db/myapp",
            broker_audience="myapp-api",
            trusted_issuers=["https://other-instance.example.org"],
        )

    With an existing database connection:

    .. code-block:: python


        from pymongo import AsyncMongoClient
        from py_oidc_auth import OIDCAuth, MongoDBBrokerStore

        mongo_client = AsyncMongoClient("mongodb://user:pass@host")
        mongo_store = MongoDBBrokerStore(db=mongo_client["my_app"])
        auth = OIDCAuth(
            client_id="my client",
            discovery_url="https://idp.example.org/.well-known/openid-configuration",
            client_secret="secret",
            scopes="myscope profile email",
            appname="my-app",
            audience="my-aud",
            broker_mode=True,
            broker_store_obj=mongo_store,
            broker_audience="myapp-api",
            trusted_issuers=["https://other-instance.example.org"],
        )


    """

    def __init__(
        self,
        client_id: str = "",
        discovery_url: str = "",
        client_secret: Optional[str] = None,
        scopes: str = "profile email",
        audience: Optional[str] = None,
        appname: str = "py-oidc-auth",
        proxy: str = "",
        claims: Optional[Dict[str, Any]] = None,
        offline_access: bool = True,
        timeout_sec: int = 10,
        jwks_uri: Optional[str] = None,
        issuer: Optional[str] = None,
        broker_mode: bool = False,
        broker_store_url: Optional[str] = None,
        broker_store_obj: Optional[BrokerStore] = None,
        broker_audience: str = "py-oidc-auth",
        trusted_issuers: Optional[list[str]] = None,
        broker_jwks_path: str = "/auth/v2/.well-known/jwks.json",
        require_client_pkce: bool = False,
        allowed_scopes: str = "",
        client_resolver: Optional[ClientResolver] = None,
        providers: Optional[Sequence[IdentityProvider]] = None,
        claims_match: str = "all",
    ) -> None:
        if client_resolver is not None and not broker_mode:
            raise ValueError(
                "client_resolver needs broker_mode=True: in passthrough mode "
                "the application would have to accept the identity "
                "provider's tokens of every client."
            )
        self._lock = asyncio.Lock()
        self.config = OIDCConfig(
            client_id,
            discovery_url=discovery_url,
            client_secret=client_secret,
            scopes=[s for s in scopes.split() if s.strip()],
            proxy=proxy,
            claims=claims,
            audience=audience,
            timeout=httpx.Timeout(timeout_sec),
            offline_access=offline_access,
            claims_match=check_claims_match(claims_match),
        )
        self._default = _ProviderState(self.config, issuer=issuer, jwks_uri=jwks_uri)
        self._providers: Dict[str, _ProviderState] = {}
        for provider in providers or ():
            self._state(provider)

        # Broker mode
        self.broker_mode = broker_mode
        self.appname = appname
        self._broker_store_url = broker_store_url
        self._broker_store_obj = broker_store_obj
        self.broker_audience = broker_audience
        self.trusted_issuers: list[str] = trusted_issuers or []
        self.broker_jwks_path = broker_jwks_path
        self._broker: Optional["TokenBroker"] = None
        self._broker_lock = asyncio.Lock()

        self.require_client_pkce = require_client_pkce
        #: Scopes a client may ask for at login besides the configured
        #: ones, ``openid`` and ``offline_access``.
        self.allowed_scopes: List[str] = [
            s for s in allowed_scopes.split() if s.strip()
        ]
        self._warned_legacy_pkce = False
        self.client_resolver = client_resolver

    def client_for(self, host: Optional[str] = None) -> ClientSettings:
        """Define the OIDC client of a request's host.

        :param host: The request's ``Host`` header (port and case don't
            matter), or ``None``.
        :returns: The resolver's client for *host*, else the default one.
        """
        if self.client_resolver is not None and host:
            client = self.client_resolver(normalise_host(host))
            if client is not None:
                return client
        return ClientSettings(
            client_id=self.config.client_id,
            client_secret=self.config.client_secret,
        )

    @property
    def _verifier(self) -> Optional[TokenVerifier]:
        """The default provider's token verifier, once initialised."""
        return self._default.verifier

    def _state(self, provider: Optional[IdentityProvider] = None) -> _ProviderState:
        """Define the runtime state of *provider* (``None``: the default)."""
        if provider is None:
            return self._default
        state = self._providers.get(provider.key)
        if state is None:
            state = _ProviderState(
                OIDCConfig(
                    client_id="",
                    discovery_url=provider.discovery_url,
                    audience=provider.audience,
                    claims=provider.claims,
                    timeout=self.config.timeout,
                    claims_match=check_claims_match(
                        provider.claims_match or self.config.claims_match
                    ),
                ),
                spec=provider,
                issuer=provider.issuer,
                jwks_uri=provider.jwks_uri,
            )
            self._providers[provider.key] = state
        return state

    async def _state_for_issuer(
        self, issuer: str, host: Optional[str] = None
    ) -> Optional[_ProviderState]:
        """Find the trusted provider whose tokens carry *issuer*.

        Looks at the own provider of *host*'s client, the further trusted
        providers and the default provider, in this order: a listed
        provider's restrictions win over the default provider of the same
        issuer.
        """
        own = self._state(self.client_for(host).provider)
        candidates = [] if own is self._default else [own]
        candidates += [s for s in self._providers.values() if s is not own]
        candidates.append(self._default)
        for state in candidates:
            if not state.configured:
                continue
            await self._ensure_auth_initialized(state)
            if state.expected_issuer() == issuer:
                return state
        return None

    def _scopes(self, client: ClientSettings) -> List[str]:
        """Define the default scopes of *client*."""
        if client.scopes is not None:
            return list(client.scopes)
        return list(self.config.scopes or [])

    async def _ensure_auth_initialized(
        self, state: Optional[_ProviderState] = None
    ) -> None:
        """Load the discovery document and prepare token validation.

        The discovery document is fetched through
        :attr:`py_oidc_auth.utils.OIDCConfig.oidc_overview`.

        The token verifier is created lazily because not all deployments need
        token validation.

        :param state: The provider to prepare; ``None``: the default one.
        """
        state = state or self._default
        if state.verifier is not None or not state.configured:
            return
        async with self._lock:
            self._init_verifier(state)

    def _init_verifier(self, state: _ProviderState) -> None:
        """Create the token verifier of *state* (under ``self._lock``)."""
        if state.verifier is None:
            cfg = state.config
            try:
                jwks_uri = cast(str, state.jwks_uri or cfg.oidc_overview["jwks_uri"])
                state.verifier = TokenVerifier(
                    jwks_uri=jwks_uri,
                    issuer=state.expected_issuer(),
                    audience=cfg.audience,
                    timeout=self.config.timeout,
                )
                logger.info("OIDC initialized from %s", cfg.discovery_url or jwks_uri)
            except Exception as exc:
                logger.exception("Failed to initialise OIDC: %s", exc)

    async def _ensure_broker_ready(self) -> "TokenBroker":
        """Lazily initialise and return the :class:`~py_oidc_auth.broker.issuer.TokenBroker`."""
        if self._broker is not None:
            return self._broker
        async with self._broker_lock:
            store: BrokerStore = self._broker_store_obj or create_broker_store(
                self._broker_store_url, self.appname
            )
            broker = TokenBroker(
                store=store,
                issuer=self.config.proxy or self.broker_audience,
                audience=self.broker_audience,
                trusted_issuers=self.trusted_issuers,
                jwks_path=self.broker_jwks_path,
            )
            await broker.setup()
            self._broker = broker
        return self._broker

    def _validate_broker_config(self, has_token_endpoint: bool) -> None:
        """Validate broker/token-endpoint consistency.

        Call this from every framework adapter's router/blueprint registration
        method (``create_auth_router``, ``create_blueprint``, etc.) before
        registering any routes.  This ensures the check fires regardless of
        which framework is in use.

        :param has_token_endpoint: ``True`` if the adapter is registering a
            token endpoint.
        :raises ValueError: When ``broker_mode=True`` and no token endpoint is
            configured — clients would have no way to obtain broker JWTs.

        The reverse case (token endpoint without broker mode) is logged as a
        warning rather than an error because it is a valid configuration for
        pure passthrough deployments, albeit one that foregoes audience
        restriction on IDP tokens.
        """
        if self.broker_mode and not has_token_endpoint:
            raise ValueError(
                "broker_mode=True requires a token endpoint. "
                "Configure one in your framework adapter's router/blueprint "
                "registration call."
            )
        if has_token_endpoint and not self.broker_mode:
            logger.warning(
                "A token endpoint is configured but broker_mode=False. "
                "Clients will receive raw IDP tokens without audience "
                "restriction. Consider setting broker_mode=True."
            )

    def _discovery(self, state: Optional[_ProviderState] = None) -> Dict[str, Any]:
        """Return the discovery document, or say why there is none.

        :param state: The provider; ``None``: the default one.

        :returns: The discovery document.
        :raises InvalidRequest: 503 when the provider is unreachable or
            answers with a server error, 502 when it answers but not with a
            discovery document (a wrong ``discovery_url`` or realm gives 404,
            a page that is not JSON gives a decode error).
        """
        cfg = (state or self._default).config
        overview = cfg.oidc_overview
        if overview:
            return overview
        error = cfg.discovery_error
        url = cfg.discovery_url
        if isinstance(error, httpx.HTTPStatusError):
            status = error.response.status_code
            if status < 500:
                raise InvalidRequest(
                    status_code=502,
                    detail=f"OIDC discovery at {url} answered {status}: "
                    "check discovery_url.",
                )
        elif error is not None and not isinstance(error, httpx.TransportError):
            raise InvalidRequest(
                status_code=502,
                detail=f"OIDC discovery at {url} gave no usable document: {error}",
            )
        raise InvalidRequest(
            status_code=503,
            detail=f"OIDC provider unavailable: {error or 'no discovery document.'}",
        )

    def _endpoint(
        self, endpoint_key: str, state: Optional[_ProviderState] = None
    ) -> str:
        """Look an endpoint up in the discovery document.

        :param endpoint_key: Key in the discovery document.
        :param state: The provider; ``None``: the default one.
        :returns: The endpoint URL.
        :raises InvalidRequest: 503 or 502 when the discovery document could
            not be loaded (see :meth:`_discovery`), 502 when it lacks the
            endpoint.
        """
        url = self._discovery(state).get(endpoint_key)
        if not url:
            raise InvalidRequest(
                status_code=502,
                detail=f"OIDC endpoint '{endpoint_key}' not found in discovery.",
            )
        return str(url)

    async def make_oidc_request(
        self,
        method: str,
        endpoint_key: str,
        *,
        data: Optional[Dict[str, str]] = None,
        headers: Optional[Dict[str, str]] = None,
        provider: Optional[IdentityProvider] = None,
    ) -> Dict[str, Any]:
        """Call a provider endpoint from the discovery document.

        The discovery document contains URLs such as ``token_endpoint`` and
        ``device_authorization_endpoint``.

        :param method: HTTP method, for example ``POST``.
        :param endpoint_key: Key in the discovery document.
        :param data: Optional form data.
        :param headers: Optional request headers.
        :param provider: The identity provider; ``None``: the default one.
        :returns: JSON response decoded into a dict.
        :raises InvalidRequest: 503 if the provider is unreachable, 502 if the
            endpoint is missing, the provider's status if it refuses.

        Example
        -------
        .. code-block:: python

            jwks = await auth.make_oidc_request("GET", "jwks_uri")

        """
        state = self._state(provider)
        await self._ensure_auth_initialized(state)
        url = self._endpoint(endpoint_key, state)
        return await oidc_request(
            url,
            method,
            data=data,
            headers=headers,
            timeout=self.config.timeout,
        )

    async def _get_token(
        self,
        authorization_credentials: Optional[str],
        required_scopes: Optional[Set[str]] = None,
        effective_claims: Optional[Dict[str, Any]] = None,
        *,
        provider: Optional[IdentityProvider] = None,
        check_client: bool = True,
        claims_match: Optional[str] = None,
    ) -> IDToken:
        """Validate a bearer token and return it as an :class:`IDToken`.

        Framework adapters call this method.

        Without *provider*, and with further trusted ``providers``, the
        token is checked against the provider its ``iss`` claim names.
        Tokens of another provider than the default one must always meet
        that provider's ``claims``, and *effective_claims* unless it is the
        default provider's configured ``claims``.

        :param authorization_credentials: Raw JWT without the ``Bearer`` prefix.
        :param required_scopes: Optional set of scopes that must be granted.
        :param effective_claims: Optional claim constraints.
        :param provider: Check against this provider only; ``None``: the
            default one, or the one named by ``iss`` (see above).
        :param check_client: Check the token's client (``azp``) against the
            provider's ``allowed_clients``.
        :param claims_match: ``"all"`` or ``"any"`` for *effective_claims*;
            ``None``: the configured ``claims_match``. A provider's own
            claims always use its own setting.
        :returns: The decoded and verified token.
        :raises InvalidRequest: If validation fails.
        """
        if authorization_credentials is None:
            await self._ensure_auth_initialized()
            if self._verifier is None:
                raise InvalidRequest(
                    status_code=503,
                    detail="OIDC server unavailable, cannot validate token.",
                )
            raise InvalidRequest(status_code=401, detail="Not authenticated")

        state = await self._issuing_state(authorization_credentials, provider)
        if state.verifier is None:
            raise InvalidRequest(
                status_code=503,
                detail="OIDC server unavailable, cannot validate token.",
            )
        route_match = check_claims_match(claims_match or self.config.claims_match)
        claim_sets = [(effective_claims, route_match)]
        if state is not self._default:
            # Another provider's own claims always apply; the default
            # provider's configured claims never do.
            route = None if effective_claims is self.config.claims else effective_claims
            claim_sets = [
                (state.config.claims, state.config.claims_match),
                (route, route_match),
            ]

        try:
            token = await state.verifier.verify(authorization_credentials)
            if check_client and not state.allows(token):
                raise InvalidRequest(
                    401, detail=f"Tokens of client {token.azp!r} are not accepted."
                )

            if required_scopes:
                granted = set((token.scope or "").split())
                missing_scopes = required_scopes - granted
                if missing_scopes:
                    raise InvalidRequest(
                        403,
                        detail=(
                            "Token missing required scopes: "
                            f"{', '.join(sorted(missing_scopes))}"
                        ),
                    )

            for claims, match in claim_sets:
                if claims and not token_field_matches(
                    authorization_credentials, claims=claims, match=match
                ):
                    raise InvalidRequest(
                        status_code=401,
                        detail="Insufficient permissions based on token claims.",
                    )
            return token
        except (pyjwt.InvalidTokenError, pyjwt.ExpiredSignatureError):
            raise InvalidRequest(401, detail="Invalid token")

    async def _issuing_state(
        self, token: str, provider: Optional[IdentityProvider]
    ) -> _ProviderState:
        """Define the provider a token is checked against.

        :raises InvalidRequest: 401 for a token whose issuer is not trusted.
        """
        if provider is not None or not self._providers:
            state = self._state(provider)
            await self._ensure_auth_initialized(state)
            return state
        try:
            issuer = pyjwt.decode(token, options={"verify_signature": False}).get("iss")
        except pyjwt.PyJWTError:
            raise InvalidRequest(401, detail="Invalid token")
        found = await self._state_for_issuer(str(issuer or ""))
        if found is None:
            raise InvalidRequest(401, detail=f"Untrusted token issuer: {issuer!r}")
        return found

    def requested_scopes(
        self, scope: Optional[str], client: Optional[ClientSettings] = None
    ) -> List[str]:
        """Check the scopes a client asks for at login.

        A client may only narrow the configured scopes: everything it asks
        for must be a configured scope, ``openid``, ``offline_access`` or
        one of ``allowed_scopes``.  Without a request the configured
        scopes apply.

        Note that the identity provider decides what it grants.  Keycloak,
        for one, always adds the client's *default* client scopes; a
        request can only leave out *optional* ones.

        :param scope: Space separated scopes from the client, or ``None``.
        :param client: The OIDC client the login is for; ``None``: the
            default client.
        :returns: The scopes to ask the identity provider for.
        :raises InvalidRequest: 400 (``invalid_scope``) for any other scope.
        """
        configured = self._scopes(client or self.client_for())
        requested = [s for s in (scope or "").split() if s.strip()]
        if not requested:
            return configured
        permitted = set(configured)
        permitted |= {"openid", "offline_access"} | set(self.allowed_scopes)
        refused = sorted(set(requested) - permitted)
        if refused:
            raise InvalidRequest(
                400,
                detail=(
                    "invalid_scope: not allowed: "
                    f"{' '.join(refused)} (allowed: {' '.join(sorted(permitted))})"
                ),
            )
        return requested

    @staticmethod
    def _missing_scopes(token: IDToken, required: Iterable[str]) -> List[str]:
        """Return the *required* scopes a token was not granted, sorted.

        Broker JWTs carry the scope the identity provider granted at login.
        Tokens minted before that, and tokens of peers that do not add it,
        have none, so they only pass when no scope is required.
        """
        granted = set((token.scope or "").split())
        return sorted(set(required) - granted)

    async def login(
        self,
        redirect_uri: Optional[str],
        prompt: PromptField,
        offline_access: bool = False,
        scope: Optional[str] = None,
        code_challenge: Optional[str] = None,
        code_challenge_method: Optional[str] = None,
        state: Optional[str] = None,
        *,
        host: Optional[str] = None,
    ) -> str:
        """Create the authorization URL for the authorization code flow.

        This method generates a URL for the provider authorization endpoint
        with PKCE parameters.

        With ``code_challenge`` (the recommended way) the client keeps its
        verifier: the challenge and the client's ``state`` go to the provider
        unchanged, and the client redeems the code with :meth:`token`.

        Without it, the server makes the verifier and stores it, together
        with ``redirect_uri``, in ``state`` as
        ``<random or client state>|<redirect_uri>|<verifier>`` for
        :meth:`callback`. This legacy mode gives no PKCE protection and is
        refused when ``require_client_pkce`` is set.

        :param redirect_uri: Absolute URL of your callback endpoint.
        :param prompt: Provider prompt parameter.
        :param offline_access: If true, include ``offline_access`` in scope.
        :param scope: Optional scope override.
        :param code_challenge: The client's S256 PKCE challenge.
        :param code_challenge_method: Must be ``S256`` if given.
        :param state: The client's own state, returned by the provider as is
            (in legacy mode as the first part of ``state``).
        :param host: The request's host, selects the OIDC client (see
            ``client_resolver``).
        :returns: URL to redirect the browser to.
        :raises InvalidRequest: 400 for missing or invalid parameters, 503 if
            the provider is unavailable, 502 if discovery fails otherwise.

        Example
        -------
        .. code-block:: python

            url = await auth.login(
                redirect_uri="https://app.example.org/auth/callback",
                prompt="login",
                offline_access=True,
            )

        Request example
        ---------------

        .. code-block:: text

            GET /auth/v2/login?redirect_uri=http%3A%2F%2Flocalhost%3A53100%2Fcallback
                &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM
                &state=af0ifjsldkj HTTP/1.1
            Host: app.example.org

        """
        if not redirect_uri:
            raise InvalidRequest(status_code=400, detail="Missing redirect_uri")
        if code_challenge:
            _check_challenge(code_challenge, code_challenge_method)
            state = state or secrets.token_urlsafe(16)
        elif self.require_client_pkce:
            raise InvalidRequest(400, detail="code_challenge is required (S256 PKCE).")
        else:
            if state and "|" in state:
                raise InvalidRequest(400, detail="state must not contain '|'.")
            if not self._warned_legacy_pkce:
                self._warned_legacy_pkce = True
                logger.warning(
                    "Login without a client code_challenge: the PKCE verifier "
                    "travels in state and protects nothing. Update the client "
                    "to send code_challenge, then set require_client_pkce=True."
                )
            code_verifier, code_challenge = _pkce_pair()
            state = (
                f"{state or secrets.token_urlsafe(16)}|{redirect_uri}|{code_verifier}"
            )
        client = self.client_for(host)
        scopes_list = self.requested_scopes(scope, client)
        idp = self._state(client.provider)
        await self._ensure_auth_initialized(idp)
        authorization_endpoint = self._endpoint("authorization_endpoint", idp)
        nonce = secrets.token_urlsafe(16)
        scopes_list += ["offline_access"] if offline_access else []
        query = {
            "response_type": "code",
            "client_id": client.client_id,
            "redirect_uri": redirect_uri,
            "scope": " ".join(sorted(set(scopes_list + ["openid"]))),
            "state": state,
            "nonce": nonce,
            "prompt": prompt.replace("none", ""),
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
        query = {k: v for k, v in query.items() if v}
        return f"{authorization_endpoint}?{urlencode(query)}"

    async def callback(
        self,
        code: Optional[str] = None,
        state: Optional[str] = None,
        *,
        host: Optional[str] = None,
    ) -> Dict[str, Union[str, int]]:
        """Handle the callback from the authorization code flow.

        Providers call your callback endpoint with query parameters ``code``
        and ``state``.
        This method exchanges the code for tokens by calling the provider
        token endpoint.

        Only for logins in legacy mode (no client ``code_challenge``), whose
        ``state`` carries the redirect URI and verifier. Disabled when
        ``require_client_pkce`` is set.

        :param code: Authorization code from the provider.
        :param state: Opaque state created by :meth:`login`.
        :param host: The request's host, selects the OIDC client.
        :returns: Raw JSON response from the token endpoint.
        :raises InvalidRequest: If inputs are missing or the exchange fails.

        Request example
        ----------------
        .. code-block:: text

            GET /auth/v2/callback?code=abc&state=xyz HTTP/1.1
            Host: app.example.org

        """
        if self.require_client_pkce:
            raise InvalidRequest(
                400,
                detail="Server side callback is disabled: redeem the code "
                "at the token endpoint with your code_verifier.",
            )
        if not code or not state:
            raise InvalidRequest(400, detail="Missing code or state")
        redirect_uri, code_verifier = _split_legacy_state(state)

        method = self.broker_token if self.broker_mode else self.token
        token = await method(
            redirect_uri,
            code=code,
            redirect_uri=redirect_uri,
            code_verifier=code_verifier,
            host=host,
        )
        # Leave out what the provider did not send (id_token, refresh_token)
        # rather than returning nulls the route's return type does not allow.
        return cast(Dict[str, Union[str, int]], token.model_dump(exclude_none=True))

    async def device_flow(
        self,
        code_challenge: Optional[str] = None,
        code_challenge_method: Optional[str] = None,
        *,
        host: Optional[str] = None,
    ) -> DeviceStartResponse:
        """Start the OAuth 2 device authorization flow.

        This is useful for devices without a browser.
        The provider returns a user code and a verification URI.
        The user visits the URI, enters the code, and authorizes the device.

        With ``code_challenge`` the flow is bound to the client's verifier:
        whoever polls with the device code must also send ``code_verifier``
        to :meth:`token`, so a leaked device code alone is worthless.
        Providers that support it (Keycloak 25 and later) enforce this.

        :param code_challenge: The client's S256 PKCE challenge.
        :param code_challenge_method: Must be ``S256`` if given.
        :param host: The request's host, selects the OIDC client.
        :returns: Device authorization information.
        :raises InvalidRequest: 400 for an invalid or, with
            ``require_client_pkce``, missing challenge; 502 if the provider
            response is malformed; 503 if the provider is unavailable.

        Request example
        ---------------
        .. code-block:: text

            POST /auth/v2/device HTTP/1.1
            Host: app.example.org
            Content-Type: application/x-www-form-urlencoded

            code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256

        """
        client = self.client_for(host)
        scopes = self._scopes(client) + ["openid"]
        scopes += ["offline_access"] if self.config.offline_access else []
        data: Dict[str, str] = {"scope": " ".join(set(scopes))}
        if code_challenge:
            _check_challenge(code_challenge, code_challenge_method)
            data["code_challenge"] = code_challenge
            data["code_challenge_method"] = "S256"
        elif self.require_client_pkce:
            raise InvalidRequest(400, detail="code_challenge is required (S256 PKCE).")
        headers: Dict[str, str] = {}
        _set_request_header(client.client_id, client.client_secret, data, headers)
        js = await self.make_oidc_request(
            "POST",
            "device_authorization_endpoint",
            data=data,
            headers=headers,
            provider=client.provider,
        )
        for k in ("device_code", "user_code", "verification_uri", "expires_in"):
            if k not in js:
                raise InvalidRequest(
                    502,
                    detail=f"upstream_malformed_response, missing: {k}",
                )
        return DeviceStartResponse(
            device_code=js["device_code"],
            user_code=js["user_code"],
            verification_uri=js["verification_uri"],
            verification_uri_complete=js.get("verification_uri_complete"),
            expires_in=int(js["expires_in"]),
            interval=int(js.get("interval", 5)),
        )

    async def token(
        self,
        endpoint: str,
        code: Optional[str] = None,
        redirect_uri: Optional[str] = None,
        refresh_token: Optional[str] = None,
        device_code: Optional[str] = None,
        code_verifier: Optional[str] = None,
        *,
        host: Optional[str] = None,
        provider: Optional[IdentityProvider] = None,
    ) -> Token:
        """Exchange, refresh, or poll for an access token.

        Exactly one of ``code``, ``refresh_token``, or ``device_code`` must be
        provided.

        :param endpoint: Local endpoint path used to compute a default
            redirect URI when exchanging an authorization code.
        :param code: Authorization code.
        :param redirect_uri: Redirect URI to send to the token endpoint.
        :param refresh_token: Refresh token for renewing access.
        :param device_code: Device code for polling in the device flow.
        :param code_verifier: PKCE verifier whose challenge was sent at login
            or at the start of the device flow.
        :param host: The request's host, selects the OIDC client.
        :param provider: Ask this identity provider instead of the client's.
        :returns: Parsed :class:`~py_oidc_auth.schema.Token`.
        :raises InvalidRequest: If inputs are missing (with
            ``require_client_pkce`` also ``code_verifier`` for a code or
            device code) or the provider call fails.

        Request examples
        ----------------
        Authorization code exchange

        .. code-block:: text

            POST /auth/v2/token HTTP/1.1
            Host: app.example.org
            Content-Type: application/x-www-form-urlencoded

            code=abc&redirect_uri=https%3A%2F%2Fapp.example.org%2Fauth%2Fcallback&code_verifier=xyz

        Refresh token

        .. code-block:: text

            POST /auth/v2/token HTTP/1.1
            Host: app.example.org
            Content-Type: application/x-www-form-urlencoded

            refresh_token=ref

        Device polling

        .. code-block:: text

            POST /auth/v2/token HTTP/1.1
            Host: app.example.org
            Content-Type: application/x-www-form-urlencoded

            device_code=device&code_verifier=xyz

        The adapters also accept the older field names ``refresh-token`` and
        ``device-code``.

        """
        client = self.client_for(host)
        data: Dict[str, str] = {}
        headers: Dict[str, str] = {}
        # Same order as the branches below: a code wins over a refresh token,
        # a refresh token over a device code.
        redeems_code = bool(code or (device_code and not refresh_token))
        if self.require_client_pkce and redeems_code and not code_verifier:
            raise InvalidRequest(400, detail="code_verifier is required (S256 PKCE).")
        if code:
            proxy = client.proxy or self.config.proxy
            data["redirect_uri"] = redirect_uri or urljoin(proxy, endpoint)
            data["grant_type"] = "authorization_code"
            data["code"] = code
            if code_verifier:
                data["code_verifier"] = code_verifier
        elif refresh_token:
            data["grant_type"] = "refresh_token"
            data["refresh_token"] = refresh_token
        elif device_code:
            data["grant_type"] = "urn:ietf:params:oauth:grant-type:device_code"
            data["device_code"] = device_code
            if code_verifier:
                data["code_verifier"] = code_verifier
        else:
            raise InvalidRequest(400, detail="Missing (device) code or refresh_token")

        _set_request_header(client.client_id, client.client_secret, data, headers)
        token_data = await self.make_oidc_request(
            "POST",
            "token_endpoint",
            data={k: v for k, v in data.items() if v},
            headers=headers,
            provider=provider or client.provider,
        )

        now = datetime.datetime.now(datetime.timezone.utc).timestamp()
        expires_at = (
            token_data.get("exp")
            or token_data.get("expires")
            or token_data.get("expires_at")
            or now + token_data.get("expires_in", 180)
        )
        refresh_expires_at = (
            token_data.get("refresh_exp")
            or token_data.get("refresh_expires")
            or token_data.get("refresh_expires_at")
            or now + token_data.get("refresh_expires_in", 180)
        )
        try:
            return Token(
                access_token=token_data["access_token"],
                token_type=token_data["token_type"],
                expires=int(expires_at),
                refresh_token=token_data.get("refresh_token"),
                refresh_expires=int(refresh_expires_at),
                scope=token_data["scope"],
                id_token=token_data.get("id_token"),
            )
        except KeyError as exc:
            raise InvalidRequest(400, detail=f"Token creation failed: {exc}")

    async def logout(
        self,
        post_logout_redirect_uri: Optional[str],
        id_token_hint: Optional[str] = None,
        *,
        host: Optional[str] = None,
    ) -> str:
        """Create a provider logout redirect target.

        If the provider advertises an ``end_session_endpoint`` in the discovery
        document, the returned URL points to that endpoint.
        Otherwise the method returns the local ``post_logout_redirect_uri`` or
        ``/``.

        Without ``id_token_hint`` the provider cannot tell whose session to
        end and usually asks the user to confirm the logout (Keycloak shows
        "Do you want to log out?" and a "Back to application" link).

        :param post_logout_redirect_uri: Local URI to redirect to after logout.
        :param id_token_hint: The ID token from the login
            (:attr:`~py_oidc_auth.schema.Token.id_token`).
        :param host: The request's host, selects the OIDC client.
        :returns: Redirect target URL.
        :raises InvalidRequest: 503 if the provider is unavailable, 502 if
            discovery fails otherwise.

        Request example

        .. code-block:: text

            GET /auth/v2/logout?post_logout_redirect_uri=https%3A%2F%2Fapp.example.org
                &id_token_hint=eyJhbGciOi... HTTP/1.1
            Host: app.example.org

        """
        client = self.client_for(host)
        state = self._state(client.provider)
        await self._ensure_auth_initialized(state)
        redirect_target = post_logout_redirect_uri or "/"
        end_session = self._discovery(state).get("end_session_endpoint")

        if end_session:
            params: Dict[str, str] = {"client_id": client.client_id}
            if post_logout_redirect_uri:
                params["post_logout_redirect_uri"] = post_logout_redirect_uri
            if id_token_hint:
                params["id_token_hint"] = id_token_hint
            redirect_target = f"{end_session}?{urlencode(params)}"
        else:
            logger.warning("OIDC provider does not advertise end_session_endpoint.")
        return redirect_target

    async def userinfo(self, id_token: IDToken, header: Dict[str, Payload]) -> UserInfo:
        """Fetch user details using the userinfo endpoint.

        The method first tries to create :class:`~py_oidc_auth.schema.UserInfo`
        from the already decoded token.
        If required fields are missing it calls the provider ``userinfo``
        endpoint.

        :param id_token: Verified token obtained through :meth:`_get_token`.
        :param header: Request headers. The method uses ``Authorization``.
        :returns: Parsed user information.
        :raises InvalidRequest: If the provider request fails.

        Request example

        .. code-block:: text

            GET /auth/v2/userinfo HTTP/1.1
            Host: app.example.org
            Authorization: Bearer <access token>

        """
        token_data: Dict[str, Payload] = {
            k.lower(): str(v) for (k, v) in dict(id_token).items() if v is not None
        }
        authorization = cast(str, process_payload(header, "authorization"))
        return await query_user(token_data, authorization, self.config)

    # ------------------------------------------------------------------
    # Broker methods — framework-agnostic, called by all adapters
    # ------------------------------------------------------------------

    async def broker_jwks(self) -> Dict[str, Any]:
        """Return the broker public key as a JWKS document.

        Framework adapters expose this via a ``GET /.well-known/jwks.json``
        endpoint so external services can verify broker JWTs.

        :returns: JWKS document as a plain dict.
        :raises RuntimeError: If ``broker_mode`` is ``False``.

        Example
        -------
        .. code-block:: python

            # Flask
            @app.get("/auth/v2/.well-known/jwks.json")
            async def jwks():
                return jsonify(await auth.broker_jwks())

        """
        if not self.broker_mode:
            raise RuntimeError("broker_jwks() requires broker_mode=True.")
        broker = await self._ensure_broker_ready()
        return dict(broker.jwks())

    async def broker_token(
        self,
        token_endpoint: str,
        code: Optional[str] = None,
        redirect_uri: Optional[str] = None,
        refresh_token: Optional[str] = None,
        device_code: Optional[str] = None,
        code_verifier: Optional[str] = None,
        subject_token: Optional[str] = None,
        grant_type: Optional[str] = None,
        *,
        host: Optional[str] = None,
    ) -> "Token":
        """Unified broker token endpoint — framework-agnostic entry point.

        Handles all grant types supported in broker mode:

        * **Auth code** — pass ``code`` + ``redirect_uri`` (+ optional
          ``code_verifier`` for PKCE).
        * **Device code** — pass ``device_code``.
        * **Broker refresh** — pass ``refresh_token`` (a previously issued
          broker JWT); extracts the ``jti``, looks up the stored IDP refresh
          token, rotates the session and returns a new broker JWT.
        * **RFC 8693 token exchange** — pass
          ``grant_type='urn:ietf:params:oauth:grant-type:token-exchange'``
          and ``subject_token=<IDP access token>``; validates the IDP token
          and issues a broker JWT directly.

        In all cases the response :class:`~py_oidc_auth.schema.Token` contains
        the broker JWT as both ``access_token`` and ``refresh_token``.

        :param token_endpoint: Full path used to compute default redirect URIs.
        :param code: Authorization code (auth-code flow).
        :param redirect_uri: Redirect URI for the auth-code exchange.
        :param refresh_token: Broker JWT to refresh.
        :param device_code: Device code for polling.
        :param code_verifier: PKCE verifier.
        :param subject_token: IDP access token for RFC 8693 exchange.
        :param grant_type: Grant type; pass the RFC 8693 URN for token exchange.
        :param host: The request's host, selects the OIDC client.
        :returns: :class:`~py_oidc_auth.schema.Token` with broker JWT.
        :raises InvalidRequest: On IDP errors, invalid tokens or missing args.

        Example (FastAPI adapter internal call)
        ----------------------------------------
        .. code-block:: python

            token = await auth.broker_token(
                token_endpoint="/api/auth/v2/token",
                device_code="DEV-123",
            )

        """
        from .broker.issuer import GRANT_TYPE_TOKEN_EXCHANGE

        _ = await self._ensure_broker_ready()

        if grant_type == GRANT_TYPE_TOKEN_EXCHANGE and subject_token:
            return await self.broker_exchange(subject_token, host=host)

        if refresh_token and not code and not device_code:
            return await self.broker_refresh(
                freva_jwt=refresh_token,
                token_endpoint=token_endpoint,
                host=host,
            )

        is_device = bool(device_code)
        expiry = 2592000 if is_device else 3600  # 30 days device, 1 hour code

        idp_token = await self.token(
            token_endpoint,
            code=code,
            redirect_uri=redirect_uri,
            device_code=device_code,
            code_verifier=code_verifier,
            host=host,
        )
        return await self.mint_and_store(
            idp_token, expiry_seconds=expiry, provider=self.client_for(host).provider
        )

    async def mint_and_store(
        self,
        idp_token: "Token",
        expiry_seconds: int = 3600,
        *,
        provider: Optional[IdentityProvider] = None,
    ) -> "Token":
        """Validate an IDP token, mint a broker JWT and persist the session.

        Called after any successful IDP exchange (auth-code, device-code).
        Validates the IDP access token claims, resolves the username, mints a
        broker JWT and stores the IDP refresh token for later rotation.

        :param idp_token: Raw IDP token from :meth:`token`.
        :param expiry_seconds: Broker JWT lifetime in seconds.
        :param provider: The identity provider that issued *idp_token*;
            ``None``: the default one.
        :returns: :class:`~py_oidc_auth.schema.Token` carrying the broker JWT
            as both ``access_token`` and ``refresh_token``.
        :raises InvalidRequest: If IDP token validation fails.
        """
        import datetime as _dt

        broker = await self._ensure_broker_ready()

        idp_claims = await self._get_token(
            idp_token.access_token,
            effective_claims=self.config.claims,
            provider=provider,
        )
        header = {"authorization": f"Bearer {idp_token.access_token}"}
        try:
            user_info = await self.make_oidc_request(
                "GET",
                "userinfo_endpoint",
                headers=header,
                provider=provider,
            )
        except (InvalidRequest, KeyError) as error:
            logger.warning(
                "Could not set user_info: %s %s", error, idp_token.access_token
            )
            user_info = {}
        username = await get_username(
            current_user=idp_claims,
            cfg=self._state(provider).config,
            header=header,
            user_info=user_info,
        )
        broker_jwt, jti = broker.mint(
            sub=username or idp_claims.sub or "",
            email=idp_claims.email,
            roles=idp_claims.flattened_roles,
            role_claims=_role_claims(idp_claims),
            preferred_username=username,
            expiry_seconds=expiry_seconds,
            scope=idp_token.scope or idp_claims.scope,
        )
        refresh_exp = idp_token.refresh_expires
        await broker.save_session(
            jti=jti,
            sub=idp_claims.sub,
            refresh_token=idp_token.refresh_token,
            expires_at=refresh_exp if refresh_exp is not None else 0,
            user_info=json.dumps(user_info),
            # Only other providers than the default one are recorded, so
            # that custom stores without an issuer keep working.
            issuer=(idp_claims.iss or "") if provider is not None else "",
        )

        now = _dt.datetime.now(tz=_dt.timezone.utc)
        broker_expires = int((now + _dt.timedelta(seconds=expiry_seconds)).timestamp())
        return Token(
            access_token=broker_jwt,
            token_type="Bearer",
            expires=broker_expires,
            refresh_token=broker_jwt,
            refresh_expires=idp_token.refresh_expires,
            scope=idp_token.scope,
        )

    async def broker_refresh(
        self,
        freva_jwt: str,
        token_endpoint: str,
        *,
        host: Optional[str] = None,
    ) -> "Token":
        """Refresh a broker session using the stored IDP refresh token.

        Accepts expired broker JWTs — only the ``jti`` claim is needed to
        look up the session.  The old session is deleted before the new one
        is created (rotation).

        :param freva_jwt: Current broker JWT (may be expired).
        :param token_endpoint: Token endpoint path for the IDP refresh call.
        :param host: The request's host, selects the OIDC client; it must be
            the client that issued the session's refresh token.
        :returns: Fresh :class:`~py_oidc_auth.schema.Token` with new broker JWT.
        :raises InvalidRequest: If the JWT is unparsable or the session is gone.
        """
        import jwt as _pyjwt

        broker = await self._ensure_broker_ready()

        # Accept expired tokens — we only need the jti
        try:
            id_token = broker.verify(freva_jwt)
            jti: Optional[str] = (
                str(
                    getattr(id_token, "jti", None)
                    or (id_token.model_extra or {}).get("jti")
                    or ""
                )
                or None
            )
        except _pyjwt.ExpiredSignatureError:
            unverified: Dict[str, Any] = _pyjwt.decode(
                freva_jwt,
                options={"verify_signature": False, "verify_exp": False},
            )
            raw_jti = unverified.get("jti")
            jti = str(raw_jti) if raw_jti else None
        except _pyjwt.PyJWTError as exc:
            raise InvalidRequest(401, detail=f"Invalid refresh token: {exc}")

        if not jti:
            raise InvalidRequest(401, detail="Invalid refresh token: missing jti.")

        session = await broker.session(jti)
        if not session:
            raise InvalidRequest(
                401,
                detail="Session expired or not found. Please re-authenticate.",
            )
        provider = await self._session_provider(session, host)

        # Rotate: remove old session before issuing a new one
        await broker.delete_session(jti)

        idp_token = await self.token(
            token_endpoint,
            refresh_token=session["refresh_token"],
            host=host,
            provider=provider,
        )
        return await self.mint_and_store(idp_token, provider=provider)

    async def _session_provider(
        self, session: Dict[str, Any], host: Optional[str]
    ) -> Optional[IdentityProvider]:
        """Define the identity provider of a broker session.

        Sessions of the default provider (and older sessions) record no
        issuer: they belong to the provider of *host*.

        :raises InvalidRequest: 401 if the session's provider is no longer
            trusted.
        """
        issuer = str(session.get("issuer") or "")
        if not issuer:
            return self.client_for(host).provider
        state = await self._state_for_issuer(issuer, host)
        if state is None:
            raise InvalidRequest(
                401,
                detail=f"The identity provider {issuer!r} of this session is "
                "not configured any more. Please re-authenticate.",
            )
        return state.spec

    async def _broker_session(self, broker_jwt: str) -> Tuple[str, Dict[str, Any]]:
        """Return the jti and session of a valid broker JWT.

        :raises InvalidRequest: 401 if the JWT is invalid or expired, or its
            session is gone.
        """
        broker = await self._ensure_broker_ready()
        try:
            claims = broker.verify(broker_jwt)
        except pyjwt.PyJWTError as exc:
            raise InvalidRequest(401, detail=f"Invalid token: {exc}")
        jti = str(
            getattr(claims, "jti", None) or (claims.model_extra or {}).get("jti") or ""
        )
        session = await broker.session(jti) if jti else {}
        if not session:
            raise InvalidRequest(
                401, detail="Session expired or not found. Please re-authenticate."
            )
        return jti, session

    async def idp_token(self, broker_jwt: str, *, host: Optional[str] = None) -> Token:
        """Get a fresh access token of the identity provider for a user.

        The broker session's refresh token gets a new access token from the
        identity provider, for the host's client; a rotated refresh token is
        kept in the session. For services that take the user's provider
        token and do any exchange themselves (e.g. a resource server using
        :meth:`exchange_subject_token`).

        :param broker_jwt: A valid broker JWT of the user (from a login, not
            from :meth:`broker_exchange`, which keeps no refresh token).
        :param host: The request's host, selects the OIDC client.
        :returns: The provider's token. Its refresh token stays with the
            session: the returned one is ``None``.
        :raises InvalidRequest: 401 without a usable session, the provider's
            status if it refuses the refresh.

        Example
        -------
        .. code-block:: python

            token = await auth.idp_token(user_jwt, host=host)
            headers = {"Authorization": f"Bearer {token.access_token}"}

        """
        if not self.broker_mode:
            raise RuntimeError("idp_token() requires broker_mode=True.")
        _, fresh = await self._fresh_idp_token(broker_jwt, host)
        return fresh.model_copy(update={"refresh_token": None, "refresh_expires": None})

    async def _fresh_idp_token(
        self, broker_jwt: str, host: Optional[str]
    ) -> Tuple[Optional[IdentityProvider], Token]:
        """Refresh a broker session at its provider; keep a rotated token.

        :returns: The session's provider and the provider's answer.
        """
        broker = await self._ensure_broker_ready()
        jti, session = await self._broker_session(broker_jwt)
        if not session.get("refresh_token"):
            raise InvalidRequest(
                401,
                detail="This session has no refresh token. Please log in again.",
            )
        provider = await self._session_provider(session, host)
        fresh = await self.token(
            "", refresh_token=session["refresh_token"], host=host, provider=provider
        )
        if fresh.refresh_token:
            # The provider may rotate refresh tokens: keep the session usable.
            await broker.save_session(
                jti=jti,
                sub=str(session.get("sub") or ""),
                refresh_token=fresh.refresh_token,
                expires_at=fresh.refresh_expires or 0,
                user_info=str(session.get("user_info") or ""),
                issuer=str(session.get("issuer") or ""),
            )
        return provider, fresh

    async def exchange_token(
        self,
        broker_jwt: str,
        audience: str,
        *,
        scope: Optional[str] = None,
        host: Optional[str] = None,
    ) -> Token:
        """Get a token of the identity provider for another service.

        RFC 8693 token exchange on behalf of a logged-in user: the broker
        session's refresh token gets a fresh access token from the identity
        provider, which then exchanges it for a token with *audience*, with
        the credentials of the host's client. The service can check that
        token itself: the identity provider signed it, so the application
        cannot make one up for anyone else.

        With Keycloak (26.2 or later) the host's client must be confidential
        with "Standard token exchange" on, and *audience* must come from one
        of its client scopes (an audience mapper); ask for that scope with
        *scope* if it is optional.

        :param broker_jwt: A valid broker JWT of the user (from a login, not
            from :meth:`broker_exchange`, which keeps no refresh token).
        :param audience: The client id of the service the token is for.
        :param scope: Space separated scopes to ask for.
        :param host: The request's host, selects the OIDC client.
        :returns: The exchanged token; it has no refresh token.
        :raises InvalidRequest: 401 without a usable session, the provider's
            status if it refuses (e.g. 400 for an audience it won't issue).

        Example
        -------
        .. code-block:: python

            token = await auth.exchange_token(
                user_jwt, "hpc-gateway", scope="hpc-gateway-aud", host=host
            )
            headers = {"Authorization": f"Bearer {token.access_token}"}

        """
        if not self.broker_mode:
            raise RuntimeError("exchange_token() requires broker_mode=True.")
        provider, fresh = await self._fresh_idp_token(broker_jwt, host)
        client = self.client_for(host)
        data = {
            "grant_type": _GRANT_TOKEN_EXCHANGE,
            "subject_token": fresh.access_token,
            "subject_token_type": _TOKEN_TYPE_ACCESS,
            "requested_token_type": _TOKEN_TYPE_ACCESS,
            "audience": audience,
        }
        if scope:
            data["scope"] = scope
        headers: Dict[str, str] = {}
        _set_request_header(client.client_id, client.client_secret, data, headers)
        answer = await self.make_oidc_request(
            "POST", "token_endpoint", data=data, headers=headers, provider=provider
        )
        return exchanged_token(answer)

    def _exchange_client(self, state: _ProviderState) -> Tuple[str, Optional[str]]:
        """Return the ``(client_id, client_secret)`` that exchanges at *state*.

        :raises InvalidRequest: 500 if the provider has no client of the
            application.
        """
        if state.spec is None:
            client_id, secret = self.config.client_id, self.config.client_secret
        else:
            client_id, secret = state.spec.client_id or "", state.spec.client_secret
        if not client_id:
            raise InvalidRequest(
                500,
                detail="No OIDC client to exchange tokens of "
                f"{state.expected_issuer()!r} with.",
            )
        return client_id, secret

    async def verify_token(
        self,
        token: str,
        *,
        claims: Optional[Dict[str, Any]] = None,
        scopes: str = "",
        provider: Optional[IdentityProvider] = None,
        check_client: bool = True,
        claims_match: Optional[str] = None,
    ) -> IDToken:
        """Validate a token of a trusted identity provider.

        The checks ``required()`` makes outside broker mode, for a token that
        did not come in a request's ``Authorization`` header, such as one
        from :meth:`exchange_subject_token`. It checks Identity Provider
        tokens, never broker tokens, also in broker mode.

        :param token: The JWT.
        :param claims: Claim constraints; ``None``: the configured ones.
        :param scopes: Space separated scopes the token must have.
        :param provider: Check against this provider only; ``None``: the one
            its ``iss`` claim names.
        :param check_client: Check the token's client (``azp``) against the
            provider's ``allowed_clients``. An exchanged token's client is
            the one that exchanged it, so turn this off for those.
        :param claims_match: ``"all"`` or ``"any"`` for *claims*; ``None``:
            the configured ``claims_match``.
        :returns: The verified token.
        :raises InvalidRequest: 401 for an invalid or untrusted token or
            unmet claims, 403 for missing scopes, 503 if the provider is
            unreachable.
        """
        required = {s for s in scopes.split() if s.strip()}
        return await self._get_token(
            token,
            required_scopes=required or None,
            effective_claims=claims if claims is not None else self.config.claims,
            provider=provider,
            check_client=check_client,
            claims_match=claims_match,
        )

    async def exchange_subject_token(
        self,
        subject_token: str,
        *,
        audience: Optional[str] = None,
        scope: Optional[str] = None,
        provider: Optional[IdentityProvider] = None,
    ) -> Token:
        """Exchange a user's token that a caller sent for one of the own client.

        RFC 8693 token exchange for a resource server: another service (the
        caller) sends a user's access token, and the application exchanges it
        at the identity provider that issued it, with its own client there
        (``client_id`` of an :class:`~py_oidc_auth.clients.IdentityProvider`, or the
        constructor's for the default provider). The provider then decides
        the new token's claims through the application's client, not the
        caller's. No broker session is needed.

        Before anything is sent to the provider the subject token is checked
        here: signature, issuer, expiry, audience and the provider's
        ``allowed_clients``. Its claims and scopes are not checked, since the
        exchanged token is the one that carries them: check that with
        :meth:`verify_token`, ``check_client=False``. For the same reason
        the route that exchanges reads the ``Authorization`` header itself;
        ``required()`` would refuse a subject token without those claims.
        Every adapter has this method (in Flask, run it with
        ``asyncio.run``).

        With Keycloak (26.2 or later) the subject token must have the
        application's client in its ``aud`` (an audience mapper on the
        caller's client), and that client must be confidential with
        "Standard token exchange" on. For :meth:`verify_token` the exchanged
        token must carry the provider's ``audience`` too: give the
        application's client a scope with an audience mapper for itself, or
        ask for it with *audience*.

        :param subject_token: The user's access token, as the caller sent it.
        :param audience: The client the new token is for; ``None``: the
            provider decides.
        :param scope: Space separated scopes to ask for.
        :param provider: Exchange at this provider only; ``None``: the one
            the token's ``iss`` claim names.
        :returns: The exchanged token; it has no refresh token.
        :raises InvalidRequest: 401 for an invalid, untrusted or foreign
            client's subject token, 500 if the provider has no client of the
            application, 503 if it is unreachable, the provider's status if it
            refuses the exchange.

        Example
        -------
        .. code-block:: python

            exchanged = await auth.exchange_subject_token(bearer)
            user = await auth.verify_token(
                exchanged.access_token, check_client=False
            )

        """
        state = await self._issuing_state(subject_token, provider)
        if state.verifier is None:
            raise InvalidRequest(
                503, detail="OIDC server unavailable, cannot validate token."
            )
        try:
            caller = await state.verifier.verify(subject_token)
        except pyjwt.InvalidTokenError:
            raise InvalidRequest(401, detail="Invalid token")
        if not state.allows(caller):
            raise InvalidRequest(
                401, detail=f"Tokens of client {caller.azp!r} are not accepted."
            )
        client_id, client_secret = self._exchange_client(state)
        data = {
            "grant_type": _GRANT_TOKEN_EXCHANGE,
            "subject_token": subject_token,
            "subject_token_type": _TOKEN_TYPE_ACCESS,
            "requested_token_type": _TOKEN_TYPE_ACCESS,
        }
        if audience:
            data["audience"] = audience
        if scope:
            data["scope"] = scope
        headers: Dict[str, str] = {}
        _set_request_header(client_id, client_secret, data, headers)
        answer = await self.make_oidc_request(
            "POST", "token_endpoint", data=data, headers=headers, provider=state.spec
        )
        return exchanged_token(answer)

    async def broker_exchange(
        self, subject_token: str, *, host: Optional[str] = None
    ) -> "Token":
        """RFC 8693 token exchange: validate an IDP access token, mint broker JWT.

        The ``subject_token`` must be a valid IDP access token.  It is
        verified against the IDP JWKS.  On success a broker JWT is issued.

        Because a plain token exchange does not yield an IDP refresh token, the
        resulting broker session cannot be silently refreshed via
        :meth:`broker_refresh`.  Clients that need long-lived sessions should
        use the device-code or auth-code flow instead.

        :param subject_token: IDP access token to exchange.
        :param host: The request's host: a token of its client's identity
            provider is checked against that provider.
        :returns: :class:`~py_oidc_auth.schema.Token` with broker JWT.
        :raises InvalidRequest: If the IDP token is invalid.
        """
        import datetime as _dt

        broker = await self._ensure_broker_ready()

        provider = self.client_for(host).provider
        idp_claims = await self._get_token(
            subject_token,
            effective_claims=self.config.claims,
            provider=provider,
        )

        username = await get_username(
            current_user=idp_claims,
            header={"authorization": f"Bearer {subject_token}"},
            cfg=self._state(provider).config,
        )

        broker_jwt, jti = broker.mint(
            sub=username or idp_claims.sub or "",
            email=idp_claims.email,
            roles=idp_claims.flattened_roles,
            role_claims=_role_claims(idp_claims),
            preferred_username=username,
            scope=idp_claims.scope,
        )

        now = _dt.datetime.now(tz=_dt.timezone.utc)
        short_ttl = int((now + _dt.timedelta(hours=1)).timestamp())

        # No IDP refresh token available from a plain exchange
        await broker.save_session(
            jti=jti,
            sub=idp_claims.sub,
            refresh_token="",
            expires_at=idp_claims.exp or short_ttl,
        )

        expires = int((now + _dt.timedelta(seconds=3600)).timestamp())
        return Token(
            access_token=broker_jwt,
            token_type="Bearer",
            expires=expires,
            refresh_token=broker_jwt,
            refresh_expires=expires,
            scope="openid profile email",
        )
