"""Several OIDC clients behind one application, chosen by host name.

An application that serves several sites (one per project, say) may need a
separate OIDC client for each, because the identity provider checks the
redirect URIs per client and the provider's admins want one client per
site. Pass a ``client_resolver`` to :class:`~py_oidc_auth.auth_base.OIDCAuth`: it is
called with the host name of each login, token, device and logout request
and returns the :class:`ClientSettings` for that host, or ``None`` for the
default client (the ``client_id`` / ``client_secret`` given to the
constructor).

.. code-block:: python

    from py_oidc_auth import ClientSettings, FastApiOIDCAuth

    clients = {
        "xces.example.org": ClientSettings("xces", client_secret="..."),
        "nukleus.example.org": ClientSettings("nukleus", client_secret="..."),
    }
    auth = FastApiOIDCAuth(
        client_id="default",
        discovery_url="https://idp.example.org/.well-known/openid-configuration",
        broker_mode=True,
        broker_audience="myapp",
        client_resolver=clients.get,
    )

A client may belong to another identity provider than the default one
(another Keycloak, an Entra ID tenant): give it an :class:`IdentityProvider`.
Logins on its host then go to that provider.

.. code-block:: python

    partner = IdentityProvider(
        "https://login.partner.org/realms/main/.well-known/openid-configuration"
    )
    clients = {
        "partner.example.org": ClientSettings("myapp", provider=partner),
    }

All clients share the token broker: every client issues broker tokens with the same
key, issuer and audience, so a token verifies everywhere. That is why a
resolver needs ``broker_mode=True``: in passthrough mode the application
would have to accept the identity provider's tokens of every client.

Broker refreshes go through the client that issued the identity
provider's refresh token, so a session should be refreshed on the host it
was created on. Sessions remember the issuer of a provider other than the
default one, and are refreshed there.

Several identity providers also serve applications that only check
tokens (resource servers): pass them as ``providers`` to
:class:`~py_oidc_auth.auth_base.OIDCAuth`, or to any of its adapters. A token is then
checked against the provider named by its ``iss`` claim, with that
provider's keys, audience, claims and allowed clients; a token of any other
issuer is refused.

.. code-block:: python

    # The same with FastApiOIDCAuth, FlaskOIDCAuth, QuartOIDCAuth,
    # DjangoOIDCAuth, TornadoOIDCAuth or LitestarOIDCAuth.
    auth = FastApiOIDCAuth(
        providers=[
            IdentityProvider(
                "https://idp-a.example.org/realms/hpc/.well-known/openid-configuration",
                audience="hpc-gateway",
                allowed_clients=["freva"],
                claims={"roles": ["hpc-user"]},
            ),
            IdentityProvider(
                "https://idp-b.example.org/realms/main/.well-known/openid-configuration",
                audience="hpc-gateway",
                allowed_clients=["climateclaw"],
            ),
        ],
    )
"""

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Optional, Sequence

__all__ = ["ClientResolver", "ClientSettings", "IdentityProvider", "normalise_host"]


@dataclass(frozen=True, eq=False)
class IdentityProvider:
    """An OpenID Connect provider besides the default one.

    :param discovery_url: URL of the provider's discovery document.
    :param audience: The ``aud`` its tokens must carry; ``None``: not
        checked.
    :param claims: Claim constraints its tokens must meet, in the format of
        the ``claims`` constructor argument (e.g. ``{"roles": ["hpc"]}``).
    :param allowed_clients: Clients (the ``azp`` claim) whose tokens are
        accepted; ``None``: any client.
    :param issuer: Expected issuer, instead of the discovery document's.
    :param jwks_uri: Key set URL, instead of the discovery document's.
    :param client_id: The application's own client at this provider, for
        :meth:`~py_oidc_auth.auth_base.OIDCAuth.exchange_subject_token`; ``None``: the
        application exchanges no tokens of this provider.
    :param client_secret: Secret of that client. Keycloak only lets
        confidential clients exchange tokens.
    :param claims_match: How the values listed for one of its ``claims``
        combine, ``"all"`` or ``"any"``; ``None``: the application's
        ``claims_match``.

    Providers are told apart by their discovery URL (or, without one, by
    their issuer).
    """

    discovery_url: str
    audience: Optional[str] = None
    claims: Optional[Dict[str, Any]] = None
    allowed_clients: Optional[Sequence[str]] = None
    issuer: Optional[str] = None
    jwks_uri: Optional[str] = None
    client_id: Optional[str] = None
    client_secret: Optional[str] = field(default=None, repr=False)
    claims_match: Optional[str] = None

    @property
    def key(self) -> str:
        """Define what tells this provider apart from others."""
        return self.discovery_url or self.issuer or ""


@dataclass(frozen=True)
class ClientSettings:
    """The OIDC client of one host.

    :param client_id: OIDC client identifier.
    :param client_secret: Secret of a confidential client.
    :param scopes: Default scopes of the client; ``None``: the scopes given
        to the constructor.
    :param proxy: Public base URL of the host, used to build a default
        redirect URI; ``None``: the constructor's ``proxy``.
    :param provider: The identity provider of the client; ``None``: the
        default one (``discovery_url``).
    """

    client_id: str
    client_secret: Optional[str] = field(default=None, repr=False)
    scopes: Optional[Sequence[str]] = None
    proxy: Optional[str] = None
    provider: Optional[IdentityProvider] = None


ClientResolver = Callable[[str], Optional[ClientSettings]]
"""Called with a normalised host name, returns its client or ``None``."""


def normalise_host(host: str) -> str:
    """Lower-case host name without port and trailing dot.

    Accepts the value of an HTTP ``Host`` header: ``Example.org:443``,
    ``example.org.`` and ``[::1]:7777`` become ``example.org``,
    ``example.org`` and ``::1``.
    """
    host = host.strip().lower()
    if host.startswith("["):
        return host[1:].split("]", 1)[0]
    if host.count(":") == 1:
        host = host.split(":", 1)[0]
    return host.rstrip(".")
