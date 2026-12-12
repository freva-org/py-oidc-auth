"""Several OIDC clients behind one application, chosen by host name.

An application that serves several sites (one per project, say) may need a
separate OIDC client for each, because the identity provider checks the
redirect URIs per client and the provider's admins want one client per
site. Pass a ``client_resolver`` to :class:`~py_oidc_auth.OIDCAuth`: it is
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

All clients share the identity provider (the discovery URL) and, in broker
mode, the token broker: every client issues broker tokens with the same
key, issuer and audience, so a token verifies everywhere. That is why a
resolver needs ``broker_mode=True``: in passthrough mode the application
would have to accept the identity provider's tokens of every client.

Broker refreshes go through the client that issued the identity
provider's refresh token, so a session should be refreshed on the host it
was created on.
"""

from dataclasses import dataclass, field
from typing import Callable, Optional, Sequence

__all__ = ["ClientResolver", "ClientSettings", "normalise_host"]


@dataclass(frozen=True)
class ClientSettings:
    """The OIDC client of one host.

    :param client_id: OIDC client identifier.
    :param client_secret: Secret of a confidential client.
    :param scopes: Default scopes of the client; ``None``: the scopes given
        to the constructor.
    :param proxy: Public base URL of the host, used to build a default
        redirect URI; ``None``: the constructor's ``proxy``.
    """

    client_id: str
    client_secret: Optional[str] = field(default=None, repr=False)
    scopes: Optional[Sequence[str]] = None
    proxy: Optional[str] = None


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
