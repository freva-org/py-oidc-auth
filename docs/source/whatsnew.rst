What's new
==========

This document highlights major changes and additions across releases.

v2612.1.0
----------
* One OIDC client per host: the new ``client_resolver`` argument returns a
  :class:`~py_oidc_auth.ClientSettings` (client id, secret, scopes, public
  URL) for the host of each login, token, device, callback and logout
  request.  All clients share the token broker.  Needs ``broker_mode=True``.
  Without a resolver nothing changes.
* ``login``, ``callback``, ``device_flow``, ``token``, ``broker_token``,
  ``broker_refresh`` and ``logout`` take an optional keyword ``host``; all
  adapters pass the request's ``Host`` header.

v2612.0.0
---------
* ``/login?scope=...`` can only narrow the configured scopes: a requested
  scope must be one of ``scopes``, ``openid``, ``offline_access`` or the new
  ``allowed_scopes``, otherwise the login is refused with 400
  (``invalid_scope``) before the Identity Provider is contacted.  Until now
  the requested scopes replaced the configured ones unchecked.
* Broker tokens carry the scope the Identity Provider granted (``scope``
  claim), from logins, refreshes and exchanges.
* ``required(scopes=...)`` and ``optional(scopes=...)`` are enforced in broker
  mode by every adapter; they used to be ignored there.  Only routes that
  name scopes are affected; broker tokens from older versions carry no scope
  and fail those routes until they are refreshed.
* The scopes sent to the Identity Provider are in a stable order.

v2611.0.0
---------
* PKCE now protects logins: clients send their own ``code_challenge`` (S256)
  and ``state`` to ``/login`` and redeem the code at ``/token`` with their
  verifier. Logins without a challenge keep the old behaviour (verifier in
  ``state``, no protection) and log a warning;
  ``require_client_pkce=True`` refuses them, refuses codes and device
  codes redeemed without ``code_verifier`` and disables ``/callback``.
* Device flow: an optional ``code_challenge`` is forwarded to the provider,
  and ``code_verifier`` is sent with every poll.
* Token responses carry the provider's ``id_token`` (not in broker mode);
  ``/logout`` accepts ``id_token_hint``.
* ``/login``, ``/logout``, ``/device``, ``/token`` and ``/callback`` answer
  503 instead of 500 or 502 when the provider cannot be reached, and 502
  naming the cause when the discovery URL answers without a discovery
  document (for example 404 for a wrong realm).
* ``/callback`` (legacy mode) handles redirect URIs that contain ``|``.
* ``/token`` accepts ``refresh_token`` and ``device_code`` besides the old
  ``refresh-token`` and ``device-code``.
* Depend on ``sqlalchemy[asyncio]``: importing the library failed without
  ``greenlet``.
* Litestar: the built in ``/userinfo`` marks its dependency explicitly
  (``NamedDependency``); requires ``litestar>=2.23``.

v2606.0.0
---------
* Fixed missing `openid` scope in device-code flow (operator-precedence bug)


v2605.0.0
---------
* improve error logging.
* make refresh token optional.



v2604.3.0
---------
* store payload from `userinfo` query to token store.

v2604.2.3
---------
* fixed `callback` endpoint pass through bug.

v2604.2.2
---------
* fixed `userinfo` endpoint pass through bug.

v2604.2.1
---------
* pull sqlalchemy and aiosqlit as default dependency

v2604.2.0
---------
* implemented token exchange flow
* implemented token broker / minting
* implemented token federation via trusted issuer


v2604.1.0
---------
* enable overriding of `jwks_uri` and `issuer`.
* improve claim checks by flattening various roles.

v2604.0.0
---------
* explicitly set audience.


v2603.0.2
---------
* filter None token claims before userinfo mapping


v2603.0.1
---------
* Remove redundant FastAPI Tags.
* Update documentation.


v2603.0.0
---------
* Improve scope handling.
* Make ``offline_access`` configurable for refresh token access.

v2602.0.1
---------
* Initial release.
