What's new
==========

This document highlights major changes and additions across releases.

Unreleased
----------
* **Security:** claim paths are checked. ``claims={"resource_access.app.roles":
  ["admin"]}`` used to pass for the role ``admin`` anywhere in the token (on
  any client, as a realm role, or as a group), because the path was ignored
  and only the value was looked up among all roles. The path is now followed
  exactly. The key ``roles`` and the plain string or list forms keep their
  meaning: a role from any standard place.
* Broker tokens carry the identity provider's ``realm_access``,
  ``resource_access`` and ``groups`` next to the flat ``roles``, so claim
  paths can be checked in broker mode. A broker token minted before this
  change (or by an older trusted peer) has only ``roles``: a path constraint
  refuses it until the user logs in again or the token is refreshed, while
  ``roles`` constraints keep working.
* ``claims_match="all" | "any"``: how the values listed for one claim
  combine. ``"all"`` (default, the behaviour so far) requires every one,
  ``"any"`` at least one; different claims must always all match. Set it on
  ``OIDCAuth``, on an ``IdentityProvider`` (inherits the application's when
  unset), or per route in ``required()``/``optional()`` of every adapter, and
  in ``verify_token``. An unknown value is a ``ValueError`` when the auth
  object or the route is defined, not at request time.

v2612.4.0
----------
* ``idp_token(broker_jwt, host=...)``: a fresh access token of the identity
  provider for a logged-in user, from the broker session's refresh token
  (a rotated one is kept). For calling a service that exchanges the user's
  token itself (``exchange_subject_token``), e.g. jobgate.
  ``exchange_token`` uses it.

v2612.3.0
----------
* ``exchange_subject_token(subject_token, audience=..., scope=...)``: RFC 8693
  token exchange for a resource server. A caller sends a user's access token;
  the application exchanges it at the provider that issued it, with its own
  client there. The subject token's signature, issuer, expiry, audience and
  allowed clients are checked first; no broker session is needed.
* :class:`~py_oidc_auth.clients.IdentityProvider` takes ``client_id`` and
  ``client_secret``: the application's own client at that provider, for
  ``exchange_subject_token``.
* ``verify_token(token, claims=..., scopes=..., check_client=...)``: the
  checks of ``required()`` for a token that did not come in a request, such
  as an exchanged one, whose client is the application and not an allowed
  caller (``check_client=False``).
* Docs: several Identity Providers and both kinds of token exchange are
  documented for every framework, with an example application each; the
  scope example shows each framework's own form (FastAPI's was written as a
  decorator); the Quart page no longer carries Litestar's notes; references
  to the classes resolve to their API pages.
* Docs: install instructions for pip, uv, pixi, conda, mamba and micromamba,
  and the general sections show every framework, in tabs that stay on the
  framework (and installer) you picked.

v2612.2.0
----------
* Several Identity Providers: a :class:`~py_oidc_auth.clients.ClientSettings` may name
  an :class:`~py_oidc_auth.clients.IdentityProvider` of its own, and logins, devices,
  tokens and logouts on its host go there.  The new ``providers`` argument
  lists further trusted providers: a token is checked against the provider
  its ``iss`` claim names, with that provider's keys, audience, claims and
  allowed clients (``azp``); tokens of other issuers are refused with 401.
* ``exchange_token(broker_jwt, audience, scope=..., host=...)``: RFC 8693
  token exchange at the Identity Provider for another service, on behalf of
  a logged-in user, from the broker session's refresh token.
* Broker sessions of a provider other than the default one record its
  issuer and are refreshed there.  The SQL store adds the column
  ``broker_sessions.issuer`` on start (``setup()``); older sessions belong
  to the default provider.  Custom stores only receive ``issuer`` when such
  a provider is used.
* The SQL store's ``get_session`` returns ``user_info`` (it was always
  empty).

v2612.1.0
----------
* One OIDC client per host: the new ``client_resolver`` argument returns a
  :class:`~py_oidc_auth.clients.ClientSettings` (client id, secret, scopes, public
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
