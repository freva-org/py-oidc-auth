.. image:: _static/logo.png
   :alt: py-oidc-auth logo
   :width: 560px
   :align: center

.. centered:: *A small, typed OpenID Connect helper for authentication and authorization.*

.. image:: https://img.shields.io/badge/License-BSD-purple.svg
   :target: LICENSE

.. image:: https://readthedocs.org/projects/py-oidc-auth/badge/?version=latest
   :target: https://py-oidc-auth.readthedocs.io/en/latest/?badge=latest

.. image:: https://codecov.io/gh/freva-org/py-oidc-auth/graph/badge.svg?token=9JP9UWixaf
   :target: https://codecov.io/gh/freva-org/py-oidc-auth

.. image:: https://img.shields.io/pypi/v/py-oidc-auth
   :target: https://pypi.org/project/py-oidc-auth/
   :alt: PyPI version

.. image:: https://img.shields.io/pypi/pyversions/py-oidc-auth
   :target: https://pypi.org/project/py-oidc-auth/
   :alt: Supported Python versions



It provides

* a framework independent async core: ``OIDCAuth``
* framework adapters that expose common auth endpoints
* simple ``required()`` and ``optional()`` helpers to protect routes
* token minting/brokering and token federation

Supported frameworks
~~~~~~~~~~~~~~~~~~~~

.. grid:: 3
   :gutter: 2

   .. grid-item::

      .. figure:: _static/fastapi-logo.png
         :alt: FastAPI
         :height: 48px
         :align: center

         FastAPI

   .. grid-item::

      .. figure:: _static/flask-logo.svg
         :alt: Flask
         :height: 48px
         :align: center

         Flask

   .. grid-item::

      .. figure:: _static/quart-logo.png
         :alt: Quart
         :height: 48px
         :align: center

         Quart

   .. grid-item::

      .. figure:: _static/tornado-logo.png
         :alt: Tornado
         :height: 48px
         :align: center

         Tornado

   .. grid-item::

      .. figure:: _static/litestar-logo.svg
         :alt: Litestar
         :height: 48px
         :align: center

         Litestar

   .. grid-item::

      .. figure:: _static/django-logo.svg
         :alt: Django
         :height: 48px
         :align: center

         Django

Features
~~~~~~~~

* Authorization code flow with client side PKCE (and a legacy server side mode)
* Refresh token flow
* Device authorization flow
* Userinfo lookup
* Provider initiated logout (end session) when supported
* Bearer token validation using provider JWKS, issuer, and audience
* Optional token minting.
* Optional token trust network and token federation.
* Optional scope checks and simple claim constraints
* Several trusted Identity Providers for one service
* Token exchange (RFC 8693), for a logged-in user or for a token a caller sends
* Full type annotations

Install
~~~~~~~

Pick your framework and your installer:

.. tab-set::
    :sync-group: installer

    .. tab-item:: pip
        :sync: pip

        .. code-block:: console

           python -m pip install "py-oidc-auth[fastapi]"
           python -m pip install "py-oidc-auth[flask]"
           python -m pip install "py-oidc-auth[quart]"
           python -m pip install "py-oidc-auth[django]"
           python -m pip install "py-oidc-auth[tornado]"
           python -m pip install "py-oidc-auth[litestar]"

    .. tab-item:: uv
        :sync: uv

        .. code-block:: console

           uv add "py-oidc-auth[fastapi]"
           uv add "py-oidc-auth[flask]"
           uv add "py-oidc-auth[quart]"
           uv add "py-oidc-auth[django]"
           uv add "py-oidc-auth[tornado]"
           uv add "py-oidc-auth[litestar]"

    .. tab-item:: pixi
        :sync: pixi

        .. code-block:: console

           pixi add py-oidc-auth-fastapi
           pixi add py-oidc-auth-flask
           pixi add py-oidc-auth-quart
           pixi add py-oidc-auth-django
           pixi add py-oidc-auth-tornado
           pixi add py-oidc-auth-litestar

    .. tab-item:: conda
        :sync: conda

        .. code-block:: console

           conda install -c conda-forge py-oidc-auth-fastapi
           conda install -c conda-forge py-oidc-auth-flask
           conda install -c conda-forge py-oidc-auth-quart
           conda install -c conda-forge py-oidc-auth-django
           conda install -c conda-forge py-oidc-auth-tornado
           conda install -c conda-forge py-oidc-auth-litestar

    .. tab-item:: mamba
        :sync: mamba

        .. code-block:: console

           mamba install -c conda-forge py-oidc-auth-fastapi
           mamba install -c conda-forge py-oidc-auth-flask
           mamba install -c conda-forge py-oidc-auth-quart
           mamba install -c conda-forge py-oidc-auth-django
           mamba install -c conda-forge py-oidc-auth-tornado
           mamba install -c conda-forge py-oidc-auth-litestar

    .. tab-item:: micromamba
        :sync: micromamba

        .. code-block:: console

           micromamba install -c conda-forge py-oidc-auth-fastapi
           micromamba install -c conda-forge py-oidc-auth-flask
           micromamba install -c conda-forge py-oidc-auth-quart
           micromamba install -c conda-forge py-oidc-auth-django
           micromamba install -c conda-forge py-oidc-auth-tornado
           micromamba install -c conda-forge py-oidc-auth-litestar

Import name is ``py_oidc_auth``:

.. code-block:: python

   from py_oidc_auth import OIDCAuth

Concepts
~~~~~~~~

Core
^^^^

``OIDCAuth`` is the framework independent client. It loads provider metadata from the
OpenID Connect discovery document, performs provider calls, and validates tokens.

Adapters
^^^^^^^^

Each adapter subclasses ``OIDCAuth`` and adds:

* a method to create a router / blueprint / URL patterns with built-in auth endpoints
* ``required()`` and ``optional()`` helpers to validate bearer tokens on protected routes

Default endpoints
~~~~~~~~~~~~~~~~~

Adapters can expose these paths (customizable and individually disableable):

* ``GET  /auth/v2/login``
* ``GET  /auth/v2/callback``
* ``POST /auth/v2/token``
* ``POST /auth/v2/device``
* ``GET  /auth/v2/logout``
* ``GET  /auth/v2/userinfo``

PKCE, state and logout
~~~~~~~~~~~~~~~~~~~~~~

Clients should keep their PKCE verifier to themselves. Make a verifier,
send only its S256 challenge and your own ``state`` to the login endpoint,
let the provider redirect to your own callback, check ``state`` there and
redeem the code at the token endpoint with the verifier:

.. code-block:: text

   GET  /auth/v2/login?redirect_uri=http://localhost:53100/callback
        &code_challenge=<base64url(sha256(verifier)), no padding>&state=<random>
   ...  browser comes back to http://localhost:53100/callback?code=...&state=...
   POST /auth/v2/token   code=...&redirect_uri=...&code_verifier=<verifier>

The device flow works the same way: send ``code_challenge`` to
``POST /auth/v2/device`` and ``code_verifier`` with every poll of the token
endpoint. Keycloak (25 and later) then refuses the device code without the
verifier.

A login without ``code_challenge`` still works: the server makes the
verifier and carries it, with the redirect URI, in ``state`` for
``/auth/v2/callback``. That gives no PKCE protection (whoever sees the
redirect sees code and verifier together) and logs a warning. Once your
clients send challenges, set ``require_client_pkce=True`` to refuse such
logins and device flows, to refuse codes and device codes redeemed without
``code_verifier`` and to disable ``/auth/v2/callback``. Also set the
provider client to require S256 (in Keycloak: client, Advanced, "Proof Key
for Code Exchange Code Challenge Method"), so that codes obtained from the
provider directly need a verifier too.

Token responses carry the provider's ``id_token`` (not in broker mode). Pass
it to ``GET /auth/v2/logout?id_token_hint=...`` so the provider ends the
session without asking the user to confirm.

The token endpoint takes ``refresh_token`` and ``device_code``; the older
``refresh-token`` and ``device-code`` still work. When the provider cannot
be reached, the endpoints answer 503; when its discovery URL answers but
gives no discovery document (a wrong URL or realm), they answer 502 with the
reason.

Adding custom routes
~~~~~~~~~~~~~~~~~~~~

The router returned by the adapter is a **standard framework object**.
You can add your own endpoints to it before including it in your app.
This is useful for exposing application-specific auth metadata alongside the
standard OIDC endpoints, for example valid redirect ports for client discovery.

Quick start
~~~~~~~~~~~

Create one auth instance at app startup, get the router, optionally add
custom routes to it, and include it in your app:

.. tab-set::
    :sync-group: framework

    .. tab-item:: FastAPI
        :sync: fastapi

        .. code-block:: python

           from typing import Dict, List, Optional

           from fastapi import FastAPI
           from py_oidc_auth import FastApiOIDCAuth, IDToken

           app = FastAPI()

           auth = FastApiOIDCAuth(
               client_id="my-client",
               client_secret="secret",
               discovery_url="https://idp.example.org/realms/demo/.well-known/openid-configuration",
               scopes="myscope profile email",
               audience="my-aud",
               broker_mode=True,
               broker_store_url="postgresql+asyncpg://user:pw@db/myapp",
               broker_audience="myapp-api",
               trusted_issuers=["https://other-instance.example.org"],
           )

           # Get the router and add custom endpoints
           auth_router = auth.create_auth_router(prefix="/api")

           @auth_router.get("/auth/v2/auth-ports")
           async def auth_ports() -> Dict[str, List[int]]:
               return {"valid_ports": [8080, 8443]}

           app.include_router(auth_router)

           @app.get("/me")
           async def me(token: IDToken = auth.required()) -> Dict[str, str]:
               return {"sub": token.sub}

           @app.get("/feed")
           async def feed(token: Optional[IDToken] = auth.optional()) -> Dict[str, str]:
               return {"authenticated": token is not None}


    .. tab-item:: Flask
        :sync: flask

        .. code-block:: python

           from flask import Flask, Response, jsonify
           from py_oidc_auth import FlaskOIDCAuth, IDToken

           app = Flask(__name__)

           auth = FlaskOIDCAuth(
               client_id="my-client",
               client_secret="secret",
               discovery_url="https://idp.example.org/realms/demo/.well-known/openid-configuration",
               scopes="myscope profile email",
               audience="my-aud",
               broker_mode=True,
               broker_store_url="postgresql+asyncpg://user:pw@db/myapp",
               broker_audience="myapp-api",
               trusted_issuers=["https://other-instance.example.org"],
           )

           # Get the blueprint and add custom endpoints
           auth_bp = auth.create_auth_blueprint(prefix="/api")

           @auth_bp.route("/auth/v2/auth-ports")
           def auth_ports() -> Response:
               return jsonify({"valid_ports": [8080, 8443]})

           app.register_blueprint(auth_bp)

           @app.get("/protected")
           @auth.required()
           def protected(token: IDToken) -> Response:
               return jsonify({"sub": token.sub})

    .. tab-item:: Quart
        :sync: quart

        .. code-block:: python

           from quart import Quart, Response, jsonify
           from py_oidc_auth import QuartOIDCAuth, IDToken

           app = Quart(__name__)

           auth = QuartOIDCAuth(
               client_id="my-client",
               client_secret="secret",
               discovery_url="https://idp.example.org/realms/demo/.well-known/openid-configuration",
               scopes="myscope profile email",
               audience="my-aud",
               broker_mode=True,
               broker_store_url="postgresql+asyncpg://user:pw@db/myapp",
               broker_audience="myapp-api",
               trusted_issuers=["https://other-instance.example.org"],
           )

           # Get the blueprint and add custom endpoints
           auth_bp = auth.create_auth_blueprint(prefix="/api")

           @auth_bp.route("/auth/v2/auth-ports")
           async def auth_ports() -> Response:
               return jsonify({"valid_ports": [8080, 8443]})

           app.register_blueprint(auth_bp)

           @app.get("/protected")
           @auth.required()
           async def protected(token: IDToken) -> Response:
               return jsonify({"sub": token.sub})

    .. tab-item:: Django
        :sync: django

        .. code-block:: python

           from django.http import HttpRequest, JsonResponse
           from django.urls import include, path
           from py_oidc_auth import DjangoOIDCAuth, IDToken

           auth = DjangoOIDCAuth(
               client_id="my-client",
               client_secret="secret",
               discovery_url="https://idp.example.org/realms/demo/.well-known/openid-configuration",
               scopes="myscope profile email",
               audience="my-aud",
               broker_mode=True,
               broker_store_url="postgresql+asyncpg://user:pw@db/myapp",
               broker_audience="myapp-api",
               trusted_issuers=["https://other-instance.example.org"],
           )

           # Custom endpoint alongside the standard OIDC routes
           async def auth_ports(request: HttpRequest) -> JsonResponse:
               return JsonResponse({"valid_ports": [8080, 8443]})

           @auth.required()
           async def protected_view(request: HttpRequest, token: IDToken) -> JsonResponse:
               return JsonResponse({"sub": token.sub})

           urlpatterns = [
               path("api/", include(auth.get_urlpatterns())),
               path("protected/", protected_view),
           ]

    .. tab-item:: Tornado
        :sync: tornado

        .. code-block:: python

           import json
           import tornado.web
           from py_oidc_auth import TornadoOIDCAuth, IDToken

           auth = TornadoOIDCAuth(
                client_id="my-client",
                client_secret="secret",
                discovery_url="https://idp.example.org/realms/demo/.well-known/openid-configuration",
                scopes="myscope profile email",
                audience="my-aud",
                broker_mode=True,
                broker_store_url="postgresql+asyncpg://user:pw@db/myapp",
                broker_audience="myapp-api",
                trusted_issuers=["https://other-instance.example.org"],
           )

           # Custom handler alongside the standard OIDC routes
           class AuthPortsHandler(tornado.web.RequestHandler):
               def get(self) -> None:
                   self.write(json.dumps({"valid_ports": [8080, 8443]}))

           class ProtectedHandler(tornado.web.RequestHandler):
               @auth.required()
               async def get(self, token: IDToken) -> None:
                   self.write(json.dumps({"sub": token.sub}))

           def make_app():
               return tornado.web.Application(
                   [
                       \*auth.get_auth_routes(prefix="/api"),
                       (r"/api/auth/v2/auth-ports", AuthPortsHandler),
                       (r"/protected", ProtectedHandler),
                   ]
               )

    .. tab-item:: Litestar
        :sync: litestar

        .. code-block:: python

           from typing import Dict, List
           from litestar import Litestar, get
           from litestar.di import NamedDependency
           from py_oidc_auth import LitestarOIDCAuth, IDToken

           auth = LitestarOIDCAuth(
                client_id="my-client",
                client_secret="secret",
                discovery_url="https://idp.example.org/realms/demo/.well-known/openid-configuration",
                scopes="myscope profile email",
                audience="my-aud",
                broker_mode=True,
                broker_store_url="postgresql+asyncpg://user:pw@db/myapp",
                broker_audience="myapp-api",
                trusted_issuers=["https://other-instance.example.org"],
           )

           @get("/auth/v2/auth-ports")
           async def auth_ports() -> Dict[str, List[int]]:
               return {"valid_ports": [8080, 8443]}

           @get("/protected", dependencies={"token": auth.required()})
           async def protected(token: NamedDependency[IDToken]) -> Dict[str, str]:
               return {"sub": token.sub}

           app = Litestar(
               route_handlers=[
                   auth.create_auth_router(prefix="/api"),
                   auth_ports,
                   protected,
               ]
           )

Scopes audience and claim constraints
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

All adapters support:

* ``scopes="a b c"`` to require scopes on a protected endpoint
* ``claims={...}`` to enforce simple claim constraints
* ``audience=my-aud`` to enforce intended audience check

A claim constraint maps a claim path to the values required there. The path
is followed exactly: ``{"resource_access.my-app.roles": ["admin"]}`` needs the
role ``admin`` on the client ``my-app``, and the same role on another client,
as a realm role or as a group does not count. By default every listed value
must be present (see ``claims_match`` below), and every key must match. The key ``roles`` is a shortcut for "this
role from any standard place in the token" (realm roles, every client's roles,
``groups`` and ``roles``), as is a plain string or list:
``claims=["admin"]``. Broker tokens carry the identity provider's
``realm_access``, ``resource_access`` and ``groups``, so the same paths work
in broker mode.

``claims_match`` decides how the values listed for one claim combine:
``"all"`` (the default) requires every one, ``"any"`` at least one. Different
claims must always all match. Set it for the application, for one
:class:`~py_oidc_auth.clients.IdentityProvider`, or for one route:

.. code-block:: python

    auth = OIDCAuth(..., claims={"groups": ["staff", "admins"]}, claims_match="any")

    # this route needs both roles, whatever the application's setting
    auth.required(claims={"roles": ["hpc", "gpu"]}, claims_match="all")

``required()`` and ``optional()`` take the same arguments in every adapter;
only how the token reaches the view differs:

.. tab-set::
    :sync-group: framework

    .. tab-item:: FastAPI
        :sync: fastapi

        .. code-block:: python

           @app.get("/admin")
           async def admin(
               token: IDToken = auth.required(scopes="admin", claims={"groups": ["admins"]}),
           ) -> Dict[str, str]:
               return {"sub": token.sub}

    .. tab-item:: Flask
        :sync: flask

        .. code-block:: python

           @app.get("/admin")
           @auth.required(scopes="admin", claims={"groups": ["admins"]})
           def admin(token: IDToken) -> Response:
               return jsonify({"sub": token.sub})

    .. tab-item:: Quart
        :sync: quart

        .. code-block:: python

           @app.get("/admin")
           @auth.required(scopes="admin", claims={"groups": ["admins"]})
           async def admin(token: IDToken) -> Response:
               return jsonify({"sub": token.sub})

    .. tab-item:: Django
        :sync: django

        .. code-block:: python

           @auth.required(scopes="admin", claims={"groups": ["admins"]})
           async def admin(request: HttpRequest, token: IDToken) -> JsonResponse:
               return JsonResponse({"sub": token.sub})

    .. tab-item:: Tornado
        :sync: tornado

        .. code-block:: python

           class AdminHandler(tornado.web.RequestHandler):
               @auth.required(scopes="admin", claims={"groups": ["admins"]})
               async def get(self, token: IDToken) -> None:
                   self.write({"sub": token.sub})

    .. tab-item:: Litestar
        :sync: litestar

        .. code-block:: python

           @get(
               "/admin",
               dependencies={
                   "token": auth.required(scopes="admin", claims={"groups": ["admins"]})
               },
           )
           async def admin(token: NamedDependency[IDToken]) -> Dict[str, str]:
               return {"sub": token.sub}

Scope checks work the same in broker mode: broker tokens carry the scope the
Identity Provider granted at login.  Broker tokens minted by older versions,
or by peers that do not add it, carry none, so they only pass routes that do
not require a scope.

Scopes clients ask for at login
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

``/login?scope=...`` lets a client ask for fewer scopes than configured.  It
may only *narrow* them: every requested scope must be one of ``scopes``,
``openid``, ``offline_access`` or ``allowed_scopes``; anything else is
refused with 400 (``invalid_scope``).  Without ``scope`` the configured scopes
apply.  To let clients ask for further scopes of their own choosing, list them
explicitly:

.. tab-set::
    :sync-group: framework

    .. tab-item:: FastAPI
        :sync: fastapi

        .. code-block:: python

           from py_oidc_auth import FastApiOIDCAuth

           auth = FastApiOIDCAuth(
               client_id="my-app",
               discovery_url="https://kc.example.org/realms/demo/.well-known/openid-configuration",
               scopes="openid profile email",
               allowed_scopes="data:read",
           )

    .. tab-item:: Flask
        :sync: flask

        .. code-block:: python

           from py_oidc_auth import FlaskOIDCAuth

           auth = FlaskOIDCAuth(
               client_id="my-app",
               discovery_url="https://kc.example.org/realms/demo/.well-known/openid-configuration",
               scopes="openid profile email",
               allowed_scopes="data:read",
           )

    .. tab-item:: Quart
        :sync: quart

        .. code-block:: python

           from py_oidc_auth import QuartOIDCAuth

           auth = QuartOIDCAuth(
               client_id="my-app",
               discovery_url="https://kc.example.org/realms/demo/.well-known/openid-configuration",
               scopes="openid profile email",
               allowed_scopes="data:read",
           )

    .. tab-item:: Django
        :sync: django

        .. code-block:: python

           from py_oidc_auth import DjangoOIDCAuth

           auth = DjangoOIDCAuth(
               client_id="my-app",
               discovery_url="https://kc.example.org/realms/demo/.well-known/openid-configuration",
               scopes="openid profile email",
               allowed_scopes="data:read",
           )

    .. tab-item:: Tornado
        :sync: tornado

        .. code-block:: python

           from py_oidc_auth import TornadoOIDCAuth

           auth = TornadoOIDCAuth(
               client_id="my-app",
               discovery_url="https://kc.example.org/realms/demo/.well-known/openid-configuration",
               scopes="openid profile email",
               allowed_scopes="data:read",
           )

    .. tab-item:: Litestar
        :sync: litestar

        .. code-block:: python

           from py_oidc_auth import LitestarOIDCAuth

           auth = LitestarOIDCAuth(
               client_id="my-app",
               discovery_url="https://kc.example.org/realms/demo/.well-known/openid-configuration",
               scopes="openid profile email",
               allowed_scopes="data:read",
           )

The Identity Provider still decides what it grants.  Keycloak always adds a
client's *default* client scopes, whatever the request says; ``scope`` can only
leave out *optional* ones.  Asking for ``openid`` alone therefore still yields
``profile`` and ``email`` if those are default scopes of the client.  Keep the
client's optional client scopes, above all those with audience mappers, to what
any user may ask for.


Token minting and federation
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

With ``broker_mode=True`` the application mints tokens of its own instead of
passing on the Identity Provider's.

Token minting also allows for token federation where multiple applications can
be configured to trust each other's tokens.

In broker mode the Identity Provider's tokens are stored securely on the
server side.  You can choose from MongoDB, SQLite, PostgreSQL or MySQL/MariaDB.
To configure the token storage either use a connection string or create a
:class:`py_oidc_auth.broker.store.BrokerStore` from your own database object
(the same in every adapter):

.. tab-set::
    :sync-group: framework

    .. tab-item:: FastAPI
        :sync: fastapi

        .. code-block:: python

           from pymongo import AsyncMongoClient

           from py_oidc_auth import MongoDBBrokerStore, FastApiOIDCAuth

           mongo_client = AsyncMongoClient("mongodb://myuser:mypass@host")
           auth = FastApiOIDCAuth(
               client_id="my-client",
               client_secret="secret",
               discovery_url="https://idp.example.org/realms/demo/.well-known/openid-configuration",
               broker_mode=True,
               broker_store_obj=MongoDBBrokerStore(db=mongo_client["my-app"]),
               broker_audience="myapp-api",
               trusted_issuers=["https://other-instance.example.org"],
           )

    .. tab-item:: Flask
        :sync: flask

        .. code-block:: python

           from pymongo import AsyncMongoClient

           from py_oidc_auth import MongoDBBrokerStore, FlaskOIDCAuth

           mongo_client = AsyncMongoClient("mongodb://myuser:mypass@host")
           auth = FlaskOIDCAuth(
               client_id="my-client",
               client_secret="secret",
               discovery_url="https://idp.example.org/realms/demo/.well-known/openid-configuration",
               broker_mode=True,
               broker_store_obj=MongoDBBrokerStore(db=mongo_client["my-app"]),
               broker_audience="myapp-api",
               trusted_issuers=["https://other-instance.example.org"],
           )

    .. tab-item:: Quart
        :sync: quart

        .. code-block:: python

           from pymongo import AsyncMongoClient

           from py_oidc_auth import MongoDBBrokerStore, QuartOIDCAuth

           mongo_client = AsyncMongoClient("mongodb://myuser:mypass@host")
           auth = QuartOIDCAuth(
               client_id="my-client",
               client_secret="secret",
               discovery_url="https://idp.example.org/realms/demo/.well-known/openid-configuration",
               broker_mode=True,
               broker_store_obj=MongoDBBrokerStore(db=mongo_client["my-app"]),
               broker_audience="myapp-api",
               trusted_issuers=["https://other-instance.example.org"],
           )

    .. tab-item:: Django
        :sync: django

        .. code-block:: python

           from pymongo import AsyncMongoClient

           from py_oidc_auth import MongoDBBrokerStore, DjangoOIDCAuth

           mongo_client = AsyncMongoClient("mongodb://myuser:mypass@host")
           auth = DjangoOIDCAuth(
               client_id="my-client",
               client_secret="secret",
               discovery_url="https://idp.example.org/realms/demo/.well-known/openid-configuration",
               broker_mode=True,
               broker_store_obj=MongoDBBrokerStore(db=mongo_client["my-app"]),
               broker_audience="myapp-api",
               trusted_issuers=["https://other-instance.example.org"],
           )

    .. tab-item:: Tornado
        :sync: tornado

        .. code-block:: python

           from pymongo import AsyncMongoClient

           from py_oidc_auth import MongoDBBrokerStore, TornadoOIDCAuth

           mongo_client = AsyncMongoClient("mongodb://myuser:mypass@host")
           auth = TornadoOIDCAuth(
               client_id="my-client",
               client_secret="secret",
               discovery_url="https://idp.example.org/realms/demo/.well-known/openid-configuration",
               broker_mode=True,
               broker_store_obj=MongoDBBrokerStore(db=mongo_client["my-app"]),
               broker_audience="myapp-api",
               trusted_issuers=["https://other-instance.example.org"],
           )

    .. tab-item:: Litestar
        :sync: litestar

        .. code-block:: python

           from pymongo import AsyncMongoClient

           from py_oidc_auth import MongoDBBrokerStore, LitestarOIDCAuth

           mongo_client = AsyncMongoClient("mongodb://myuser:mypass@host")
           auth = LitestarOIDCAuth(
               client_id="my-client",
               client_secret="secret",
               discovery_url="https://idp.example.org/realms/demo/.well-known/openid-configuration",
               broker_mode=True,
               broker_store_obj=MongoDBBrokerStore(db=mongo_client["my-app"]),
               broker_audience="myapp-api",
               trusted_issuers=["https://other-instance.example.org"],
           )


One client per host
^^^^^^^^^^^^^^^^^^^

An application that serves several sites (one per project, say) can use a
separate OIDC client for each: the Identity Provider checks redirect URIs per
client, and its admins may want one client per site.  Pass a
``client_resolver``; it is called with the host name of each login, token,
device, callback and logout request and returns that host's
:class:`py_oidc_auth.ClientSettings <py_oidc_auth.clients.ClientSettings>`, or ``None`` for the default client:

.. tab-set::
    :sync-group: framework

    .. tab-item:: FastAPI
        :sync: fastapi

        .. code-block:: python

           from py_oidc_auth import ClientSettings, FastApiOIDCAuth

           clients = {
               "xces.example.org": ClientSettings("xces", client_secret="..."),
               "nukleus.example.org": ClientSettings("nukleus", client_secret="..."),
           }
           auth = FastApiOIDCAuth(
               client_id="default",
               discovery_url="https://kc.example.org/realms/demo/.well-known/openid-configuration",
               broker_mode=True,
               broker_audience="myapp-api",
               client_resolver=clients.get,
           )

    .. tab-item:: Flask
        :sync: flask

        .. code-block:: python

           from py_oidc_auth import ClientSettings, FlaskOIDCAuth

           clients = {
               "xces.example.org": ClientSettings("xces", client_secret="..."),
               "nukleus.example.org": ClientSettings("nukleus", client_secret="..."),
           }
           auth = FlaskOIDCAuth(
               client_id="default",
               discovery_url="https://kc.example.org/realms/demo/.well-known/openid-configuration",
               broker_mode=True,
               broker_audience="myapp-api",
               client_resolver=clients.get,
           )

    .. tab-item:: Quart
        :sync: quart

        .. code-block:: python

           from py_oidc_auth import ClientSettings, QuartOIDCAuth

           clients = {
               "xces.example.org": ClientSettings("xces", client_secret="..."),
               "nukleus.example.org": ClientSettings("nukleus", client_secret="..."),
           }
           auth = QuartOIDCAuth(
               client_id="default",
               discovery_url="https://kc.example.org/realms/demo/.well-known/openid-configuration",
               broker_mode=True,
               broker_audience="myapp-api",
               client_resolver=clients.get,
           )

    .. tab-item:: Django
        :sync: django

        .. code-block:: python

           from py_oidc_auth import ClientSettings, DjangoOIDCAuth

           clients = {
               "xces.example.org": ClientSettings("xces", client_secret="..."),
               "nukleus.example.org": ClientSettings("nukleus", client_secret="..."),
           }
           auth = DjangoOIDCAuth(
               client_id="default",
               discovery_url="https://kc.example.org/realms/demo/.well-known/openid-configuration",
               broker_mode=True,
               broker_audience="myapp-api",
               client_resolver=clients.get,
           )

    .. tab-item:: Tornado
        :sync: tornado

        .. code-block:: python

           from py_oidc_auth import ClientSettings, TornadoOIDCAuth

           clients = {
               "xces.example.org": ClientSettings("xces", client_secret="..."),
               "nukleus.example.org": ClientSettings("nukleus", client_secret="..."),
           }
           auth = TornadoOIDCAuth(
               client_id="default",
               discovery_url="https://kc.example.org/realms/demo/.well-known/openid-configuration",
               broker_mode=True,
               broker_audience="myapp-api",
               client_resolver=clients.get,
           )

    .. tab-item:: Litestar
        :sync: litestar

        .. code-block:: python

           from py_oidc_auth import ClientSettings, LitestarOIDCAuth

           clients = {
               "xces.example.org": ClientSettings("xces", client_secret="..."),
               "nukleus.example.org": ClientSettings("nukleus", client_secret="..."),
           }
           auth = LitestarOIDCAuth(
               client_id="default",
               discovery_url="https://kc.example.org/realms/demo/.well-known/openid-configuration",
               broker_mode=True,
               broker_audience="myapp-api",
               client_resolver=clients.get,
           )

All clients share the token broker, so every broker token verifies on every
host.  A resolver needs ``broker_mode=True``.  A session is refreshed through
the client that created it, so refresh it on the host it was created on.  The
reverse proxy in front of the application must pass the original ``Host``
header on.

A client may belong to another Identity Provider than the default one (another
Keycloak, an Entra ID tenant): give it a
:class:`py_oidc_auth.IdentityProvider <py_oidc_auth.clients.IdentityProvider>`, and logins on its host go there.
Sessions remember that provider and are refreshed there:

.. code-block:: python

    from py_oidc_auth import ClientSettings, IdentityProvider

    partner = IdentityProvider(
        "https://login.partner.org/realms/main/.well-known/openid-configuration"
    )
    clients = {
        "partner.example.org": ClientSettings("myapp", provider=partner),
    }


Several Identity Providers for one service
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

A service that only checks tokens (a resource server) can trust several
Identity Providers: pass them as ``providers``, which every adapter takes
(the core :class:`py_oidc_auth.OIDCAuth <py_oidc_auth.auth_base.OIDCAuth>` argument).  Each token is checked
against the provider its ``iss`` claim names, with that provider's keys,
``audience``, ``claims`` and ``allowed_clients`` (the ``azp`` claim); tokens of
any other issuer are refused with 401.  ``required()`` and ``optional()`` work
as usual, and such a service needs neither ``client_id`` nor
``discovery_url``.

.. _token-exchange:

Tokens for another service (token exchange)
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

There are two kinds of RFC 8693 token exchange, both available in every
adapter as ``await auth.<method>(...)``:

* **For a logged-in user** (the application calls another service):
  :meth:`py_oidc_auth.OIDCAuth.exchange_token <py_oidc_auth.auth_base.OIDCAuth.exchange_token>` takes the user's broker token
  and needs ``broker_mode=True``.  The session's refresh token gets a fresh
  access token, which the provider exchanges for one with the other service
  as audience.  Pass the request's host, so the session's own client
  exchanges.

  With Keycloak (26.2 or later) the host's client must be confidential with
  "Standard token exchange" on, and the audience must come from one of its
  client scopes (an audience mapper); ask for an optional scope with
  ``scope``.

* **The provider token itself, for a logged-in user**:
  :meth:`py_oidc_auth.OIDCAuth.idp_token <py_oidc_auth.auth_base.OIDCAuth.idp_token>` takes the user's broker token and
  returns a fresh access token of the identity provider, for the host's
  client (broker mode).  For a service that does the exchange itself, with
  :meth:`~py_oidc_auth.auth_base.OIDCAuth.exchange_subject_token`: the
  application sends it that token, which must carry the service's client in
  its audience (an audience mapper on the application's client).

* **For a token a caller sends** (the application is the other service):
  :meth:`py_oidc_auth.OIDCAuth.exchange_subject_token <py_oidc_auth.auth_base.OIDCAuth.exchange_subject_token>` exchanges the user's
  token at the provider that issued it, with the application's own client
  there: ``client_id`` and ``client_secret`` of its
  :class:`py_oidc_auth.IdentityProvider <py_oidc_auth.clients.IdentityProvider>` (or the constructor's, for the
  default provider).  No broker is needed.  The provider then sets the
  claims through the application's client, not the caller's.

  The subject token is checked before the provider is asked (signature,
  issuer, expiry, audience, allowed clients), but not for ``claims``: the
  exchanged token carries those.  Check that one with
  :meth:`py_oidc_auth.OIDCAuth.verify_token <py_oidc_auth.auth_base.OIDCAuth.verify_token>`, with ``check_client=False``,
  since its client is the application itself.  For the same reason the
  exchanging route takes the ``Authorization`` header itself rather than
  ``required()``, which would refuse a subject token without those claims.
  Both methods raise :class:`py_oidc_auth.exceptions.InvalidRequest`, which
  carries the HTTP status to answer with.

  With Keycloak (26.2 or later):

  * the caller's tokens must name the application in ``aud`` (an audience
    mapper on the caller's client);
  * the application's client must be confidential with "Standard token
    exchange" on;
  * the exchanged token must carry the provider's ``audience`` too: an
    audience mapper on the application's own client, or ask with
    ``audience``.

An application that lets its logged-in users list their jobs at the HPC
gateway:

.. tab-set::
    :sync-group: framework

    .. tab-item:: FastAPI
        :sync: fastapi

        .. literalinclude:: examples/calling_service/fastapi_app.py
           :language: python

    .. tab-item:: Flask
        :sync: flask

        Flask views are synchronous: run the async calls with
        ``asyncio.run``.

        .. literalinclude:: examples/calling_service/flask_app.py
           :language: python

    .. tab-item:: Quart
        :sync: quart

        .. literalinclude:: examples/calling_service/quart_app.py
           :language: python

    .. tab-item:: Django
        :sync: django

        .. literalinclude:: examples/calling_service/django_app.py
           :language: python

    .. tab-item:: Tornado
        :sync: tornado

        .. literalinclude:: examples/calling_service/tornado_app.py
           :language: python

    .. tab-item:: Litestar
        :sync: litestar

        .. literalinclude:: examples/calling_service/litestar_app.py
           :language: python

The HPC gateway itself, which trusts two Keycloaks, checks tokens on
``/jobs`` and exchanges the tokens a caller (``freva``) sends on ``/tokens``:

.. tab-set::
    :sync-group: framework

    .. tab-item:: FastAPI
        :sync: fastapi

        .. literalinclude:: examples/resource_server/fastapi_app.py
           :language: python

    .. tab-item:: Flask
        :sync: flask

        Flask views are synchronous: run the async calls with
        ``asyncio.run``.

        .. literalinclude:: examples/resource_server/flask_app.py
           :language: python

    .. tab-item:: Quart
        :sync: quart

        .. literalinclude:: examples/resource_server/quart_app.py
           :language: python

    .. tab-item:: Django
        :sync: django

        .. literalinclude:: examples/resource_server/django_app.py
           :language: python

    .. tab-item:: Tornado
        :sync: tornado

        .. literalinclude:: examples/resource_server/tornado_app.py
           :language: python

    .. tab-item:: Litestar
        :sync: litestar

        .. literalinclude:: examples/resource_server/litestar_app.py
           :language: python


Documentation
~~~~~~~~~~~~~

.. toctree::
   :maxdepth: 1
   :caption: Contents

   examples/index
   api/index
   whatsnew
   code-of-conduct

.. seealso::

   `py-oidc-auth-client (client library) <https://pypi.org/project/py-oidc-auth-client/>`_
