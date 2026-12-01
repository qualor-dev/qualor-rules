import re
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware as FastAPICORSMiddleware
from flask import Flask
from flask_cors import CORS, cross_origin
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.cors import CORSMiddleware as StarletteCORSMiddleware

FRONTEND_URL = "https://app.example.com"


# Flask-CORS: supports_credentials=True with default (wildcard) or explicit wildcard origins.
def flask_cors_unsafe():
    app1 = Flask(__name__)
    # Default origins="*" with send_wildcard=False reflects any Origin header.
    # ruleid: python.cors-credentials
    CORS(app1, supports_credentials=True)

    app1b = Flask(__name__)
    # Keyword app= form.
    # ruleid: python.cors-credentials
    CORS(app=app1b, supports_credentials=True)

    # Application-factory form without app.
    # ruleid: python.cors-credentials
    factory_cors = CORS(supports_credentials=True)

    app2 = Flask(__name__)
    # ruleid: python.cors-credentials
    CORS(app2, origins="*", supports_credentials=True)

    app2b = Flask(__name__)
    # ruleid: python.cors-credentials
    CORS(app2b, supports_credentials=True, origins="*")

    app3 = Flask(__name__)
    # ruleid: python.cors-credentials
    CORS(app3, origins=["https://app.example.com", "*"], supports_credentials=True)

    app3b = Flask(__name__)
    # ruleid: python.cors-credentials
    CORS(app3b, origins=[FRONTEND_URL, "*"], supports_credentials=True)

    app4 = Flask(__name__)
    # ruleid: python.cors-credentials
    CORS(app4, origins=r".*", supports_credentials=True)

    app5 = Flask(__name__)
    # ruleid: python.cors-credentials
    CORS(app5, origins=re.compile(r"^https?://.*$"), supports_credentials=True)

    app5b = Flask(__name__)
    wild_origin = "*"
    # ruleid: python.cors-credentials
    CORS(app5b, origins=wild_origin, supports_credentials=True)

    app5c = Flask(__name__)
    wild_origin_list = ["*"]
    # ruleid: python.cors-credentials
    CORS(app5c, origins=wild_origin_list, supports_credentials=True)

    app5d = Flask(__name__)
    wild_origin_tuple = ("*",)
    # ruleid: python.cors-credentials
    CORS(app5d, origins=wild_origin_tuple, supports_credentials=True)

    app6 = Flask(__name__)
    # String or list resources= without origins= still uses default origins="*".
    # ruleid: python.cors-credentials
    CORS(app6, resources=r"/api/*", supports_credentials=True)

    app6b = Flask(__name__)
    # ruleid: python.cors-credentials
    CORS(app6b, resources=[r"/api/*"], supports_credentials=True)

    app7 = Flask(__name__)
    # ruleid: python.cors-credentials
    CORS(app7, resources={r"/api/*": {"origins": "*"}}, supports_credentials=True)

    app7b = Flask(__name__)
    # Resource dict omitting "origins" inherits default "*".
    # ruleid: python.cors-credentials
    CORS(app7b, resources={r"/api/*": {"methods": ["GET", "POST"]}}, supports_credentials=True)

    app8 = Flask(__name__)
    # ruleid: python.cors-credentials
    CORS(app8, resources={r"/api/*": {"supports_credentials": True}})

    app9 = Flask(__name__)
    # ruleid: python.cors-credentials
    CORS(app9, resources={r"/api/*": {"origins": ["*"], "supports_credentials": True}})

    app10 = Flask(__name__)
    cors = CORS()
    # ruleid: python.cors-credentials
    cors.init_app(app10, supports_credentials=True)

    app11 = Flask(__name__)
    # ruleid: python.cors-credentials
    cors.init_app(app11, origins="*", supports_credentials=True)

    app11b = Flask(__name__)
    # ruleid: python.cors-credentials
    cors.init_app(app11b, origins=wild_origin, supports_credentials=True)

    app11c = Flask(__name__)
    # ruleid: python.cors-credentials
    cors.init_app(app11c, origins=wild_origin_list, supports_credentials=True)

    app11d = Flask(__name__)
    # ruleid: python.cors-credentials
    cors.init_app(app11d, origins=wild_origin_tuple, supports_credentials=True)

    app12 = Flask(__name__)
    app12.config["CORS_ORIGINS"] = "*"
    # ruleid: python.cors-credentials
    CORS(app12, supports_credentials=True)

    app13 = Flask(__name__)
    app13.config["CORS_ORIGINS"] = "*"
    # ruleid: python.cors-credentials
    cors.init_app(app13, supports_credentials=True)

    return (
        app1, app1b, factory_cors, app2, app2b, app3, app3b, app4, app5,
        app5b, app5c, app5d, app6, app6b, app7, app7b, app8, app9, app10,
        app11, app11b, app12, app13,
    )


# Flask-CORS: @cross_origin with supports_credentials=True and default or wildcard origins.
flask_app = Flask(__name__)


@flask_app.route("/profile")
# ruleid: python.cors-credentials
@cross_origin(supports_credentials=True)
def profile():
    return "profile"


@flask_app.route("/account")
# ruleid: python.cors-credentials
@cross_origin(origins="*", supports_credentials=True)
def account():
    return "account"


@flask_app.route("/settings")
# ruleid: python.cors-credentials
@cross_origin(origins=["*"], supports_credentials=True)
def settings():
    return "settings"


def flask_cross_origin_var():
    wild = "*"

    @flask_app.route("/var")
    # ruleid: python.cors-credentials
    @cross_origin(origins=wild, supports_credentials=True)
    def var_route():
        return "var"

    return var_route


# Flask-CORS: app.config["CORS_SUPPORTS_CREDENTIALS"] = True with default or wildcard origins.
def flask_cors_config_unsafe():
    app_default = Flask(__name__)
    # ruleid: python.cors-credentials
    app_default.config["CORS_SUPPORTS_CREDENTIALS"] = True

    app_star = Flask(__name__)
    app_star.config["CORS_ORIGINS"] = "*"
    # ruleid: python.cors-credentials
    app_star.config["CORS_SUPPORTS_CREDENTIALS"] = True

    app_star_after = Flask(__name__)
    # ruleid: python.cors-credentials
    app_star_after.config["CORS_SUPPORTS_CREDENTIALS"] = True
    app_star_after.config["CORS_ORIGINS"] = ["*"]

    app_star_cors = Flask(__name__)
    # ruleid: python.cors-credentials
    app_star_cors.config["CORS_SUPPORTS_CREDENTIALS"] = True
    CORS(app_star_cors, origins="*")

    app_star_init = Flask(__name__)
    cors_star_init = CORS()
    # ruleid: python.cors-credentials
    app_star_init.config["CORS_SUPPORTS_CREDENTIALS"] = True
    cors_star_init.init_app(app_star_init, origins="*")

    return app_default, app_star, app_star_after, app_star_cors, app_star_init


# django-cors-headers: CORS_ALLOW_ALL_ORIGINS / CORS_ORIGIN_ALLOW_ALL with CORS_ALLOW_CREDENTIALS.
class DjangoAllowAllFirst:
    CORS_ALLOW_ALL_ORIGINS = True
    # ruleid: python.cors-credentials
    CORS_ALLOW_CREDENTIALS = True


class DjangoAllowAllAfter:
    # ruleid: python.cors-credentials
    CORS_ALLOW_CREDENTIALS = True
    CORS_ALLOW_ALL_ORIGINS = True


class DjangoLegacyAllowAllFirst:
    CORS_ORIGIN_ALLOW_ALL = True
    # ruleid: python.cors-credentials
    CORS_ALLOW_CREDENTIALS = True


class DjangoLegacyAllowAllAfter:
    # ruleid: python.cors-credentials
    CORS_ALLOW_CREDENTIALS = True
    CORS_ORIGIN_ALLOW_ALL = True


# Starlette and FastAPI CORSMiddleware: allow_credentials=True with "*" or match-all regex.
def starlette_fastapi_unsafe():
    fapi1 = FastAPI()
    # ruleid: python.cors-credentials
    fapi1.add_middleware(FastAPICORSMiddleware, allow_origins=["*"], allow_credentials=True)

    fapi2 = FastAPI()
    # ruleid: python.cors-credentials
    fapi2.add_middleware(FastAPICORSMiddleware, allow_origins=["https://app.example.com", "*"], allow_credentials=True)

    fapi2b = FastAPI()
    # ruleid: python.cors-credentials
    fapi2b.add_middleware(
        FastAPICORSMiddleware,
        allow_origins=[
            FRONTEND_URL,  # primary web app
            "*",
        ],
        allow_credentials=True,
    )

    fapi3 = FastAPI()
    # ruleid: python.cors-credentials
    fapi3.add_middleware(FastAPICORSMiddleware, allow_origin_regex=".*", allow_credentials=True)

    fapi4 = FastAPI()
    # ruleid: python.cors-credentials
    fapi4.add_middleware(FastAPICORSMiddleware, allow_origin_regex=r"^.*$", allow_credentials=True)

    fapi5 = FastAPI()
    # ruleid: python.cors-credentials
    fapi5.add_middleware(FastAPICORSMiddleware, allow_origin_regex=r"https?://.*", allow_credentials=True)

    fapi6 = FastAPI()
    wild_origins = ["*"]
    # ruleid: python.cors-credentials
    fapi6.add_middleware(FastAPICORSMiddleware, allow_origins=wild_origins, allow_credentials=True)

    fapi6b = FastAPI()
    wild_tuple = ("*",)
    # ruleid: python.cors-credentials
    fapi6b.add_middleware(FastAPICORSMiddleware, allow_origins=wild_tuple, allow_credentials=True)

    fapi7 = FastAPI()
    wild_regex = r"^https?://.*$"
    # ruleid: python.cors-credentials
    fapi7.add_middleware(FastAPICORSMiddleware, allow_origin_regex=wild_regex, allow_credentials=True)

    s1 = Starlette()
    # ruleid: python.cors-credentials
    s1.add_middleware(StarletteCORSMiddleware, allow_origins=("*",), allow_credentials=True)

    s1b = Starlette()
    starlette_wild = ["*"]
    # ruleid: python.cors-credentials
    s1b.add_middleware(StarletteCORSMiddleware, allow_origins=starlette_wild, allow_credentials=True)

    s2 = Starlette()
    # ruleid: python.cors-credentials
    s2.add_middleware(StarletteCORSMiddleware, allow_origin_regex=r"https://.*", allow_credentials=True)

    s2b = Starlette()
    starlette_re = r".*"
    # ruleid: python.cors-credentials
    s2b.add_middleware(StarletteCORSMiddleware, allow_origin_regex=starlette_re, allow_credentials=True)

    s3 = Starlette(
        middleware=[
            # ruleid: python.cors-credentials
            Middleware(StarletteCORSMiddleware, allow_origins=["*"], allow_credentials=True),
            # ruleid: python.cors-credentials
            Middleware(StarletteCORSMiddleware, allow_origin_regex=".*", allow_credentials=True),
            # ruleid: python.cors-credentials
            Middleware(StarletteCORSMiddleware, allow_origins=wild_origins, allow_credentials=True),
            # ruleid: python.cors-credentials
            Middleware(StarletteCORSMiddleware, allow_origin_regex=wild_regex, allow_credentials=True),
        ]
    )

    s4 = Starlette(
        middleware=[
            # ruleid: python.cors-credentials
            Middleware(FastAPICORSMiddleware, allow_origins=["*"], allow_credentials=True),
            # ruleid: python.cors-credentials
            Middleware(FastAPICORSMiddleware, allow_origin_regex=".*", allow_credentials=True),
            # ruleid: python.cors-credentials
            Middleware(FastAPICORSMiddleware, allow_origins=wild_tuple, allow_credentials=True),
            # ruleid: python.cors-credentials
            Middleware(FastAPICORSMiddleware, allow_origin_regex=starlette_re, allow_credentials=True),
        ]
    )

    # Direct ASGI wrapping (inline and local variables).
    # ruleid: python.cors-credentials
    wrapped1 = StarletteCORSMiddleware(s1, allow_origins=["*"], allow_credentials=True)
    # ruleid: python.cors-credentials
    wrapped1b = StarletteCORSMiddleware(s1, allow_origin_regex=r"^.*$", allow_credentials=True)
    # ruleid: python.cors-credentials
    wrapped1c = StarletteCORSMiddleware(s1, allow_origins=wild_origins, allow_credentials=True)
    # ruleid: python.cors-credentials
    wrapped1d = StarletteCORSMiddleware(s1, allow_origin_regex=wild_regex, allow_credentials=True)
    # ruleid: python.cors-credentials
    wrapped2 = FastAPICORSMiddleware(fapi1, allow_origins=["*"], allow_credentials=True)
    # ruleid: python.cors-credentials
    wrapped2b = FastAPICORSMiddleware(fapi1, allow_origin_regex=r"^.*$", allow_credentials=True)
    # ruleid: python.cors-credentials
    wrapped2c = FastAPICORSMiddleware(fapi1, allow_origins=wild_tuple, allow_credentials=True)
    # ruleid: python.cors-credentials
    wrapped2d = FastAPICORSMiddleware(fapi1, allow_origin_regex=starlette_re, allow_credentials=True)

    return (
        fapi1, fapi2, fapi2b, fapi3, fapi4, fapi5, fapi6, fapi6b, fapi7,
        s1, s1b, s2, s2b, s3, s4,
        wrapped1, wrapped1b, wrapped1c, wrapped1d,
        wrapped2, wrapped2b, wrapped2c, wrapped2d,
    )


# Safe: explicit allow-listed origins with credentials, or wildcard without credentials.
def flask_cors_safe(allowed_origins, custom_resources):
    app1 = Flask(__name__)
    # ok: python.cors-credentials
    CORS(app1)

    app2 = Flask(__name__)
    # ok: python.cors-credentials
    CORS(app2, origins="*")

    app3 = Flask(__name__)
    # ok: python.cors-credentials
    CORS(app3, origins="*", supports_credentials=False)

    app4 = Flask(__name__)
    # ok: python.cors-credentials
    CORS(app4, origins="https://app.example.com", supports_credentials=True)

    # Factory form with explicit origins or resources.
    # ok: python.cors-credentials
    CORS(origins="https://app.example.com", supports_credentials=True)
    # ok: python.cors-credentials
    CORS(resources=custom_resources, supports_credentials=True)

    app5 = Flask(__name__)
    # ok: python.cors-credentials
    CORS(app5, origins=["https://app.example.com", "https://admin.example.com"], supports_credentials=True)

    app6 = Flask(__name__)
    # ok: python.cors-credentials
    CORS(app6, origins=allowed_origins, supports_credentials=True)

    app7 = Flask(__name__)
    # ok: python.cors-credentials
    CORS(app7, resources={r"/api/*": {"origins": "https://app.example.com"}}, supports_credentials=True)

    app7b = Flask(__name__)
    # Per-resource supports_credentials=False overrides top-level supports_credentials=True.
    # ok: python.cors-credentials
    CORS(app7b, resources={r"/public/*": {"origins": "*", "supports_credentials": False}}, supports_credentials=True)

    app7c = Flask(__name__)
    # ok: python.cors-credentials
    CORS(app7c, resources={r"/public/*": {"methods": ["GET"], "supports_credentials": False}}, supports_credentials=True)

    app8 = Flask(__name__)
    # ok: python.cors-credentials
    CORS(app8, resources={r"/api/*": {"origins": ["https://app.example.com"], "supports_credentials": True}})

    app9 = Flask(__name__)
    # ok: python.cors-credentials
    CORS(app9, resources=custom_resources, supports_credentials=True)

    app10 = Flask(__name__)
    app10.config["CORS_ORIGINS"] = ["https://app.example.com"]
    # ok: python.cors-credentials
    CORS(app10, supports_credentials=True)

    app10b = Flask(__name__)
    app10b.config["CORS_ORIGINS"] = ["https://app.example.com"]
    # ok: python.cors-credentials
    CORS(app=app10b, supports_credentials=True)

    app11 = Flask(__name__)
    app11.config["CORS_ORIGINS"] = ["https://app.example.com"]
    # ok: python.cors-credentials
    app11.config["CORS_SUPPORTS_CREDENTIALS"] = True

    app12 = Flask(__name__)
    # ok: python.cors-credentials
    app12.config["CORS_SUPPORTS_CREDENTIALS"] = True
    app12.config["CORS_ORIGINS"] = "https://app.example.com"

    app12b = Flask(__name__)
    app12b.config["CORS_RESOURCES"] = {r"/api/*": {"origins": "https://app.example.com"}}
    # ok: python.cors-credentials
    app12b.config["CORS_SUPPORTS_CREDENTIALS"] = True

    app12c = Flask(__name__)
    # ok: python.cors-credentials
    app12c.config["CORS_SUPPORTS_CREDENTIALS"] = True
    app12c.config["CORS_RESOURCES"] = {r"/api/*": {"origins": "https://app.example.com"}}

    app12d = Flask(__name__)
    # ok: python.cors-credentials
    app12d.config["CORS_SUPPORTS_CREDENTIALS"] = True
    CORS(app12d, origins=["https://app.example.com"])

    app12e = Flask(__name__)
    cors_cfg = CORS()
    # ok: python.cors-credentials
    app12e.config["CORS_SUPPORTS_CREDENTIALS"] = True
    cors_cfg.init_app(app12e, origins=["https://app.example.com"])

    app13 = Flask(__name__)
    # ok: python.cors-credentials
    app13.config["CORS_SUPPORTS_CREDENTIALS"] = False

    app14 = Flask(__name__)
    cors = CORS()
    # ok: python.cors-credentials
    cors.init_app(app14, origins=["https://app.example.com"], supports_credentials=True)
    # ok: python.cors-credentials
    cors.init_app(app14, resources=custom_resources, supports_credentials=True)

    app14b = Flask(__name__)
    app14b.config["CORS_ORIGINS"] = ["https://app.example.com"]
    # ok: python.cors-credentials
    cors.init_app(app14b, supports_credentials=True)

    app14c = Flask(__name__)
    app14c.config["CORS_RESOURCES"] = {r"/api/*": {"origins": "https://app.example.com"}}
    # ok: python.cors-credentials
    cors.init_app(app14c, supports_credentials=True)

    app15 = Flask(__name__)
    app15.config["CORS_RESOURCES"] = {r"/api/*": {"origins": "https://app.example.com"}}
    # ok: python.cors-credentials
    CORS(app15, supports_credentials=True)

    app16 = Flask(__name__)
    # ok: python.cors-credentials
    CORS(app16, origins="https://app.example.com", resources={r"/api/*": {"supports_credentials": True}})

    app16b = Flask(__name__)
    # ok: python.cors-credentials
    CORS(app16b, origins="https://app.example.com", resources={r"/api/*": {"methods": ["GET"]}}, supports_credentials=True)

    app17 = Flask(__name__)
    # ok: python.cors-credentials
    CORS(app17, resources=r"/api/*", origins="https://app.example.com", supports_credentials=True)

    app18 = Flask(__name__)
    # ok: python.cors-credentials
    CORS(app18, resources=[r"/api/*"], origins="https://app.example.com", supports_credentials=True)

    return (
        app1, app2, app3, app4, app5, app6, app7, app7b, app7c, app8, app9,
        app10, app10b, app11, app12, app12b, app12c, app12d, app12e, app13,
        app14, app14b, app14c, app15, app16, app17, app18,
    )


@flask_app.route("/public")
# ok: python.cors-credentials
@cross_origin()
def public_endpoint():
    return "public"


@flask_app.route("/public-star")
# ok: python.cors-credentials
@cross_origin(origins="*")
def public_star():
    return "public"


@flask_app.route("/restricted")
# ok: python.cors-credentials
@cross_origin(origins="https://app.example.com", supports_credentials=True)
def restricted():
    return "restricted"


class DjangoSafeExplicitOrigins:
    CORS_ALLOW_ALL_ORIGINS = False
    CORS_ALLOWED_ORIGINS = ["https://app.example.com"]
    # ok: python.cors-credentials
    CORS_ALLOW_CREDENTIALS = True


class DjangoSafeWildcardNoCredentials:
    # ok: python.cors-credentials
    CORS_ALLOW_ALL_ORIGINS = True
    CORS_ALLOW_CREDENTIALS = False


class DjangoSafeWildcardDefaultCredentials:
    # ok: python.cors-credentials
    CORS_ALLOW_ALL_ORIGINS = True


def starlette_fastapi_safe(origins_from_env):
    fapi1 = FastAPI()
    # ok: python.cors-credentials
    fapi1.add_middleware(FastAPICORSMiddleware, allow_origins=["*"])

    fapi2 = FastAPI()
    # ok: python.cors-credentials
    fapi2.add_middleware(FastAPICORSMiddleware, allow_origins=["*"], allow_credentials=False)

    fapi3 = FastAPI()
    # Starlette defaults allow_origins=() when omitted.
    # ok: python.cors-credentials
    fapi3.add_middleware(FastAPICORSMiddleware, allow_credentials=True)

    fapi4 = FastAPI()
    # ok: python.cors-credentials
    fapi4.add_middleware(FastAPICORSMiddleware, allow_origins=["https://app.example.com"], allow_credentials=True)

    fapi5 = FastAPI()
    # ok: python.cors-credentials
    fapi5.add_middleware(FastAPICORSMiddleware, allow_origin_regex=r"https://.*\.example\.com", allow_credentials=True)

    fapi6 = FastAPI()
    # ok: python.cors-credentials
    fapi6.add_middleware(FastAPICORSMiddleware, allow_origins=origins_from_env, allow_credentials=True)

    s1 = Starlette(
        middleware=[
            # ok: python.cors-credentials
            Middleware(StarletteCORSMiddleware, allow_origins=["https://app.example.com"], allow_credentials=True),
        ]
    )
    return fapi1, fapi2, fapi3, fapi4, fapi5, fapi6, s1


# Safe: look-alike classes with similar names outside these frameworks.
class CustomMiddleware:
    pass


class CustomExtension:
    def init_app(self, app, origins=None, supports_credentials=False):
        return app


def safe_lookalikes():
    fapi = FastAPI()
    # ok: python.cors-credentials
    fapi.add_middleware(CustomMiddleware, allow_origins=["*"], allow_credentials=True)
    app = Flask(__name__)
    ext = CustomExtension()
    # ok: python.cors-credentials
    ext.init_app(app, supports_credentials=True)
    # ok: python.cors-credentials
    ext.init_app(app, origins="*", supports_credentials=True)
    wild_local = "*"
    # ok: python.cors-credentials
    ext.init_app(app, origins=wild_local, supports_credentials=True)
    return fapi, app


# Known limits: options unpacked from a dict or loaded from another module are not read.
def limits():
    fapi = FastAPI()
    opts = {"allow_origins": ["*"], "allow_credentials": True}
    # todoruleid: python.cors-credentials
    fapi.add_middleware(FastAPICORSMiddleware, **opts)

    app = Flask(__name__)
    cors_opts = {"supports_credentials": True}
    # todoruleid: python.cors-credentials
    CORS(app, **cors_opts)
    return fapi, app
