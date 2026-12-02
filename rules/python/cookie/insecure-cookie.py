from datetime import datetime, timedelta, timezone
from http.cookiejar import Cookie, CookieJar
from django.conf import settings as django_settings
from django.http import HttpResponse
from fastapi import FastAPI, Response as FastAPIResponse
from flask import Flask, make_response
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.sessions import SessionMiddleware


# --- Flask / Django / FastAPI / Starlette set_cookie: unsafe forms ---


def flask_set_cookie_unsafe(cookie_name, cookie_val):
    resp = make_response("ok")
    # Missing both secure and httponly (literal and variable key).
    # ruleid: python.insecure-cookie
    resp.set_cookie("session_id", "abc123")
    # ruleid: python.insecure-cookie
    resp.set_cookie(cookie_name, cookie_val)
    # Missing httponly.
    # ruleid: python.insecure-cookie
    resp.set_cookie("session_id", "abc123", secure=True)
    # Missing secure.
    # ruleid: python.insecure-cookie
    resp.set_cookie("session_id", "abc123", httponly=True)
    # Explicit secure=False / secure=None / httponly=False / httponly=None.
    # ruleid: python.insecure-cookie
    resp.set_cookie("session_id", "abc123", secure=False, httponly=True)
    # ruleid: python.insecure-cookie
    resp.set_cookie("session_id", "abc123", secure=None, httponly=True)
    # ruleid: python.insecure-cookie
    resp.set_cookie("session_id", "abc123", secure=True, httponly=False)
    # ruleid: python.insecure-cookie
    resp.set_cookie("session_id", "abc123", secure=True, httponly=None)
    # Explicit both False.
    # ruleid: python.insecure-cookie
    resp.set_cookie("session_id", "abc123", secure=False, httponly=False)
    # Positional 7th (secure) or 8th (httponly) set to False or None.
    # ruleid: python.insecure-cookie
    resp.set_cookie("session_id", "abc123", 3600, None, "/", None, False, True)
    # ruleid: python.insecure-cookie
    resp.set_cookie("session_id", "abc123", 3600, None, "/", None, None, True)
    # ruleid: python.insecure-cookie
    resp.set_cookie("session_id", "abc123", 3600, None, "/", None, True, False)
    # ruleid: python.insecure-cookie
    resp.set_cookie("session_id", "abc123", 3600, None, "/", None, True, None)
    # Keyword key= form missing flags.
    # ruleid: python.insecure-cookie
    resp.set_cookie(key="token", value="xyz")
    # Single string literal key (value defaults to "").
    # ruleid: python.insecure-cookie
    resp.set_cookie("theme")
    # Explicit False alongside **kwargs is still reported.
    extra = {"samesite": "Lax"}
    # ruleid: python.insecure-cookie
    resp.set_cookie("session_id", "abc123", secure=False, **extra)
    # ruleid: python.insecure-cookie
    resp.set_cookie("session_id", "abc123", httponly=False, **extra)
    return resp


def django_set_cookie_unsafe():
    response = HttpResponse("ok")
    # ruleid: python.insecure-cookie
    response.set_cookie("prefs", "dark", max_age=3600)
    # ruleid: python.insecure-cookie
    response.set_cookie("prefs", "dark", secure=True)
    # ruleid: python.insecure-cookie
    response.set_cookie("prefs", "dark", httponly=True)
    # ruleid: python.insecure-cookie
    response.set_signed_cookie("auth", "signed-val")
    # ruleid: python.insecure-cookie
    response.set_signed_cookie("auth", "signed-val", secure=False, httponly=True)
    # ruleid: python.insecure-cookie
    response.set_signed_cookie("auth", "signed-val", secure=None, httponly=True)
    # ruleid: python.insecure-cookie
    response.set_signed_cookie("auth", "signed-val", secure=True, httponly=False)
    # ruleid: python.insecure-cookie
    response.set_signed_cookie("auth", "signed-val", secure=True, httponly=None)
    # ruleid: python.insecure-cookie
    response.set_signed_cookie("auth", "signed-val", secure=True)
    # ruleid: python.insecure-cookie
    response.set_signed_cookie("auth", "signed-val", httponly=True)
    # Positional 8 args (salt is arg 3, so httponly at arg 9 is omitted).
    # ruleid: python.insecure-cookie
    response.set_signed_cookie("auth", "signed-val", "salt", 3600, None, "/", None, True)
    # Positional 8th (secure) or 9th (httponly) set to False or None.
    # ruleid: python.insecure-cookie
    response.set_signed_cookie("auth", "signed-val", "salt", 3600, None, "/", None, False, True)
    # ruleid: python.insecure-cookie
    response.set_signed_cookie("auth", "signed-val", "salt", 3600, None, "/", None, None, True)
    # ruleid: python.insecure-cookie
    response.set_signed_cookie("auth", "signed-val", "salt", 3600, None, "/", None, True, False)
    # ruleid: python.insecure-cookie
    response.set_signed_cookie("auth", "signed-val", "salt", 3600, None, "/", None, True, None)
    return response


def fastapi_set_cookie_unsafe(response: FastAPIResponse):
    # ruleid: python.insecure-cookie
    response.set_cookie(key="access_token", value="tok", samesite="lax")
    # ruleid: python.insecure-cookie
    response.set_cookie(key="access_token", value="tok", secure=True, httponly=False)
    # ruleid: python.insecure-cookie
    response.set_cookie(key="access_token", value="tok", secure=False, httponly=True)
    return response


# --- Django & Flask cookie settings: unsafe forms ---


class InsecureDjangoSettings:
    # ruleid: python.insecure-cookie
    SESSION_COOKIE_SECURE = False
    # ruleid: python.insecure-cookie
    SESSION_COOKIE_HTTPONLY = False
    # ruleid: python.insecure-cookie
    CSRF_COOKIE_SECURE = False


# ruleid: python.insecure-cookie
SESSION_COOKIE_SECURE = False
# ruleid: python.insecure-cookie
SESSION_COOKIE_HTTPONLY = False
# ruleid: python.insecure-cookie
CSRF_COOKIE_SECURE = False


def django_settings_attr_unsafe():
    # ruleid: python.insecure-cookie
    django_settings.SESSION_COOKIE_SECURE = False
    # ruleid: python.insecure-cookie
    django_settings.SESSION_COOKIE_HTTPONLY = False
    # ruleid: python.insecure-cookie
    django_settings.CSRF_COOKIE_SECURE = False


def flask_cookie_config_unsafe():
    app = Flask(__name__)
    # ruleid: python.insecure-cookie
    app.config["SESSION_COOKIE_SECURE"] = False
    # ruleid: python.insecure-cookie
    app.config["SESSION_COOKIE_HTTPONLY"] = False
    # ruleid: python.insecure-cookie
    app.config["CSRF_COOKIE_SECURE"] = False
    # ruleid: python.insecure-cookie
    app.config.update(SESSION_COOKIE_SECURE=False)
    # ruleid: python.insecure-cookie
    app.config.update(SESSION_COOKIE_HTTPONLY=False)
    # ruleid: python.insecure-cookie
    app.config.update(CSRF_COOKIE_SECURE=False)
    # ruleid: python.insecure-cookie
    app.config.update({"SESSION_COOKIE_SECURE": False})
    # ruleid: python.insecure-cookie
    app.config.update({"SESSION_COOKIE_HTTPONLY": False})
    # ruleid: python.insecure-cookie
    app.config.update({"CSRF_COOKIE_SECURE": False})
    # ruleid: python.insecure-cookie
    app.config.from_mapping(SESSION_COOKIE_SECURE=False)
    # ruleid: python.insecure-cookie
    app.config.from_mapping(SESSION_COOKIE_HTTPONLY=False)
    # ruleid: python.insecure-cookie
    app.config.from_mapping(CSRF_COOKIE_SECURE=False)
    # ruleid: python.insecure-cookie
    app.config.from_mapping({"SESSION_COOKIE_SECURE": False})
    # ruleid: python.insecure-cookie
    app.config.from_mapping({"SESSION_COOKIE_HTTPONLY": False})
    # ruleid: python.insecure-cookie
    app.config.from_mapping({"CSRF_COOKIE_SECURE": False})
    # ruleid: python.insecure-cookie
    app.config.setdefault("SESSION_COOKIE_SECURE", False)
    # ruleid: python.insecure-cookie
    app.config.setdefault("SESSION_COOKIE_HTTPONLY", False)
    # ruleid: python.insecure-cookie
    app.config.setdefault("CSRF_COOKIE_SECURE", False)
    return app


# --- Starlette / FastAPI SessionMiddleware: unsafe forms ---


def starlette_session_unsafe():
    fapi1 = FastAPI()
    # Explicit https_only=False.
    # ruleid: python.insecure-cookie
    fapi1.add_middleware(SessionMiddleware, secret_key="secret", https_only=False)

    fapi2 = FastAPI()
    # Omitted https_only defaults to False in Starlette.
    # ruleid: python.insecure-cookie
    fapi2.add_middleware(SessionMiddleware, secret_key="secret")

    s1 = Starlette(
        middleware=[
            # ruleid: python.insecure-cookie
            Middleware(SessionMiddleware, secret_key="secret", https_only=False),
            # ruleid: python.insecure-cookie
            Middleware(SessionMiddleware, secret_key="secret"),
        ]
    )

    # Direct ASGI wrapping.
    # ruleid: python.insecure-cookie
    wrapped1 = SessionMiddleware(s1, secret_key="secret", https_only=False)
    # ruleid: python.insecure-cookie
    wrapped2 = SessionMiddleware(s1, secret_key="secret")

    return fapi1, fapi2, s1, wrapped1, wrapped2


# --- Safe forms (ok:) ---


def set_cookie_safe(is_https, extra_args, extra_opts):
    resp = make_response("ok")
    # Both secure and httponly set to True (either keyword order).
    # ok: python.insecure-cookie
    resp.set_cookie("session_id", "abc123", secure=True, httponly=True)
    # ok: python.insecure-cookie
    resp.set_cookie("session_id", "abc123", httponly=True, secure=True)
    # ok: python.insecure-cookie
    resp.set_cookie(key="session_id", value="abc123", secure=True, httponly=True, samesite="Lax")
    # Dynamic/env-driven flags decided elsewhere.
    # ok: python.insecure-cookie
    resp.set_cookie("session_id", "abc123", secure=is_https, httponly=True)

    # Cookie deletion via max_age=0 / expires=0 / epoch date / zero timedelta / delete_cookie.
    # ok: python.insecure-cookie
    resp.set_cookie("session_id", "", max_age=0)
    # ok: python.insecure-cookie
    resp.set_cookie("session_id", "", max_age=-1)
    # ok: python.insecure-cookie
    resp.set_cookie("session_id", "", max_age=timedelta(0))
    # ok: python.insecure-cookie
    resp.set_cookie("session_id", "", max_age=timedelta())
    # ok: python.insecure-cookie
    resp.set_cookie("session_id", "", max_age=timedelta(seconds=0))
    # ok: python.insecure-cookie
    resp.set_cookie("session_id", "", expires=0)
    # ok: python.insecure-cookie
    resp.set_cookie("session_id", "", expires="Thu, 01 Jan 1970 00:00:00 GMT")
    # ok: python.insecure-cookie
    resp.set_cookie("session_id", "", expires=datetime.fromtimestamp(0, timezone.utc))
    # ok: python.insecure-cookie
    resp.set_cookie("session_id", "", expires=datetime(1970, 1, 1, tzinfo=timezone.utc))
    # ok: python.insecure-cookie
    resp.set_cookie("session_id", "", expires=datetime.utcfromtimestamp(0))
    # ok: python.insecure-cookie
    resp.delete_cookie("session_id")

    # Forwarding *args / **kwargs where flags may be set by caller.
    # ok: python.insecure-cookie
    resp.set_cookie("session_id", "abc123", **extra_opts)
    # ok: python.insecure-cookie
    resp.set_cookie("session_id", "abc123", *extra_args)

    # Nested inside an enclosing method call must not trigger false positive.
    wrapper = []
    # ok: python.insecure-cookie
    wrapper.append(resp.set_cookie("session_id", "abc123", secure=True, httponly=True))

    # Positional secure and httponly (7th and 8th arguments).
    # ok: python.insecure-cookie
    resp.set_cookie("session_id", "abc123", 3600, None, "/", None, True, True)

    django_resp = HttpResponse("ok")
    # ok: python.insecure-cookie
    django_resp.set_signed_cookie("auth", "val", secure=True, httponly=True)
    # ok: python.insecure-cookie
    django_resp.set_signed_cookie("auth", "", max_age=0)
    # ok: python.insecure-cookie
    django_resp.set_signed_cookie("auth", "", max_age=-1)
    # ok: python.insecure-cookie
    django_resp.set_signed_cookie("auth", "", max_age=timedelta(0))
    # ok: python.insecure-cookie
    django_resp.set_signed_cookie("auth", "", max_age=timedelta())
    # ok: python.insecure-cookie
    django_resp.set_signed_cookie("auth", "", max_age=timedelta(seconds=0))
    # ok: python.insecure-cookie
    django_resp.set_signed_cookie("auth", "", expires=0)
    # ok: python.insecure-cookie
    django_resp.set_signed_cookie("auth", "", expires="Thu, 01 Jan 1970 00:00:00 GMT")
    # ok: python.insecure-cookie
    django_resp.set_signed_cookie("auth", "", expires=datetime.fromtimestamp(0, timezone.utc))
    # ok: python.insecure-cookie
    django_resp.set_signed_cookie("auth", "", expires=datetime(1970, 1, 1, tzinfo=timezone.utc))
    # ok: python.insecure-cookie
    django_resp.set_signed_cookie("auth", "", expires=datetime.utcfromtimestamp(0))
    # ok: python.insecure-cookie
    django_resp.set_signed_cookie("auth", "val", **extra_opts)
    # ok: python.insecure-cookie
    django_resp.set_signed_cookie("auth", "val", *extra_args)
    # Positional secure and httponly on set_signed_cookie (8th and 9th arguments, salt is 3rd).
    # ok: python.insecure-cookie
    django_resp.set_signed_cookie("auth", "val", "salt", 3600, None, "/", None, True, True)

    # Look-alike: http.cookiejar.CookieJar.set_cookie(cookie) takes a single Cookie object.
    jar = CookieJar()
    cookie_obj = Cookie(
        0, "sid", "v", None, False, "example.com", False, False, "/", True, True, None, True, None, None, {}
    )
    # ok: python.insecure-cookie
    jar.set_cookie(cookie_obj)

    return resp, django_resp


class SafeDjangoSettings:
    # ok: python.insecure-cookie
    SESSION_COOKIE_SECURE = True
    # ok: python.insecure-cookie
    SESSION_COOKIE_HTTPONLY = True
    # ok: python.insecure-cookie
    CSRF_COOKIE_SECURE = True
    # Django docs explicitly note JS/AJAX reads the CSRF cookie: must NOT be flagged.
    # ok: python.insecure-cookie
    CSRF_COOKIE_HTTPONLY = False


def django_settings_attr_safe():
    # ok: python.insecure-cookie
    django_settings.SESSION_COOKIE_SECURE = True
    # ok: python.insecure-cookie
    django_settings.CSRF_COOKIE_HTTPONLY = False


def flask_cookie_config_safe(use_https):
    app = Flask(__name__)
    # ok: python.insecure-cookie
    app.config["SESSION_COOKIE_SECURE"] = True
    # ok: python.insecure-cookie
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    # ok: python.insecure-cookie
    app.config["CSRF_COOKIE_SECURE"] = use_https
    # ok: python.insecure-cookie
    app.config["CSRF_COOKIE_HTTPONLY"] = False
    # ok: python.insecure-cookie
    app.config.update(SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True, CSRF_COOKIE_HTTPONLY=False)
    return app


class CustomSessionMiddleware:
    def __init__(self, app, secret_key, https_only=False):
        self.app = app


def starlette_session_safe(use_https, opts):
    fapi1 = FastAPI()
    # ok: python.insecure-cookie
    fapi1.add_middleware(SessionMiddleware, secret_key="secret", https_only=True)

    fapi2 = FastAPI()
    # ok: python.insecure-cookie
    fapi2.add_middleware(SessionMiddleware, secret_key="secret", https_only=use_https)

    fapi3 = FastAPI()
    # ok: python.insecure-cookie
    fapi3.add_middleware(SessionMiddleware, **opts)

    s1 = Starlette(
        middleware=[
            # ok: python.insecure-cookie
            Middleware(SessionMiddleware, secret_key="secret", https_only=True),
            # ok: python.insecure-cookie
            Middleware(SessionMiddleware, **opts),
        ]
    )
    # ok: python.insecure-cookie
    wrapped = SessionMiddleware(s1, secret_key="secret", https_only=True)
    # ok: python.insecure-cookie
    wrapped_opts = SessionMiddleware(s1, **opts)

    # Look-alike middleware outside Starlette.
    fapi4 = FastAPI()
    # ok: python.insecure-cookie
    fapi4.add_middleware(CustomSessionMiddleware, secret_key="secret", https_only=False)

    return fapi1, fapi2, fapi3, fapi4, s1, wrapped


# --- Known limits ---


def limits():
    resp = make_response("ok")
    opts = {"secure": False, "httponly": False}
    # Options unpacked via **kwargs are not read.
    # todoruleid: python.insecure-cookie
    resp.set_cookie("session_id", "abc123", **opts)

    # Raw Set-Cookie headers written manually are not parsed.
    # todoruleid: python.insecure-cookie
    resp.headers["Set-Cookie"] = "session_id=abc123; Path=/"

    fapi = FastAPI()
    sm_opts = {"secret_key": "secret", "https_only": False}
    # todoruleid: python.insecure-cookie
    fapi.add_middleware(SessionMiddleware, **sm_opts)

    return resp, fapi
