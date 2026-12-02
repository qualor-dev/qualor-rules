import base64
import cmath
import datetime
import hashlib
import json
import logging
from logging import error as log_error
from logging import getLogger, info as log_info, log as log_level, warning as log_warning
import math
import re
from typing import Annotated
from unittest import mock
import urllib.parse
import uuid
import warnings

from django.contrib import messages
from django.http import HttpResponse
from django.views import View
from fastapi import Depends, FastAPI, Query, Security
from flask import Flask, current_app, request
from pydantic import BaseModel
from starlette.middleware.base import BaseHTTPMiddleware

app = Flask(__name__)
api = FastAPI()

logger = logging.getLogger(__name__)
named_logger = getLogger("app.audit")
module_adapter = logging.LoggerAdapter(logger, {"service": "web"})
CRLF_TABLE = str.maketrans("", "", "\r\n")
CRLF_REPLACE_TABLE = str.maketrans("\r\n", "  ")
CRLF_DICT_TABLE = str.maketrans({"\r": "", "\n": ""})
CRLF_ORD_TABLE = str.maketrans({10: None, 13: None})
CRLF_ONLY_LF_TABLE = str.maketrans("", "", "\n")
CRLF_PATTERN = re.compile(r"[\r\n]+")
LF_ONLY_PATTERN = re.compile(r"\n+")

ALLOWED_EVENTS = {
    "login": "user_login",
    "logout": "user_logout",
}
DYNAMIC_EVENTS = {"login": "user_login"}
ALLOWED_SET = {"login", "logout"}


class ItemPayload(BaseModel):
    title: str
    note: str


class Settings:
    env: str = "prod"


def get_settings() -> Settings:
    return Settings()


SettingsDep = Annotated[Settings, Depends(get_settings)]
SecurityDep = Annotated[Settings, Security(get_settings)]


def get_untyped_logger():
    return logger


class Order:
    objects = None


class FakeRedis:
    def info(self, section):
        return section

    def debug(self, msg):
        return msg

    def error(self, msg):
        return msg

    def warning(self, msg):
        return msg

    def log(self, level, msg):
        return (level, msg)

    def getChild(self, name):
        return self


redis_client = FakeRedis()


class FakeApp:
    logger = FakeRedis()


fake_app = FakeApp()


class ServiceWithNonLogger:
    def __init__(self):
        self.client = FakeRedis()

    def record_flask(self):
        user = request.args["user"]
        # ok: python.log-injection
        self.client.info(user)
        # ok: python.log-injection
        self.client.log(logging.INFO, user)


class ServiceWithInitLogger:
    def __init__(self):
        self.log = logging.getLogger("service.init")
        self.adapter = logging.LoggerAdapter(self.log, {"component": "svc"})

    def record_flask(self):
        user = request.args["user"]
        # ruleid: python.log-injection
        self.log.info("init logger user=%s", user)
        # ruleid: python.log-injection
        self.adapter.warning(f"init adapter user={user}")
        # ruleid: python.log-injection
        self.log.log(logging.INFO, "init log level user=%s", user)
        # ruleid: python.log-injection
        self.adapter.log(logging.WARNING, "init adapter log=%s", user)


class ServiceWithClassLogger(object):
    log = logging.getLogger("service.cls")
    adapter = logging.LoggerAdapter(log, {"component": "cls"})

    def record_flask(self):
        user = request.args["user"]
        # ruleid: python.log-injection
        self.log.error(f"class logger user={user}")
        # ruleid: python.log-injection
        self.adapter.info("class adapter user=%s", user)
        # ruleid: python.log-injection
        self.log.log(logging.ERROR, "class logger log=%s", user)
        # ruleid: python.log-injection
        self.adapter.log(logging.INFO, "class adapter log=%s", user)


# --- Flask: all logging module functions, Logger/LoggerAdapter receivers, and Flask app/current_app loggers ---

@app.route("/flask/unsafe/<username>")
def flask_log_unsafe(username):
    q = request.args["q"]
    form_val = request.form["note"]
    val = request.values["v"]
    hdr = request.headers["X-Trace"]
    cookie = request.cookies["sid"]
    body_json = request.json
    parsed = request.get_json()
    raw = request.data.decode("utf-8")
    raw2 = request.get_data(as_text=True)
    uploaded = request.files["doc"].filename
    varg = request.view_args["username"]
    path = request.path
    full_path = request.full_path
    url = request.url
    qs = request.query_string

    # Module-level logging functions: all levels and msg/args positions.
    # ruleid: python.log-injection
    logging.debug(q)
    # ruleid: python.log-injection
    logging.info("query=" + q)
    # ruleid: python.log-injection
    logging.warning(f"form={form_val}")
    # ruleid: python.log-injection
    logging.warn("val=%s" % val)
    # ruleid: python.log-injection
    logging.error("header={}".format(hdr))
    # ruleid: python.log-injection
    logging.critical("cookie=%s", cookie)
    # ruleid: python.log-injection
    logging.fatal("json=%s", body_json)
    # ruleid: python.log-injection
    logging.exception("parsed=%s", parsed)
    # ruleid: python.log-injection
    logging.log(logging.INFO, f"raw={raw}")
    # ruleid: python.log-injection
    logging.log(logging.WARNING, "raw2=%s", raw2)
    # ruleid: python.log-injection
    logging.log(logging.ERROR, "a=%s b=%s", "fixed", uploaded)
    # ruleid: python.log-injection
    logging.info(msg=varg)
    # ruleid: python.log-injection
    logging.log(logging.INFO, msg=path)

    # Imported logging functions (from logging import ...).
    # ruleid: python.log-injection
    log_info("full_path=%s", full_path)
    # ruleid: python.log-injection
    log_warning(f"url={url}")
    # ruleid: python.log-injection
    log_error("qs=%s", qs)
    # ruleid: python.log-injection
    log_level(logging.INFO, "username=%s", username)

    # Module-level, local, inline, and LoggerAdapter receivers (single finding per multi-arg call).
    msg = f"assigned={q}"
    # ruleid: python.log-injection
    logger.info(msg)
    # ruleid: python.log-injection
    logger.warning("multi %s %s", q, form_val)
    # ruleid: python.log-injection
    logger.error("mapping %(u)s", {"u": q})
    # ruleid: python.log-injection
    logger.log(logging.WARNING, "logger log %s %s", q, form_val)
    # ruleid: python.log-injection
    logger.info(msg=q)
    # ruleid: python.log-injection
    logger.log(logging.INFO, msg=q)
    # ruleid: python.log-injection
    named_logger.debug(f"named={q}")
    # ruleid: python.log-injection
    module_adapter.info("adapter=%s", q)
    # ruleid: python.log-injection
    module_adapter.log(logging.WARNING, "adapter log=%s", q)

    local_logger = logging.getLogger("local")
    # ruleid: python.log-injection
    local_logger.error("local=%s", q)
    local_adapter = logging.LoggerAdapter(local_logger, {"k": "v"})
    # ruleid: python.log-injection
    local_adapter.warning("local_adapter=%s", q)
    # ruleid: python.log-injection
    logging.getLogger("inline").info(f"inline={q}")
    # ruleid: python.log-injection
    logging.getLogger("inline").log(logging.INFO, "inline log=%s", q)
    # ruleid: python.log-injection
    logging.LoggerAdapter(logger, {}).error("inline_adapter=%s", q)
    # ruleid: python.log-injection
    logging.LoggerAdapter(logger, {}).log(logging.ERROR, "inline_adapter_log=%s", q)

    # logging.root and 1-hop Logger.getChild() (inline and bound variables).
    # ruleid: python.log-injection
    logging.root.info("root=%s", q)
    # ruleid: python.log-injection
    logging.root.log(logging.WARNING, "root log=%s", q)
    # ruleid: python.log-injection
    logging.getLogger("app").getChild("sub").info("get_child_inline=%s", q)
    # ruleid: python.log-injection
    logging.getLogger("app").getChild("sub").log(logging.INFO, "get_child_inline_log=%s", q)
    # ruleid: python.log-injection
    logging.root.getChild("sub").warning("root_child_inline=%s", q)
    # ruleid: python.log-injection
    logging.root.getChild("sub").log(logging.WARNING, "root_child_inline_log=%s", q)
    child_from_get = logging.getLogger("app").getChild("b")
    # ruleid: python.log-injection
    child_from_get.info("child_from_get=%s", q)
    # ruleid: python.log-injection
    child_from_get.log(logging.INFO, "child_from_get_log=%s", q)
    child_from_root = logging.root.getChild("b")
    # ruleid: python.log-injection
    child_from_root.info("child_from_root=%s", q)
    # ruleid: python.log-injection
    child_from_root.log(logging.INFO, "child_from_root_log=%s", q)

    # Flask app.logger and current_app.logger.
    # ruleid: python.log-injection
    app.logger.info("flask app=%s", q)
    # ruleid: python.log-injection
    app.logger.log(logging.WARNING, "flask app log=%s", q)
    # ruleid: python.log-injection
    app.logger.error(msg=q)
    # ruleid: python.log-injection
    app.logger.log(logging.ERROR, msg=q)
    # ruleid: python.log-injection
    current_app.logger.warning(f"current_app={q}")
    # ruleid: python.log-injection
    current_app.logger.log(logging.INFO, "current_app log=%s", q)
    # ruleid: python.log-injection
    current_app.logger.info(msg=q)
    # ruleid: python.log-injection
    current_app.logger.log(logging.INFO, msg=q)
    # ruleid: python.log-injection
    Flask(__name__).logger.info("inline_flask=%s", q)
    # ruleid: python.log-injection
    Flask(__name__).logger.log(logging.INFO, "inline_flask_log=%s", q)

    # Sliced request data and dict propagators.
    # ruleid: python.log-injection
    logger.info("slice=%s", request.args["q"][:40])
    # ruleid: python.log-injection
    logger.info("param_slice=%s", username[:20])
    bag = {"k": "v"}
    bag["q"] = q
    # ruleid: python.log-injection
    logger.info("bag=%s", bag.get("q"))
    bag2 = {}
    bag2.setdefault("q", q)
    # ruleid: python.log-injection
    logger.info("bag2=%s", bag2.pop("q"))

    # Mutated allow-list table and allow-list with tainted fallback.
    # ruleid: python.log-injection
    logger.info("dynamic=%s", DYNAMIC_EVENTS[q])
    # ruleid: python.log-injection
    logger.info("fallback=%s", ALLOWED_EVENTS.get(q, q))

    # Incomplete or broken neutralization MUST still be reported.
    # ruleid: python.log-injection
    logger.info(q.replace("\n", ""))
    # ruleid: python.log-injection
    logger.info(q.replace("\r", ""))
    # ruleid: python.log-injection
    logger.info(q.replace("\r\n", ""))
    # ruleid: python.log-injection
    logger.info(q.replace("\r", "").replace("\n", "", 1))
    # ruleid: python.log-injection
    logger.info(q.replace("\n", " ").replace("\r", "\n"))
    # ruleid: python.log-injection
    logger.info(q.replace("\r", "").replace("\n", "\r"))
    # ruleid: python.log-injection
    logger.info(q.replace("\n", " ").replace("\r", "\r"))
    # ruleid: python.log-injection
    logger.info(q.replace("\r", "\r").replace("\n", " "))
    # ruleid: python.log-injection
    logger.info(q.strip())
    # ruleid: python.log-injection
    logger.info(q.rstrip())
    # ruleid: python.log-injection
    logger.info(re.sub(r"\n", "", q))
    # ruleid: python.log-injection
    logger.info(re.sub(r"[\r\n]", "", q, count=1))
    # ruleid: python.log-injection
    logger.info(re.sub(r"[\r\n]", "", q, 1))
    # ruleid: python.log-injection
    logger.info(re.sub(r"[\r\n]", "\n", q))
    # re.sub interprets backslash escapes and backreferences even in raw strings.
    # ruleid: python.log-injection
    logger.info(re.sub(r"[\r\n]", r"\n", q))
    # ruleid: python.log-injection
    logger.info(re.sub(r"[\r\n]", "\\n", q))
    # ruleid: python.log-injection
    logger.info(re.sub(r"[\r\n]", r"\g<0>", q))
    # ruleid: python.log-injection
    logger.info(re.sub(r"([\r\n])", r"\1", q))
    # ruleid: python.log-injection
    logger.info(CRLF_PATTERN.sub(r"\n", q))
    # Character classes that preserve CR/LF or match literal backslashes instead of CR/LF.
    # ruleid: python.log-injection
    logger.info(re.sub(r"[^\x00-\x1f]", "", q))
    # ruleid: python.log-injection
    logger.info(re.sub(r"[^\x0a\x0d]", "", q))
    # ruleid: python.log-injection
    logger.info(re.sub(r"[^\W]", "", q))
    # ruleid: python.log-injection
    logger.info(re.sub(r"[^\D]", "", q))
    # ruleid: python.log-injection
    logger.info(re.sub(r"[^\t-~]", "", q))
    # ruleid: python.log-injection
    logger.info(re.sub(r"[\\r\\n]", "", q))
    # ruleid: python.log-injection
    logger.info(CRLF_PATTERN.sub(" ", q, count=1))
    # ruleid: python.log-injection
    logger.info(CRLF_PATTERN.sub(" ", q, 1))
    # ruleid: python.log-injection
    logger.info(LF_ONLY_PATTERN.sub("", q))
    # ruleid: python.log-injection
    logger.info(q.translate(CRLF_ONLY_LF_TABLE))
    # ruleid: python.log-injection
    logger.info(q.translate(str.maketrans("", "", "\n")))
    # str.maketrans bypasses (unsafe $B, escaped literal backslashes, substring ints, unsafe extra value).
    # ruleid: python.log-injection
    logger.info(q.translate(str.maketrans("a", "\n", "\r\n")))
    # ruleid: python.log-injection
    logger.info(q.translate(str.maketrans("", "", "\\r\\n")))
    # ruleid: python.log-injection
    logger.info(q.translate(str.maketrans("\\r\\n", "    ")))
    # ruleid: python.log-injection
    logger.info(q.translate(str.maketrans("\r\n", " \r")))
    # ruleid: python.log-injection
    logger.info(q.translate(str.maketrans({113: None, 110: None})))
    # ruleid: python.log-injection
    logger.info(q.translate(str.maketrans({"\r": None, "\n": None, "a": "\n"})))
    # ruleid: python.log-injection
    logger.info(q.translate(str.maketrans({"a": ", 13:", "\n": None})))
    # ruleid: python.log-injection
    logger.info("".join(q.splitlines(True)))
    # ruleid: python.log-injection
    logger.info("".join(q.splitlines(keepends=True)))
    # ruleid: python.log-injection
    logger.info("\n".join(q.splitlines()))
    # ruleid: python.log-injection
    logger.info(q.splitlines(True)[0])

    # Reassigned compiled regex or translation table MUST NOT sanitize.
    reassigned_pat = re.compile(r"[\r\n]+")
    reassigned_pat = re.compile(r"\n")
    # ruleid: python.log-injection
    logger.info(reassigned_pat.sub("", q))
    reassigned_tbl = str.maketrans("", "", "\r\n")
    reassigned_tbl = str.maketrans("", "", "\n")
    # ruleid: python.log-injection
    logger.info(q.translate(reassigned_tbl))
    reassigned_tbl2 = str.maketrans("\r\n", "  ")
    reassigned_tbl2 = str.maketrans("\n", " ")
    # ruleid: python.log-injection
    logger.info(q.translate(reassigned_tbl2))
    reassigned_tbl3 = str.maketrans({"\r": "", "\n": ""})
    reassigned_tbl3 = str.maketrans({"\n": ""})
    # ruleid: python.log-injection
    logger.info(q.translate(reassigned_tbl3))

    # Mixed safe/unsafe formatting conversions MUST still be reported.
    # ruleid: python.log-injection
    logger.info(f"ok={q!r} bad={q}")
    # ruleid: python.log-injection
    logger.info("ok=%r bad=%s" % (q, q))
    # ruleid: python.log-injection
    logger.info("ok={!r} bad={}".format(q, q))
    # ruleid: python.log-injection
    logger.info("ok=%r bad=%s", "const", q)
    # ruleid: python.log-injection
    logger.info("char=%c", q)

    # Nested sinks inside exact-mode sanitizers MUST still be reported.
    # ruleid: python.log-injection
    _ = repr(logger.info(q))
    # ruleid: python.log-injection
    _ = ascii(logger.warning(q))
    # ruleid: python.log-injection
    _ = json.dumps(logger.error(q))
    # ruleid: python.log-injection
    _ = "safe=%r" % logger.info(q)
    # ruleid: python.log-injection
    _ = f"{logger.info(q)!r}"
    # ruleid: python.log-injection
    _ = "{!r}".format(logger.info(q))
    # ruleid: python.log-injection
    _ = urllib.parse.quote(logger.info(q))
    # ruleid: python.log-injection
    _ = len(logger.info(q))
    # ruleid: python.log-injection
    _ = Order.objects.filter(name=logger.info(q))

    # Exact extra=/level sanitization must not clean the variable for later statements,
    # nor sanitize an unrelated method's extra= keyword argument.
    # ok: python.log-injection
    logger.info("structured", extra=q)
    # ruleid: python.log-injection
    logger.info("still tainted=%s", q)
    # ruleid: python.log-injection
    logger.info("non_log_extra=%s", external_formatter.render(extra=q))
    # ok: python.log-injection
    logger.log(q, "constant")
    # ruleid: python.log-injection
    logger.log(logging.INFO, "still tainted log=%s", q)

    # Django ORM create() writes request data into the returned model, so it stays tainted.
    created = Order.objects.create(title=q)
    # ruleid: python.log-injection
    logger.info("created=%s", created.title)
    return "ok"


@app.post("/events")
def mutate_events():
    DYNAMIC_EVENTS[request.form["k"]] = request.form["v"]
    return "ok"


def helper_with_typed_logger(log: logging.Logger, adapter: logging.LoggerAdapter, text: str):
    # ruleid: python.log-injection
    log.info("typed logger=%s", text)
    # ruleid: python.log-injection
    log.log(logging.WARNING, "typed log=%s", text)
    # ruleid: python.log-injection
    adapter.error("typed adapter=%s", text)
    # ruleid: python.log-injection
    adapter.log(logging.ERROR, "typed adapter log=%s", text)


@app.put("/flask/typed/<slug>")
def flask_calls_typed_helper(slug):
    helper_with_typed_logger(logger, module_adapter, slug)
    return "ok"


@app.route("/flask/safe/<username>")
def flask_log_safe(username):
    q = request.args["q"]

    # Chained CR/LF replacement in both orders (with safe replacement strings).
    # ok: python.log-injection
    logger.info(q.replace("\r", "").replace("\n", ""))
    # ok: python.log-injection
    logger.info(q.replace("\n", " ").replace("\r", " "))
    # ok: python.log-injection
    logger.info("cleaned=%s", q.replace("\r", "\\r").replace("\n", "\\n"))

    # Regex substitution removing both CR and LF (module and compiled).
    # ok: python.log-injection
    logger.info(re.sub(r"[\r\n]+", " ", q))
    # ok: python.log-injection
    logger.info(re.sub(r"[\n\r]", "", q))
    # ok: python.log-injection
    logger.info(re.sub(r"\s+", " ", q))
    # ok: python.log-injection
    logger.info(re.sub(r"\r|\n", "", q))
    # ok: python.log-injection
    logger.info(re.sub(r"\n|\r", "_", q))
    # ok: python.log-injection
    logger.info(re.sub(r"[\x00-\x1f]", "", q))
    # ok: python.log-injection
    logger.info(re.sub(r"[^a-zA-Z0-9_-]", "_", q))
    # ok: python.log-injection
    logger.info(re.sub(r"[\r\n]+", " ", q, count=0))
    # ok: python.log-injection
    logger.info(re.sub(r"[\r\n]+", " ", q, flags=re.ASCII))
    # ok: python.log-injection
    logger.info(re.sub(r"[\r\n]+", " ", q, 0))
    # ok: python.log-injection
    logger.info(re.sub(r"[\r\n]+", " ", q, 0, re.ASCII))
    # ok: python.log-injection
    logger.info(CRLF_PATTERN.sub(" ", q))
    # ok: python.log-injection
    logger.info(CRLF_PATTERN.sub(" ", q, count=0))
    # ok: python.log-injection
    logger.info(CRLF_PATTERN.sub(" ", q, 0))

    # str.translate removing or mapping both CR and LF (inline and module table).
    # ok: python.log-injection
    logger.info(q.translate(CRLF_TABLE))
    # ok: python.log-injection
    logger.info(q.translate(CRLF_REPLACE_TABLE))
    # ok: python.log-injection
    logger.info(q.translate(CRLF_DICT_TABLE))
    # ok: python.log-injection
    logger.info(q.translate(CRLF_ORD_TABLE))
    # ok: python.log-injection
    logger.info(q.translate(str.maketrans("", "", "\r\n")))
    # ok: python.log-injection
    logger.info(q.translate(str.maketrans("\r\n", "  ")))
    # ok: python.log-injection
    logger.info(q.translate(str.maketrans({"\r": "", "\n": ""})))
    # ok: python.log-injection
    logger.info(q.translate(str.maketrans({10: None, 13: None})))
    # ok: python.log-injection
    logger.info(q.translate(str.maketrans({ord("\r"): None, ord("\n"): None})))
    # ok: python.log-injection
    logger.info(q.translate(str.maketrans({0xd: None, 0xa: None})))

    # str.splitlines() without keepends joined with a single-line separator or first line.
    # ok: python.log-injection
    logger.info(" ".join(q.splitlines()))
    # ok: python.log-injection
    logger.info("".join(q.splitlines()))
    # ok: python.log-injection
    logger.info(" ".join(q.splitlines(False)))
    # ok: python.log-injection
    logger.info(" ".join(q.splitlines(keepends=False)))
    # ok: python.log-injection
    logger.info("first=%s", q.splitlines()[0])
    # ok: python.log-injection
    logger.info("first_false=%s", q.splitlines(False)[0])
    # ok: python.log-injection
    logger.info("first_kw=%s", q.splitlines(keepends=False)[0])

    # Standard escaping / encoding functions.
    # ok: python.log-injection
    logger.info(repr(q))
    # ok: python.log-injection
    logger.info(ascii(q))
    # ok: python.log-injection
    logger.info(json.dumps(q))
    # ok: python.log-injection
    logger.info(json.dumps({"user": username, "q": q}))
    # ok: python.log-injection
    logger.info(urllib.parse.quote(q))
    # ok: python.log-injection
    logger.info(urllib.parse.quote_plus(q))
    # ok: python.log-injection
    logger.info(base64.b64encode(q.encode("utf-8")).decode("ascii"))
    # ok: python.log-injection
    logger.info(base64.urlsafe_b64encode(q.encode("utf-8")).decode("ascii"))
    # ok: python.log-injection
    logger.info(hashlib.sha256(q.encode("utf-8")).hexdigest())

    # Safe formatting conversions (%r, %a, numeric %d/%f, !r, !a) on module, from-import, and Logger.
    # ok: python.log-injection
    logger.info("user=%r", q)
    # ok: python.log-injection
    logger.info("user=%a", q)
    # ok: python.log-injection
    logger.info("user=%r id=%d", q, int(request.args["id"]))
    # ok: python.log-injection
    logger.log(logging.INFO, "user=%r", q)
    # ok: python.log-injection
    log_info("user=%r", q)
    # ok: python.log-injection
    log_level(logging.INFO, "user=%r", q)
    # ok: python.log-injection
    logging.warning("user=%(u)r", {"u": q})
    # ok: python.log-injection
    logger.info("user=%r" % q)
    # ok: python.log-injection
    logger.info("user=%a" % (q,))
    # ok: python.log-injection
    logger.info(f"user={q!r}")
    # ok: python.log-injection
    logger.info(f"user={q!a}")
    # ok: python.log-injection
    logger.info(f"user={q[:10]!r}")
    # ok: python.log-injection
    logging.root.info("root_safe=%r", q)
    # ok: python.log-injection
    logging.root.info("root_extra", extra={"u": q})
    # ok: python.log-injection
    logger.info("user={!r}".format(q))
    # ok: python.log-injection
    logger.info("user={name!a}".format(name=q))

    # Numeric, boolean, length, UUID, allow-list, ternary, and constants.
    # ok: python.log-injection
    logger.info("id=%s", int(q))
    # ok: python.log-injection
    logger.info("price=%s", float(q))
    # ok: python.log-injection
    logger.info("flag=%s", bool(q))
    # ok: python.log-injection
    logger.info("len=%s", len(q))
    # ok: python.log-injection
    logger.info("uuid=%s", uuid.UUID(q))
    # ok: python.log-injection
    logger.info("event=%s", ALLOWED_EVENTS[q])
    # ok: python.log-injection
    logger.info("event=%s", ALLOWED_EVENTS.get(q))
    # ok: python.log-injection
    logger.info("event=%s", ALLOWED_EVENTS.get(q, "other"))
    # ok: python.log-injection
    logger.info("state=%s", "active" if q == "1" else "inactive")
    # ok: python.log-injection
    logger.info("health check ok")

    # Structured extra= metadata, diagnostic kwargs, and level arg (both Logger and from-import).
    # ok: python.log-injection
    logger.warning("request received", extra={"user": q, "username": username})
    # ok: python.log-injection
    logger.error("failure", exc_info=q)
    # ok: python.log-injection
    logger.error("failure", stack_info=q)
    # ok: python.log-injection
    logger.error("failure", stacklevel=q)
    # ok: python.log-injection
    logger.log(logging.INFO, "request received", extra={"user": q})
    # ok: python.log-injection
    log_info("from-import extra", extra={"user": q})
    # ok: python.log-injection
    log_error("from-import exc", exc_info=q)
    # ok: python.log-injection
    log_error("from-import stack", stack_info=q)
    # ok: python.log-injection
    log_error("from-import level", stacklevel=q)
    # ok: python.log-injection
    log_level(q, "from-import log level")
    # ok: python.log-injection
    logging.error("failure", exc_info=True, stack_info=False, stacklevel=2)
    # ok: python.log-injection
    app.logger.info("structured", extra={"user": q})
    # ok: python.log-injection
    current_app.logger.info("structured", extra={"user": q})

    # Look-alike calls on non-logger objects MUST stay quiet.
    # ok: python.log-injection
    _ = math.log(float(q))
    # ok: python.log-injection
    _ = math.log(q)
    # ok: python.log-injection
    _ = cmath.log(q)
    # ok: python.log-injection
    warnings.warn(q)
    # ok: python.log-injection
    redis_client.info(q)
    # ok: python.log-injection
    redis_client.debug(q)
    # ok: python.log-injection
    redis_client.warning(q)
    # ok: python.log-injection
    redis_client.error(q)
    # ok: python.log-injection
    redis_client.log(logging.INFO, q)
    # ok: python.log-injection
    redis_client.getChild("sub").info(q)
    # ok: python.log-injection
    redis_client.getChild("sub").log(logging.INFO, q)
    # ok: python.log-injection
    fake_app.logger.info(q)
    # ok: python.log-injection
    fake_app.logger.log(logging.INFO, q)
    return "ok"


# --- Django: function-based and class-based views, ORM read lookups, and scalar-typed params ---

def django_fbv_unsafe(request, slug):
    q = request.GET.get("q", "")
    post_val = request.POST["note"]
    cookie = request.COOKIES["session"]
    ua = request.META["HTTP_USER_AGENT"]
    hdr = request.headers["X-Client"]
    body = request.body.decode("utf-8")
    path = request.path
    full_path = request.get_full_path()
    # ruleid: python.log-injection
    logger.info("django get=%s", q)
    # ruleid: python.log-injection
    logger.warning(f"django post={post_val}")
    # ruleid: python.log-injection
    logger.error("django cookie=%s", cookie)
    # ruleid: python.log-injection
    logger.info("django ua=%s", ua)
    # ruleid: python.log-injection
    logger.info("django hdr=%s", hdr)
    # ruleid: python.log-injection
    logger.info("django body=%s", body)
    # ruleid: python.log-injection
    logger.info("django path=%s", path)
    # ruleid: python.log-injection
    logger.info("django full_path=%s", full_path)
    # ruleid: python.log-injection
    logger.info("django slug=%s", slug)
    # ruleid: python.log-injection
    logger.info("django slice=%s", request.GET["q"][:30])

    # Django ORM read-only lookups return stored DB records, not raw request input.
    row = Order.objects.get(slug=q)
    # ok: python.log-injection
    logger.info("orm get=%s", row.title)
    rows = Order.objects.filter(slug=q).order_by("id")
    # ok: python.log-injection
    logger.info("orm filter=%s", rows)
    others = Order.objects.exclude(slug=q)
    # ok: python.log-injection
    logger.info("orm exclude=%s", others)

    # Django messages framework is NOT logging.
    # ok: python.log-injection
    messages.info(request, q)
    # ok: python.log-injection
    messages.warning(request, post_val)
    # ok: python.log-injection
    messages.error(request, slug)
    # Django request extra= metadata is structured context.
    # ok: python.log-injection
    logger.warning("bad request", extra={"request": request, "slug": slug})
    return HttpResponse("ok")


def django_scalar_typed_view(
    request,
    item_id: int,
    opt_id: None | int,
    uid: uuid.UUID,
    since: datetime.datetime | None = None,
):
    # ok: python.log-injection
    logger.info("typed scalars=%s %s %s %s", item_id, opt_id, uid, since)
    return HttpResponse("ok")


def django_scalar_reassigned_view(request, item_id: int):
    item_id = request.GET["raw"]
    # ruleid: python.log-injection
    logger.info("reassigned scalar=%s", item_id)
    return HttpResponse("ok")


class DjangoOrderView(View):
    def get(self, request, order_slug):
        ref = self.request.GET["ref"]
        kw = self.kwargs["order_slug"]
        # ruleid: python.log-injection
        logger.info("cbv ref=%s", ref)
        # ruleid: python.log-injection
        logger.warning("cbv kw=%s", kw)
        # ruleid: python.log-injection
        logger.error("cbv slug=%s", order_slug)
        # ok: python.log-injection
        logger.info("cbv safe=%r", ref)
        return HttpResponse("ok")

    def post(self, request, order_slug):
        payload = json.loads(request.body)
        # ruleid: python.log-injection
        logging.info("cbv post=%s", payload["note"])
        return HttpResponse("ok")


# --- FastAPI: path/query/body params and safe annotated/Depends params ---

@api.get("/fastapi/items/{item_slug}")
def fastapi_get(
    item_slug: str,
    item_id: int,
    ratio: float,
    active: bool,
    settings: Settings = Depends(get_settings),
    sec: Settings = Security(get_settings),
    ann_dep: Annotated[Settings, Depends(get_settings)] = None,
    ann_int: Annotated[int, "meta"] = 1,
    ann_uuid: Annotated[uuid.UUID, Query()] = None,
    alias_dep: SettingsDep = None,
    alias_sec: SecurityDep = None,
):
    # ruleid: python.log-injection
    logger.info("fastapi slug=%s", item_slug)
    # ruleid: python.log-injection
    logger.warning(f"fastapi slice={item_slug[:16]}")
    # ok: python.log-injection
    logger.info("fastapi int=%s", item_id)
    # ok: python.log-injection
    logger.info("fastapi float=%s", ratio)
    # ok: python.log-injection
    logger.info("fastapi bool=%s", active)
    # ok: python.log-injection
    logger.info("fastapi dep=%s", settings.env)
    # ok: python.log-injection
    logger.info("fastapi sec=%s", sec.env)
    # ok: python.log-injection
    logger.info("fastapi ann_dep=%s", ann_dep)
    # ok: python.log-injection
    logger.info("fastapi ann_int=%s", ann_int)
    # ok: python.log-injection
    logger.info("fastapi ann_uuid=%s", ann_uuid)
    # ok: python.log-injection
    logger.info("fastapi alias_dep=%s", alias_dep)
    # ok: python.log-injection
    logger.info("fastapi alias_sec=%s", alias_sec)
    return {"ok": True}


@api.post("/fastapi/items")
def fastapi_post(payload: ItemPayload):
    # ruleid: python.log-injection
    logger.info("fastapi body=%s", payload.title)
    # ok: python.log-injection
    logger.info("fastapi safe=%r", payload.note)
    return {"ok": True}


# --- Starlette / FastAPI middleware ---

class AuditMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        # ruleid: python.log-injection
        logger.info("mw url=%s", request.url)
        # ruleid: python.log-injection
        logger.info("mw header=%s", request.headers.get("user-agent"))
        # ruleid: python.log-injection
        logger.info("mw path_slice=%s", request.url.path[1:])
        # ok: python.log-injection
        logger.info("mw scheme=%s port=%s secure=%s", request.url.scheme, request.url.port, request.url.is_secure)
        return await call_next(request)


@api.middleware("http")
async def http_audit_middleware(request, call_next):
    # ruleid: python.log-injection
    logger.warning("http mw query=%s", request.query_params.get("q"))
    # ok: python.log-injection
    logger.info("http mw safe=%r", request.url.path)
    return await call_next(request)


# --- Non-handler helper and unittest.mock.patch collision guard ---

def background_worker(job_name):
    # ok: python.log-injection
    logger.info("worker job=%s", job_name)


@mock.patch("builtins.print")
def helper_decorated_with_mock_patch(mock_print):
    # ok: python.log-injection
    logger.info("mocked=%s", mock_print)
    # ok: python.log-injection
    logger.log(logging.INFO, "mocked=%s", mock_print)


# --- Known limits (todoruleid / todook) ---

@app.route("/limits/untyped")
def limit_untyped_logger():
    u = request.args["u"]
    untyped = get_untyped_logger()
    # Untyped logger returned by a helper or imported from another module without a local
    # logging.getLogger()/LoggerAdapter binding or logging.Logger annotation is missed.
    # todoruleid: python.log-injection
    untyped.info("untyped=%s", u)
    # Two-hop child logger derived from a parent variable is missed to avoid quadratic scans.
    child_two_hop = logger.getChild("sub")
    # todoruleid: python.log-injection
    child_two_hop.info("two_hop_child=%s", u)
    # todoruleid: python.log-injection
    logger.getChild("sub").info("two_hop_inline=%s", u)
    return "ok"


@app.route("/limits/slice-reassigned")
def limit_slice_reassigned():
    q = request.args["q"]
    q = q.strip()
    # Shared Python source block limit: slice of a variable reassigned after reading request data.
    # todoruleid: python.log-injection
    logger.info("reassigned_slice=%s", q[:20])
    # Shared Python source block limit: slice of an expression built from request data.
    # todoruleid: python.log-injection
    logger.info("expr_slice=%s", (request.args["q"] + "x")[:20])
    return "ok"


@app.route("/limits/membership")
def limit_membership_guard():
    ev = request.args["ev"]
    if ev not in ALLOWED_SET:
        return "bad", 400
    # Membership checks (`if x not in ALLOWED_SET`) are not recognised as allow-lists.
    # todook: python.log-injection
    logger.info("membership=%s", ev)
    return "ok"


@app.route("/limits/typed-converter/<int:order_id>")
def limit_flask_typed_converter(order_id):
    # Shared Python source block limit: Flask URL converters live in the route string.
    # todook: python.log-injection
    logger.info("order=%s", order_id)
    return "ok"


def limit_non_view_named_request(request, label):
    # Shared Python source block limit: in a Django module a function whose first param is
    # `request` has its later parameters treated as URL arguments.
    # todook: python.log-injection
    logger.info("label=%s", label)


@app.route("/limits/dict-taint")
def limit_dict_taint():
    d = {"const": "ok"}
    d["k"] = request.args["u"]
    # Shared Python source block limit: item assignment taints the dict for the rest of the function.
    # todook: python.log-injection
    logger.info("const=%s", d.get("const"))
    return "ok"


@app.route("/limits/sequential-replace")
def limit_sequential_replace():
    u = request.args["u"]
    safe = u.replace("\r", "")
    safe = safe.replace("\n", "")
    # Two-statement sequential .replace() across reassignments is not tracked as combined CR+LF stripping.
    # todook: python.log-injection
    logger.info("seq=%s", safe)
    return "ok"


@app.route("/limits/opaque-db-helper")
def limit_opaque_db_helper():
    key = request.args["key"]
    record = fetch_stored_record(key)
    # Opaque cross-file lookup helpers propagate taint from the lookup key to the returned record.
    # todook: python.log-injection
    logger.info("record=%s", record.id)
    return "ok"


@app.route("/limits/mixed-format")
def limit_mixed_format():
    q = request.args["q"]
    # Format arguments are not matched per positional index: %r slot next to constant %s slot is reported.
    # todook: python.log-injection
    logger.info("user=%r action=%s", q, "const")
    # Chained replace where the first replacement feeds the second target is also reported.
    # todook: python.log-injection
    logger.info(q.replace("\r", "\n").replace("\n", " "))
    return "ok"
