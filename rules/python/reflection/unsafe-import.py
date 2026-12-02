import builtins
import importlib
from importlib import import_module
import json
from typing import Annotated
from unittest import mock

from django.http import HttpResponse, JsonResponse
from django.utils.module_loading import import_string
import django.utils.module_loading
from django.views import View
from fastapi import Depends, FastAPI, Path, Query, Request
from flask import Flask, request
from pydantic import BaseModel
from starlette.middleware.base import BaseHTTPMiddleware

app = Flask(__name__)
api = FastAPI()

ALLOWED_PLUGINS = {
    "pdf": "myapp.plugins.pdf",
    "csv": "myapp.plugins.csv",
}
ALLOWED_ACTIONS = {
    "export": "run_export",
    "preview": "run_preview",
}
DYNAMIC_PLUGINS = {"pdf": "myapp.plugins.pdf"}
DEFAULT_PACKAGE = "myapp.plugins"


class Exporter:
    def run_export(self):
        return "exported"

    def run_preview(self):
        return "preview"


class UserModel:
    name = "alice"
    email = "alice@example.com"


HANDLERS = {
    "export": Exporter().run_export,
    "preview": Exporter().run_preview,
}


class CustomLoader:
    def import_module(self, name):
        return name

    def import_string(self, path):
        return path


def default_action():
    return "default"


# Flask: importlib.import_module, __import__, import_string, callable getattr.
@app.route("/plugin/<name>")
def flask_import_unsafe(name):
    mod_arg = request.args["mod"]
    body = request.get_json()
    # ruleid: python.unsafe-import
    m1 = importlib.import_module(mod_arg)
    # ruleid: python.unsafe-import
    m2 = importlib.import_module(f"myapp.plugins.{name}")
    # ruleid: python.unsafe-import
    m3 = importlib.import_module(name=request.form["plugin"])
    # ruleid: python.unsafe-import
    m4 = import_module(request.headers["X-Plugin"])
    # Relative import_module with request-controlled package.
    # ruleid: python.unsafe-import
    m4b = importlib.import_module(".handler", mod_arg)
    # ruleid: python.unsafe-import
    m4c = importlib.import_module(".handler", package=request.args["pkg"])
    # ruleid: python.unsafe-import
    m4d = importlib.import_module(name=".handler", package=request.form["pkg"])
    # ruleid: python.unsafe-import
    m4e = importlib.import_module(package=request.args["pkg"], name=".handler")
    # ruleid: python.unsafe-import
    m5 = __import__(request.cookies["mod"])
    # ruleid: python.unsafe-import
    m6 = __import__(name=body["module"])
    # ruleid: python.unsafe-import
    m7 = builtins.__import__(mod_arg)
    # ruleid: python.unsafe-import
    m8 = builtins.__import__(name=mod_arg)
    # ruleid: python.unsafe-import
    m9 = import_string(request.args["cls"])
    # ruleid: python.unsafe-import
    m10 = django.utils.module_loading.import_string(dotted_path=request.form["dotted"])
    return str((m1, m2, m3, m4, m4b, m4c, m4d, m4e, m5, m6, m7, m8, m9, m10))


@app.route("/dispatch/<action>")
def flask_getattr_unsafe(action):
    exp = Exporter()
    # Direct callable dispatch via getattr(obj, x)(...).
    # ruleid: python.unsafe-import
    a1 = getattr(exp, action)()
    # ruleid: python.unsafe-import
    a2 = getattr(exp, request.args["op"], default_action)()
    # Assigned to a variable and called later in the same function.
    # ruleid: python.unsafe-import
    fn = getattr(exp, request.form["handler"])
    a3 = fn()
    # ruleid: python.unsafe-import
    fn2 = getattr(exp, request.args["fallback"], default_action)
    if callable(fn2):
        a4 = fn2()
    else:
        a4 = None
    # Dict propagator and mutated table are still tainted.
    bag = {"k": "v"}
    bag["m"] = request.args["m"]
    # ruleid: python.unsafe-import
    m1 = importlib.import_module(bag.get("m"))
    # ruleid: python.unsafe-import
    m2 = importlib.import_module(DYNAMIC_PLUGINS[action])
    # Slicing request data.
    # ruleid: python.unsafe-import
    m3 = importlib.import_module(request.args["m"][:40])
    return str((a1, a2, a3, a4, m1, m2, m3))


@app.post("/plugins")
def register_plugin():
    DYNAMIC_PLUGINS[request.form["k"]] = request.form["v"]
    return "ok"


# Flask: safe forms (constants, allow-lists, package= with constant name, non-called getattr data
# reads, look-alikes, numeric conversions, tainted receiver with constant attribute name).
@app.route("/safe/<kind>")
def flask_safe(kind):
    q = request.args["q"]
    exp = Exporter()
    user = UserModel()
    loader = CustomLoader()
    # Constant module and attribute names.
    # ok: python.unsafe-import
    s1 = importlib.import_module("myapp.plugins.pdf")
    # ok: python.unsafe-import
    s2 = importlib.import_module(".handler", package=DEFAULT_PACKAGE)
    # Absolute import_module ignores package=.
    # ok: python.unsafe-import
    s2b = importlib.import_module("json", package=q)
    # ok: python.unsafe-import
    s2c = importlib.import_module("json", q)
    # ok: python.unsafe-import
    s3 = __import__("myapp.plugins.pdf")
    # ok: python.unsafe-import
    s4 = import_string("myapp.handlers.DefaultHandler")
    # ok: python.unsafe-import
    s5 = getattr(exp, "run_export")()
    # Allow-list dict lookups.
    # ok: python.unsafe-import
    s6 = importlib.import_module(ALLOWED_PLUGINS[kind])
    # ok: python.unsafe-import
    s7 = importlib.import_module(ALLOWED_PLUGINS.get(kind, "myapp.plugins.pdf"))
    # ok: python.unsafe-import
    s8 = import_string(ALLOWED_PLUGINS.get(kind, ALLOWED_PLUGINS["pdf"]))
    # ok: python.unsafe-import
    s9 = getattr(exp, ALLOWED_ACTIONS[kind])()
    # ok: python.unsafe-import
    s10 = HANDLERS[kind]()
    # Harmless non-called getattr data/model field reads must NOT be reported.
    # ok: python.unsafe-import
    s11 = getattr(user, q, "")
    field_val = getattr(user, kind, None)
    # ok: python.unsafe-import
    s12 = str(field_val)
    # Variable assigned from getattr, then overwritten before being called.
    # ok: python.unsafe-import
    cb = getattr(user, q, "")
    cb = default_action
    s13 = cb()
    # Tainted receiver object with constant method name is not unsafe reflection.
    # ok: python.unsafe-import
    s14 = getattr(q, "strip")()
    # Numeric conversion.
    # ok: python.unsafe-import
    s15 = importlib.import_module("myapp.v%d" % int(q))
    # Look-alikes on non-stdlib objects.
    # ok: python.unsafe-import
    s16 = loader.import_module(q)
    # ok: python.unsafe-import
    s17 = loader.import_string(q)
    return str((s1, s2, s2b, s2c, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12, s13, s14, s15, s16, s17))


# Django: function-based views, URL args, JSON body, class-based views.
def django_import_unsafe(request, plugin):
    payload = json.loads(request.body)
    exp = Exporter()
    # ruleid: python.unsafe-import
    a = importlib.import_module(request.GET["mod"])
    # ruleid: python.unsafe-import
    b = import_string(plugin)
    # ruleid: python.unsafe-import
    c = __import__(payload["pkg"])
    # ruleid: python.unsafe-import
    d = getattr(exp, request.POST["action"])()
    # Harmless model field read in Django view.
    # ok: python.unsafe-import
    e = getattr(UserModel(), request.GET["field"], "")
    return JsonResponse({"ok": bool((a, b, c, d, e))})


class PluginView(View):
    def post(self, request):
        # ruleid: python.unsafe-import
        mod = importlib.import_module(self.request.POST["mod"])
        # ok: python.unsafe-import
        safe = importlib.import_module(ALLOWED_PLUGINS.get(self.request.POST["mod"], "myapp.plugins.pdf"))
        return HttpResponse(str((mod, safe)))


# FastAPI and Starlette middleware.
class PluginRequest(BaseModel):
    module_name: str
    action: str


def get_default_plugin():
    return "myapp.plugins.pdf"


PluginDep = Annotated[str, Depends(get_default_plugin)]


@api.post("/plugins/{kind}")
async def fastapi_import(
    kind: str,
    body: PluginRequest,
    request: Request,
    version: Annotated[int, Path()] = 1,
    default_mod: PluginDep = "myapp.plugins.pdf",
    dep_mod: str = Depends(get_default_plugin),
):
    exp = Exporter()
    # ruleid: python.unsafe-import
    a = importlib.import_module(body.module_name)
    # ruleid: python.unsafe-import
    b = import_string(f"myapp.{kind}")
    # ruleid: python.unsafe-import
    c = getattr(exp, body.action)()
    # ruleid: python.unsafe-import
    d = __import__(request.query_params["m"])
    # Dependencies and int params are safe.
    # ok: python.unsafe-import
    s1 = importlib.import_module(default_mod)
    # ok: python.unsafe-import
    s2 = importlib.import_module(dep_mod)
    # ok: python.unsafe-import
    s3 = importlib.import_module(f"myapp.v{version}")
    return {"ok": bool((a, b, c, d, s1, s2, s3))}


class DispatchMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, incoming, call_next):
        # ruleid: python.unsafe-import
        importlib.import_module(incoming.headers["X-Backend"])
        return await call_next(incoming)


@api.middleware("http")
async def dispatch_http_middleware(incoming, call_next):
    # ruleid: python.unsafe-import
    import_string(incoming.query_params["handler"])
    return await call_next(incoming)


# Non-handler helper: parameters are not HTTP request data.
def load_plugin(name: str):
    # ok: python.unsafe-import
    return importlib.import_module(name)


# Unit test decorated with @mock.patch (not an HTTP PATCH route decorator).
@mock.patch("myapp.service.send")
def test_dispatch_helper(mock_send, action_name, mod_name):
    # ok: python.unsafe-import
    fn = getattr(Exporter(), action_name)
    # ok: python.unsafe-import
    mod = importlib.import_module(mod_name)
    return (fn(), mod)


# Known limits: membership check allow-list is not recognised; indirect callable dispatch across
# a helper function is not followed.
@app.route("/membership")
def membership_check():
    name = request.args["name"]
    if name not in ("pdf", "csv"):
        return "bad", 400
    # todook: python.unsafe-import
    return str(importlib.import_module(f"myapp.plugins.{name}"))


def invoke_callable(cb):
    return cb()


@app.route("/indirect-getattr")
def indirect_getattr():
    fn = getattr(Exporter(), request.args["op"])
    # todoruleid: python.unsafe-import
    return str(invoke_callable(fn))
