from starlette.middleware.base import BaseHTTPMiddleware
from starlette.templating import Jinja2Templates as StarletteJinja2Templates
import json
import string
from typing import Annotated

import jinja2
from jinja2.nativetypes import NativeEnvironment
from jinja2.sandbox import ImmutableSandboxedEnvironment, SandboxedEnvironment
import mako.template
from mako.lookup import TemplateLookup
from mako.template import Template as MakoTemplate
from django.http import HttpResponse
from django.shortcuts import render
from django.template import Context, Engine, Template, engines
from django.views import View
from fastapi import Depends, FastAPI, Path, Query, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from flask import Flask, current_app, render_template, render_template_string, request, stream_template_string
from markupsafe import escape
from pydantic import BaseModel

app = Flask(__name__)
api = FastAPI()
templates = Jinja2Templates(directory="templates")
env = jinja2.Environment(autoescape=True)
sandbox = SandboxedEnvironment(autoescape=True)

GREETINGS = {
    # One greeting per language; the request only picks one.
    "en": "Hello {{ name }}!",
    "de": "Hallo {{ name }}!",  # the default
}
LAYOUTS = {"card": ("<div>", "{{ body }}", "</div>"), "plain": ["{{ body }}"]}
PAGE = "<h1>{{ title }}</h1>"
# A nested table is not recognised as an allow-list.
NESTED_GREETINGS = {"formal": {"en": "Dear {{ name }}"}}
# Changed later by a view, so not an allow-list.
SNIPPETS = {"footer": "<footer>{{ year }}</footer>"}


# Flask: query strings, form fields, JSON bodies, headers, cookies, URL variables.
@app.route("/hello")
def hello():
    name = request.args.get("name", "world")
    # ruleid: python.template-injection
    return render_template_string("<p>Hello " + name + "!</p>")


@app.route("/greet/<name>")
def greet(name):
    # ruleid: python.template-injection
    return render_template_string(f"<h1>Welcome, {name}</h1>")


@app.post("/preview")
def preview():
    body = request.get_json()
    # ruleid: python.template-injection
    html = render_template_string(body["template"], user="guest")
    # ruleid: python.template-injection
    stream = stream_template_string(source=request.form["tpl"])
    return html


@app.route("/error")
def error():
    # ruleid: python.template-injection
    return render_template_string("<p>Not found: %s</p>" % request.headers["Referer"]), 404


@app.route("/banner")
def banner():
    # HTML escaping does not touch the template's {{ }} delimiters.
    # ruleid: python.template-injection
    return render_template_string("<div>{}</div>".format(escape(request.cookies["banner"])))


@app.route("/mail")
def mail():
    tpl = request.args["tpl"]
    # ruleid: python.template-injection
    t = jinja2.Template(tpl)
    # ruleid: python.template-injection
    a = env.from_string(tpl)
    # ruleid: python.template-injection
    b = jinja2.Environment().from_string(source=request.args["subject"])
    # ruleid: python.template-injection
    c = current_app.jinja_env.from_string(tpl)
    # ruleid: python.template-injection
    d = app.jinja_env.from_string("{% extends 'base.html' %}" + tpl)
    # ruleid: python.template-injection
    e = NativeEnvironment().from_string(request.args["expr"])
    return t.render() + a.render() + b.render() + c.render() + d.render() + str(e.render())


@app.route("/report")
def report():
    local_env = jinja2.Environment(loader=jinja2.FileSystemLoader("templates"))
    # ruleid: python.template-injection
    return local_env.from_string(request.values["layout"]).render(rows=[])


# Flask: request data as context, constants, the sandbox, allow-lists, look-alikes.
@app.route("/hello-safe")
def hello_safe():
    name = request.args.get("name", "world")
    # ok: python.template-injection
    a = render_template_string("<p>Hello {{ name }}!</p>", name=name)
    # ok: python.template-injection
    b = render_template_string(PAGE, title=request.args["title"], **request.args)
    # ok: python.template-injection
    c = render_template("hello.html", name=name)
    # ok: python.template-injection
    d = jinja2.Template("Hello {{ name }}").render(name=name)
    # ok: python.template-injection
    e = env.from_string("{{ greeting }}, {{ name }}").render(greeting=request.args["g"], name=name)
    # ok: python.template-injection
    f = render_template_string("<p>Page %d</p>" % int(request.args["page"]))
    return a + b + c + d + e + f


@app.route("/sandbox")
def sandboxed():
    # ok: python.template-injection
    a = sandbox.from_string(request.args["tpl"]).render(user="guest")
    # ok: python.template-injection
    b = SandboxedEnvironment().from_string(request.form["tpl"]).render()
    # ok: python.template-injection
    c = ImmutableSandboxedEnvironment().from_string(request.get_json()["tpl"]).render()
    return a + b + c


@app.route("/greeting/<lang>")
def greeting(lang):
    # ok: python.template-injection
    a = render_template_string(GREETINGS.get(lang, GREETINGS["de"]), name=request.args["n"])
    # ok: python.template-injection
    b = render_template_string("".join(LAYOUTS[lang]), body=request.args["b"])
    # ok: python.template-injection
    c = render_template_string(GREETINGS[lang] if lang in GREETINGS else PAGE, name="x")
    # ruleid: python.template-injection
    d = render_template_string(GREETINGS.get(lang, request.args["fallback"]))
    # A constant key with request data as the default.
    fallbacks = {"unused": ""}
    default_choice = fallbacks.get("de", request.args["fallback"])
    # ruleid: python.template-injection
    d3 = render_template_string(default_choice)
    texts = {"hello": "Hello"}
    texts.get(lang, request.args["fallback"])
    # A get() with request data as its key or default makes the dict request data for the rest
    # of the function, so a later lookup of a constant entry is reported.
    # todook: python.template-injection
    d2 = render_template_string(texts.get("hello"))
    # Request data written into a dict and read back through get(), and a pop() or setdefault()
    # whose key or default is request data.
    written = {"default": "Hello"}
    written["custom"] = request.args["o"]
    # ruleid: python.template-injection
    render_template_string(written.get("custom"))
    popped = {"default": "Hello"}
    # ruleid: python.template-injection
    render_template_string(popped.pop(request.args["o"]))
    pop_default = {"default": "Hello"}
    # ruleid: python.template-injection
    render_template_string(pop_default.pop("custom", request.args["o"]))
    set_key = {"default": "Hello"}
    # ruleid: python.template-injection
    render_template_string(set_key.setdefault(request.args["o"]))
    set_default = {"default": "Hello"}
    # ruleid: python.template-injection
    render_template_string(set_default.setdefault("custom", request.args["o"]))
    # An item set to request data makes the dict request data for the rest of the function too.
    # todook: python.template-injection
    render_template_string(written.get("default"))
    # get() by request data on a table that request data changes elsewhere in the file.
    stored_choice = SNIPPETS.get(lang)
    # ruleid: python.template-injection
    e2 = render_template_string(stored_choice, year=2026)
    # ruleid: python.template-injection
    e = render_template_string(SNIPPETS[lang], year=2026)
    # todook: python.template-injection
    f = render_template_string(NESTED_GREETINGS["formal"][lang], name="x")
    DEFAULT_GREETING = request.args["greeting"]
    # ruleid: python.template-injection
    g = render_template_string(GREETINGS.get(lang, DEFAULT_GREETING))
    return a + b + c + d + e + f + g


@app.post("/snippets")
def add_snippet():
    SNIPPETS[request.form["name"]] = request.form["body"]
    return "ok"


# Look-alikes: string.Template only substitutes $names; a template name picks a file of the
# app's own template folder; from_string() of another library.
@app.route("/lookalikes")
def lookalikes():
    # ok: python.template-injection
    a = string.Template(request.args["fmt"]).safe_substitute(name="x")
    # ok: python.template-injection
    b = render_template(request.args["page"] + ".html")
    # ok: python.template-injection
    c = env.get_template(request.args["page"]).render()
    # ok: python.template-injection
    d = json_schema.from_string(request.args["schema"])
    return a + b + c + str(d)


json_schema = None


# A membership check against an allow-list is not recognised.
@app.route("/theme")
def theme():
    t = request.args["theme"]
    if t not in ("light", "dark"):
        return "bad", 400
    # todook: python.template-injection
    return render_template_string("<body class='" + t + "'>{{ body }}</body>", body="x")


# A slice of request data: OpenGrep does not carry taint through a slice, so the rule takes a
# slice of a request value (in place or through a variable) or of a view parameter as request
# data itself. A slice of a value built from request data is missed.
@app.route("/short")
def short():
    tpl = request.args["tpl"]
    # ruleid: python.template-injection
    render_template_string(tpl[:200])
    # todoruleid: python.template-injection
    render_template_string(("<p>" + request.args["tpl"])[:200])
    trimmed = request.args["tpl"]
    trimmed = trimmed.strip()
    # todoruleid: python.template-injection
    render_template_string(trimmed[:200])
    # ruleid: python.template-injection
    return render_template_string(request.args["tpl"][:200])


# An environment received as a parameter or built by a helper is not known to be Jinja's.
def build_env():
    return jinja2.Environment()


@app.route("/helper-env")
def helper_env():
    helper = build_env()
    # todoruleid: python.template-injection
    return helper.from_string(request.args["tpl"]).render()


def render_with(given_env):
    # todoruleid: python.template-injection
    return given_env.from_string(request.args["tpl"]).render()


# Flask typed converter: the rule cannot see that <int:n> is an int.
@app.route("/count/<int:n>")
def count(n):
    # todook: python.template-injection
    return render_template_string("<p>%s items</p>" % n)


# A Flask view parameter annotated int is not a source, although Flask passes a str for a
# <name> rule without a converter.
@app.route("/legacy/<legacy_tpl>")
def legacy(legacy_tpl: int):
    # todoruleid: python.template-injection
    return render_template_string(legacy_tpl)


# Django: GET, POST, body, URL arguments, class-based views.
def django_hello(request):
    # ruleid: python.template-injection
    t = Template("<p>Hello " + request.GET["name"] + "</p>")
    return HttpResponse(t.render(Context({})))


def django_page(request, slug):
    payload = json.loads(request.body)
    # ruleid: python.template-injection
    a = engines["django"].from_string(payload["template"])
    django_engine = engines["jinja2"]
    # ruleid: python.template-injection
    b = django_engine.from_string("<h1>%s</h1>" % slug)
    # ruleid: python.template-injection
    c = Engine.get_default().from_string(request.POST["tpl"])
    return HttpResponse(a.render({}) + b.render({}) + c.render(Context({})))


class PreviewView(View):
    def post(self, request):
        engine = Engine(debug=False)
        # ruleid: python.template-injection
        t = engine.from_string(self.request.POST["template"])
        return HttpResponse(t.render(Context({})))


def django_safe(request):
    # ok: python.template-injection
    a = Template("<p>Hello {{ name }}</p>").render(Context({"name": request.GET["name"]}))
    # ok: python.template-injection
    b = engines["django"].from_string("{{ q }}").render({"q": request.GET.get("q")})
    # ok: python.template-injection
    c = render(request, "page.html", {"q": request.GET.get("q")})
    return HttpResponse(a + b + c.content.decode())


# path("count/<int:pk>/", views.django_count): the converter is in urls.py.
def django_count(request, pk):
    # todook: python.template-injection
    return HttpResponse(Template("<p>%s</p>" % pk).render(Context({})))


# A function named like a class-based view's handler (get, post, ...) that takes (self, request,
# ...) is taken for one also outside a class: its parameters after request count as URL arguments.
def get(self, request, pk):
    # todook: python.template-injection
    return HttpResponse(Template("<p>%s</p>" % pk).render(Context({})))


# A default value: Django passes the URL value when the pattern captures one.
def django_default(request, layout="plain"):
    # todook: python.template-injection
    return HttpResponse(Template(layout).render(Context({})))


# Helpers whose first parameter is named request look like views: other parameters count as URL
# arguments, and an outgoing request (an HTTP client's) has its headers taken as request data.
def render_for(request, source):
    # todook: python.template-injection
    return Template(source).render(Context({}))


def render_header(request):
    # todook: python.template-injection
    return Template(request.headers["X-Template"]).render(Context({}))


# FastAPI: query and path parameters, bodies, the Request object, Jinja2Templates.env.
class Message(BaseModel):
    subject: str
    body: str


@api.post("/messages/{kind}", response_class=HTMLResponse)
async def message(kind: str, msg: Message, request: Request, signature: str = ""):
    # ruleid: python.template-injection
    a = templates.env.from_string(msg.body).render()
    # ruleid: python.template-injection
    b = jinja2.Template("{% block x %}" + kind + "{% endblock %}").render()
    # ruleid: python.template-injection
    c = jinja2.Template(signature).render()
    form = await request.form()
    # ruleid: python.template-injection
    d = templates.env.from_string(form["footer"]).render()
    # ok: python.template-injection
    e = templates.TemplateResponse(request, "message.html", {"subject": msg.subject, "kind": kind})
    return a + b + c + d


class Settings(BaseModel):
    footer: str = "<footer>{{ year }}</footer>"


def get_settings():
    return Settings()


SettingsDep = Annotated[Settings, Depends(get_settings)]


@api.get("/footer/{year}", response_class=HTMLResponse)
async def footer(
    year: Annotated[int, Path()],
    settings: SettingsDep,
    other: Annotated[Settings, Depends(get_settings)],
    legacy: Settings = Depends(get_settings),
    title: Annotated[str, Query()] = "",
):
    # ok: python.template-injection
    a = jinja2.Template(settings.footer).render(year=year)
    # ok: python.template-injection
    b = jinja2.Template(other.footer + legacy.footer).render(year=year)
    # ok: python.template-injection
    c = jinja2.Template("<p>" + str(year) + "</p>").render()
    # ruleid: python.template-injection
    d = jinja2.Template("<title>" + title + "</title>").render()
    return a + b + c + d


# Middleware runs for every request and is not a view: a Starlette BaseHTTPMiddleware's
# dispatch() and a FastAPI @app.middleware("http") function.
class BannerMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, incoming, call_next):
        # ruleid: python.template-injection
        jinja2.Template(incoming.query_params["q"])
        # ruleid: python.template-injection
        jinja2.Template(incoming.path_params["item"])
        # ruleid: python.template-injection
        jinja2.Template(incoming.headers["X-Value"])
        # ruleid: python.template-injection
        jinja2.Template(incoming.cookies["value"])
        # ruleid: python.template-injection
        jinja2.Template(incoming.url.query)
        # ruleid: python.template-injection
        jinja2.Template(str(incoming.url))
        # ruleid: python.template-injection
        jinja2.Template(f"{incoming.url}")
        # ruleid: python.template-injection
        jinja2.Template(incoming.url.hostname)
        # ruleid: python.template-injection
        jinja2.Template((await incoming.body()).decode())
        # The scheme is http or https; the port is a number.
        # ok: python.template-injection
        jinja2.Template(incoming.url.scheme)
        # ok: python.template-injection
        jinja2.Template(str(incoming.url.port))
        # ok: python.template-injection
        jinja2.Template(str(incoming.url.is_secure))
        return await call_next(incoming)


@api.middleware("http")
async def banner_middleware(incoming, call_next):
    # ruleid: python.template-injection
    jinja2.Template(incoming.url.path)
    # ruleid: python.template-injection
    jinja2.Template(incoming.url.path[1:])
    # ruleid: python.template-injection
    jinja2.Template(incoming.url.path[:64])
    # ruleid: python.template-injection
    jinja2.Template(incoming.url.path[1:64])
    # ruleid: python.template-injection
    jinja2.Template((await incoming.json())["value"])
    # ruleid: python.template-injection
    jinja2.Template((await incoming.form())["value"])
    async for chunk in incoming.stream():
        # ruleid: python.template-injection
        jinja2.Template(chunk.decode())
    # A slice of a middleware value other than the path, in place or through a variable, is
    # missed.
    # todoruleid: python.template-injection
    jinja2.Template(incoming.query_params["q"][:40])
    return await call_next(incoming)


# Not middleware: a dispatch() method of a class that is not a BaseHTTPMiddleware.
class BannerRouter:
    async def dispatch(self, incoming, call_next):
        # ok: python.template-injection
        jinja2.Template(incoming.query_params["q"])
        # ok: python.template-injection
        jinja2.Template(incoming.url.path)
        # ok: python.template-injection
        jinja2.Template(incoming.url.query)
        # ok: python.template-injection
        jinja2.Template(str(incoming.url))
        # ok: python.template-injection
        jinja2.Template(incoming.url.hostname)
        async for chunk in incoming.stream():
            # ok: python.template-injection
            jinja2.Template(chunk.decode())
        # ok: python.template-injection
        jinja2.Template(incoming.path_params["item"])
        # ok: python.template-injection
        jinja2.Template(incoming.headers["X-Value"])
        # ok: python.template-injection
        jinja2.Template(incoming.cookies["value"])
        # ok: python.template-injection
        jinja2.Template((await incoming.json())["value"])
        # ok: python.template-injection
        jinja2.Template((await incoming.body()).decode())
        # ok: python.template-injection
        jinja2.Template((await incoming.form())["value"])
        # ok: python.template-injection
        jinja2.Template(incoming.url.path[1:])
        # ok: python.template-injection
        jinja2.Template(incoming.url.path[:64])
        # ok: python.template-injection
        jinja2.Template(incoming.url.path[1:64])


# A Flask before_request hook reads flask.request.
@app.before_request
def banner_hook():
    # ruleid: python.template-injection
    jinja2.Template(request.args["q"])


# Mako: Template(text, ...) and Template(text=...) with request data as the template source.
mako_lookup = TemplateLookup(directories=["templates"])


@app.post("/mako")
def mako_views():
    body = request.get_json()
    # ruleid: python.template-injection
    a = mako.template.Template(request.args["tpl"]).render()
    # ruleid: python.template-injection
    b = MakoTemplate("Hello " + request.form["name"]).render()
    # ruleid: python.template-injection
    c = mako.template.Template(text=request.args["tpl"]).render()
    # ruleid: python.template-injection
    d = MakoTemplate(text=f"<p>{body['tpl']}</p>", default_filters=["h"]).render()
    return a + b + c + d


@app.route("/mako-safe/<lang>")
def mako_safe(lang):
    name = request.args.get("name", "world")
    # Constant template text with request data passed to .render().
    # ok: python.template-injection
    a = MakoTemplate("Hello ${name}").render(name=name)
    # ok: python.template-injection
    b = mako.template.Template(text="Hello ${name}").render(name=name)
    # filename= loads a file (path traversal / LFI if tainted), not inline template source.
    # ok: python.template-injection
    c = MakoTemplate(filename="hello.mako").render(name=name)
    # ok: python.template-injection
    d = mako.template.Template(filename=request.args["path"]).render()
    # ok: python.template-injection
    e = MakoTemplate(filename=request.args["path"], uri=request.args["uri"]).render()
    # ok: python.template-injection
    f = MakoTemplate(None, filename=request.args["path"]).render()
    # ok: python.template-injection
    g = mako_lookup.get_template("hello.mako").render(name=name)
    # ok: python.template-injection
    h = MakoTemplate(GREETINGS.get(lang, PAGE)).render(name=name)
    return a + b + c + d + e + f + g + h


def django_mako(request):
    # ruleid: python.template-injection
    a = MakoTemplate(request.GET["tpl"]).render()
    # ruleid: python.template-injection
    b = mako.template.Template(text=request.POST["tpl"]).render()
    # ok: python.template-injection
    c = MakoTemplate(filename="page.mako").render(q=request.GET.get("q"))
    return HttpResponse(a + b + c)


@api.post("/mako-api/{kind}", response_class=HTMLResponse)
async def fastapi_mako(kind: str, msg: Message):
    # ruleid: python.template-injection
    a = MakoTemplate(msg.body).render()
    # ruleid: python.template-injection
    b = mako.template.Template(text=kind).render()
    # ok: python.template-injection
    c = MakoTemplate("Hello ${subject}").render(subject=msg.subject)
    return a + b + c


# Jinja2 compile_expression(): untrusted expression source on Environment, NativeEnvironment,
# SandboxedEnvironment, ImmutableSandboxedEnvironment, app.jinja_env, and Jinja2Templates.env.
starlette_templates = StarletteJinja2Templates(directory="templates")
other_compiler = None


@app.post("/compile-expr")
def compile_expr_views():
    expr = request.args["expr"]
    native_env = NativeEnvironment()
    immut_env = ImmutableSandboxedEnvironment()
    # ruleid: python.template-injection
    a = env.compile_expression(expr)()
    # ruleid: python.template-injection
    b = jinja2.Environment().compile_expression(source=request.args["expr"])()
    # ruleid: python.template-injection
    c = NativeEnvironment().compile_expression(expr)()
    # ruleid: python.template-injection
    d = native_env.compile_expression(request.form["expr"])()
    # ruleid: python.template-injection
    e = sandbox.compile_expression(expr)()
    # ruleid: python.template-injection
    f = SandboxedEnvironment().compile_expression(request.form["expr"])()
    # ruleid: python.template-injection
    g = immut_env.compile_expression(expr)()
    # ruleid: python.template-injection
    h = ImmutableSandboxedEnvironment().compile_expression(expr)()
    # ruleid: python.template-injection
    i = app.jinja_env.compile_expression(expr)()
    # ruleid: python.template-injection
    j = current_app.jinja_env.compile_expression(expr)()
    # ruleid: python.template-injection
    k = starlette_templates.env.compile_expression(expr)()
    helper = build_env()
    # todoruleid: python.template-injection
    helper.compile_expression(expr)
    return str((a, b, c, d, e, f, g, h, i, j, k))


@app.route("/compile-expr-safe/<lang>")
def compile_expr_safe(lang):
    x = request.args["x"]
    # Constant expression with tainted values passed to the compiled callable.
    # ok: python.template-injection
    fn1 = env.compile_expression("a + b")
    r1 = fn1(a=x, b=1)
    # ok: python.template-injection
    fn2 = sandbox.compile_expression("val == 42")
    r2 = fn2(val=x)
    # ok: python.template-injection
    fn3 = env.compile_expression("a + b", undefined_to_none=bool(x))
    # ok: python.template-injection
    fn4 = env.compile_expression(undefined_to_none=x, source="a + b")
    # ok: python.template-injection
    fn5 = env.compile_expression(GREETINGS.get(lang, PAGE))
    # Look-alike: compile_expression on a non-Jinja object.
    # ok: python.template-injection
    r6 = other_compiler.compile_expression(x)
    return str((r1, r2, fn3, fn4, fn5, r6))


def django_compile_expr(request):
    # ruleid: python.template-injection
    a = env.compile_expression(request.GET["expr"])()
    # ruleid: python.template-injection
    b = sandbox.compile_expression(request.POST["expr"])()
    # ok: python.template-injection
    c = env.compile_expression("x == 1")(x=request.GET["x"])
    return HttpResponse(str((a, b, c)))


@api.post("/compile-expr-api/{kind}")
async def fastapi_compile_expr(kind: str, msg: Message):
    # ruleid: python.template-injection
    a = templates.env.compile_expression(msg.body)()
    # ruleid: python.template-injection
    b = sandbox.compile_expression(kind)()
    # ok: python.template-injection
    c = templates.env.compile_expression("x")(x=msg.subject)
    return {"a": a, "b": b, "c": c}


