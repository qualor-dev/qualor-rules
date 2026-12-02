from starlette.middleware.base import BaseHTTPMiddleware
import json
import re
import regex
import regex as rx
from regex import (
    compile as rx_compile,
    escape as rx_escape,
    search as rx_search,
    splititer as rx_splititer,
    subf as rx_subf,
)
from typing import Annotated

from django.db.models import Q
import django.db.models
from django.http import HttpResponse, JsonResponse
from django.views import View
from fastapi import Depends, FastAPI, Path, Query, Request
from flask import Flask, abort, request
from pydantic import BaseModel

app = Flask(__name__)
api = FastAPI()

ARTICLES = ["first post", "second post"]
FILTERS = {
    # Patterns a client may pick; the request only chooses one.
    "digits": r"\d+",
    "words": r"\w+",  # the default
}
SPLITTERS = {"csv": (",", ";"), "space": [r"\s+"]}
SLUG = r"^[a-z0-9-]+$"
# A nested table is not recognised as an allow-list.
NESTED_FILTERS = {"date": {"iso": r"\d{4}-\d{2}-\d{2}"}}
# Changed later by a view, so not an allow-list.
SAVED_FILTERS = {"recent": r"20\d\d"}


# Flask: query strings, form fields, JSON bodies, headers, cookies, URL variables.
@app.route("/search")
def search():
    q = request.args.get("q", "")
    # ruleid: python.regex-injection
    pattern = re.compile(q, re.IGNORECASE)
    return str([a for a in ARTICLES if pattern.search(a)])


@app.route("/grep/<expr>")
def grep(expr):
    # ruleid: python.regex-injection
    return str([a for a in ARTICLES if re.search(expr, a)])


@app.post("/validate")
def validate():
    body = request.get_json()
    # ruleid: python.regex-injection
    ok = re.fullmatch(body["rule"], body["value"]) is not None
    # ruleid: python.regex-injection
    starts = re.match("^" + request.form["prefix"], "some text")
    # ruleid: python.regex-injection
    parts = re.split(f"[{request.headers['X-Separators']}]", "a,b;c")
    return str((ok, starts, parts))


@app.route("/highlight")
def highlight():
    term = request.cookies["term"]
    # A length check does not stop a short catastrophic pattern such as (a+)+$.
    if len(term) > 40:
        abort(400)
    # ruleid: python.regex-injection
    marked = re.sub("(%s)" % term, r"<mark>\1</mark>", "text")
    # ruleid: python.regex-injection
    count = re.subn(pattern=request.values["p"], repl="", string="text")
    # ruleid: python.regex-injection
    words = re.findall(r"\b" + term + r"\w*", "text")
    # ruleid: python.regex-injection
    spans = [m.span() for m in re.finditer("{}+".format(request.args["ch"]), "text")]
    return str((marked, count, words, spans))


# Flask: re.escape(), request data as the subject or replacement, constants, allow-lists.
@app.route("/search-safe")
def search_safe():
    q = request.args.get("q", "")
    # ok: python.regex-injection
    a = re.compile(re.escape(q), re.IGNORECASE)
    # ok: python.regex-injection
    b = re.search(r"\b" + re.escape(q) + r"\b", "text")
    # ok: python.regex-injection
    c = re.compile("|".join(map(re.escape, request.args.getlist("w"))))
    # ok: python.regex-injection
    d = re.fullmatch(SLUG, request.args["slug"])
    # ok: python.regex-injection
    e = re.sub(r"\s+", request.args["sep"], q)
    # ok: python.regex-injection
    f = re.split(r",", request.form["tags"])
    # ok: python.regex-injection
    g = re.compile(r"\d{%d}" % int(request.args["len"]))
    # ok: python.regex-injection
    h = re.compile("|".join(re.escape(w) for w in request.args.getlist("w")))
    return str((a, b, c, d, e, f, g, h))


@app.route("/filter/<kind>")
def filter_view(kind):
    # ok: python.regex-injection
    a = re.findall(FILTERS.get(kind, FILTERS["words"]), request.args["text"])
    # ok: python.regex-injection
    b = re.split("|".join(SPLITTERS[kind]), request.args["text"])
    # ok: python.regex-injection
    c = re.compile(FILTERS[kind] if kind in FILTERS else SLUG)
    # ok: python.regex-injection
    c2 = re.compile(FILTERS.get(kind, r"[^,]+"))
    # ruleid: python.regex-injection
    d = re.compile(FILTERS.get(kind, request.args["custom"]))
    # A constant key with request data as the default.
    fallbacks = {"unused": ""}
    default_choice = fallbacks.get("words", request.args["custom"])
    # ruleid: python.regex-injection
    d3 = re.compile(default_choice)
    patterns = {"words": r"\w+"}
    patterns.get(kind, request.args["custom"])
    # A get() with request data as its key or default makes the dict request data for the rest
    # of the function, so a later lookup of a constant entry is reported.
    # todook: python.regex-injection
    d2 = re.compile(patterns.get("words"))
    # Request data written into a dict and read back through get(), and a pop() or setdefault()
    # whose key or default is request data.
    written = {"default": r"w+"}
    written["custom"] = request.args["o"]
    # ruleid: python.regex-injection
    re.compile(written.get("custom"))
    popped = {"default": r"w+"}
    # ruleid: python.regex-injection
    re.compile(popped.pop(request.args["o"]))
    pop_default = {"default": r"w+"}
    # ruleid: python.regex-injection
    re.compile(pop_default.pop("custom", request.args["o"]))
    set_key = {"default": r"w+"}
    # ruleid: python.regex-injection
    re.compile(set_key.setdefault(request.args["o"]))
    set_default = {"default": r"w+"}
    # ruleid: python.regex-injection
    re.compile(set_default.setdefault("custom", request.args["o"]))
    # An item set to request data makes the dict request data for the rest of the function too.
    # todook: python.regex-injection
    re.compile(written.get("default"))
    # get() by request data on a table that request data changes elsewhere in the file.
    stored_choice = SAVED_FILTERS.get(kind)
    # ruleid: python.regex-injection
    e2 = re.compile(stored_choice)
    # ruleid: python.regex-injection
    e = re.compile(SAVED_FILTERS[kind])
    # todook: python.regex-injection
    f = re.compile(NESTED_FILTERS["date"][kind])
    DEFAULT_FILTER = request.args["default"]
    # ruleid: python.regex-injection
    g = re.compile(FILTERS.get(kind, DEFAULT_FILTER))
    return str((a, b, c, d, e, f, g))


@app.post("/filters")
def save_filter():
    SAVED_FILTERS[request.form["name"]] = request.form["pattern"]
    return "ok"


# Look-alikes: str.split()/replace(), a search index, a compiled constant pattern's methods.
@app.route("/lookalikes")
def lookalikes():
    q = request.args["q"]
    # ok: python.regex-injection
    a = "a,b,c".split(q)
    # ok: python.regex-injection
    b = "text".replace(q, "")
    # ok: python.regex-injection
    c = index.search(q)
    # ok: python.regex-injection
    d = re.compile(SLUG).match(q)
    return str((a, b, c, d))


index = None


# A membership check against an allow-list is not recognised.
@app.route("/mode")
def mode():
    m = request.args["mode"]
    if m not in ("a", "b"):
        return "bad", 400
    # todook: python.regex-injection
    return str(re.compile("^" + m + "+$"))


# A pattern first checked against a constant regex (only letters, digits and spaces) is not
# recognised either.
@app.route("/word")
def word():
    w = request.args["w"]
    if not re.fullmatch(r"[\w ]+", w):
        return "bad", 400
    # todook: python.regex-injection
    return str(re.compile(r"\b" + w + r"\b"))


# A slice of request data: OpenGrep does not carry taint through a slice, so the rule takes a
# slice of a request value (in place or through a variable) or of a view parameter as request
# data itself. A slice of a value built from request data is missed.
@app.route("/short")
def short():
    q = request.args["q"]
    # ruleid: python.regex-injection
    re.search(q[:20], "text")
    # todoruleid: python.regex-injection
    re.compile(("^" + request.args["q"])[:20])
    trimmed = request.args["q"]
    trimmed = trimmed.strip()
    # todoruleid: python.regex-injection
    re.search(trimmed[:20], "text")
    # ruleid: python.regex-injection
    return str(re.compile(request.args["q"][:20]))


# Flask typed converter: the rule cannot see that <int:n> is an int.
@app.route("/repeat/<int:n>")
def repeat(n):
    # todook: python.regex-injection
    return str(re.compile(r"\d{%s}" % n))


# A Flask view parameter annotated int is not a source, although Flask passes a str for a
# <name> rule without a converter.
@app.route("/legacy/<legacy_expr>")
def legacy(legacy_expr: int):
    # todoruleid: python.regex-injection
    return str(re.compile(legacy_expr))


# Django: GET, POST, body, URL arguments, class-based views.
def django_search(request):
    # ruleid: python.regex-injection
    hits = [a for a in ARTICLES if re.search(request.GET["q"], a)]
    return JsonResponse({"hits": hits})


def django_split(request, sep):
    payload = json.loads(request.body)
    # ruleid: python.regex-injection
    parts = re.split(sep, payload["text"])
    # ruleid: python.regex-injection
    rule = re.compile(payload["rule"])
    return HttpResponse(str((parts, rule)))


class MatchView(View):
    def post(self, request):
        # ruleid: python.regex-injection
        m = re.match(self.request.POST["pattern"], "text")
        # ok: python.regex-injection
        safe = re.match(re.escape(self.request.POST["pattern"]), "text")
        return HttpResponse(str((m, safe)))


# path("repeat/<int:pk>/", views.django_repeat): the converter is in urls.py.
def django_repeat(request, pk):
    # todook: python.regex-injection
    return HttpResponse(str(re.compile(r"\d{%s}" % pk)))


# A function named like a class-based view's handler (get, post, ...) that takes (self, request,
# ...) is taken for one also outside a class: its parameters after request count as URL arguments.
def get(self, request, pk):
    # todook: python.regex-injection
    return HttpResponse(str(re.compile(r"\d{%s}" % pk)))


# A default value: Django passes the URL value when the pattern captures one.
def django_default(request, sep=","):
    # todook: python.regex-injection
    return HttpResponse(str(re.split(sep, "a,b")))


# Helpers whose first parameter is named request look like views: other parameters count as URL
# arguments, and an outgoing request (an HTTP client's) has its headers taken as request data.
def match_for(request, expr):
    # todook: python.regex-injection
    return re.compile(expr)


def match_header(request):
    # todook: python.regex-injection
    return re.compile(request.headers["X-Pattern"])


# FastAPI: query and path parameters, bodies, the Request object.
class Rule(BaseModel):
    name: str
    pattern: str


@api.post("/rules/{field}")
async def create_rule(field: str, rule: Rule, request: Request, flags: str = ""):
    # ruleid: python.regex-injection
    a = re.compile(rule.pattern)
    # ruleid: python.regex-injection
    b = re.search(field + "=.*", "x")
    # ruleid: python.regex-injection
    c = re.compile(flags)
    # ruleid: python.regex-injection
    d = re.compile(request.query_params["re"])
    # ok: python.regex-injection
    e = re.fullmatch(r"[A-Za-z_]+", rule.name)
    return {"ok": all((a, b, c, d, e))}


class Settings(BaseModel):
    name_pattern: str = r"^[a-z]+$"


def get_settings():
    return Settings()


SettingsDep = Annotated[Settings, Depends(get_settings)]


@api.get("/digits/{n}")
async def digits(
    n: Annotated[int, Path()],
    settings: SettingsDep,
    other: Annotated[Settings, Depends(get_settings)],
    legacy: Settings = Depends(get_settings),
    sep: Annotated[str, Query()] = ",",
):
    # ok: python.regex-injection
    a = re.compile(settings.name_pattern)
    # ok: python.regex-injection
    b = re.compile(other.name_pattern + legacy.name_pattern)
    # ok: python.regex-injection
    c = re.compile(r"\d{" + str(n) + "}")
    # ruleid: python.regex-injection
    d = re.split(sep, "a,b")
    return {"ok": all((a, b, c, d))}


# Middleware runs for every request and is not a view: a Starlette BaseHTTPMiddleware's
# dispatch() and a FastAPI @app.middleware("http") function.
class FilterMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, incoming, call_next):
        # ruleid: python.regex-injection
        re.compile(incoming.query_params["q"])
        # ruleid: python.regex-injection
        re.compile(incoming.path_params["item"])
        # ruleid: python.regex-injection
        re.compile(incoming.headers["X-Value"])
        # ruleid: python.regex-injection
        re.compile(incoming.cookies["value"])
        # ruleid: python.regex-injection
        re.compile(incoming.url.query)
        # ruleid: python.regex-injection
        re.compile(str(incoming.url))
        # ruleid: python.regex-injection
        re.compile(f"{incoming.url}")
        # ruleid: python.regex-injection
        re.compile(incoming.url.hostname)
        # ruleid: python.regex-injection
        re.compile((await incoming.body()).decode())
        # The scheme is http or https; the port is a number.
        # ok: python.regex-injection
        re.compile(incoming.url.scheme)
        # ok: python.regex-injection
        re.compile(str(incoming.url.port))
        # ok: python.regex-injection
        re.compile(str(incoming.url.is_secure))
        return await call_next(incoming)


@api.middleware("http")
async def filter_middleware(incoming, call_next):
    # ruleid: python.regex-injection
    re.compile(incoming.url.path)
    # ruleid: python.regex-injection
    re.compile(incoming.url.path[1:])
    # ruleid: python.regex-injection
    re.compile(incoming.url.path[:64])
    # ruleid: python.regex-injection
    re.compile(incoming.url.path[1:64])
    # ruleid: python.regex-injection
    re.compile((await incoming.json())["value"])
    # ruleid: python.regex-injection
    re.compile((await incoming.form())["value"])
    async for chunk in incoming.stream():
        # ruleid: python.regex-injection
        re.compile(chunk.decode())
    # A slice of a middleware value other than the path, in place or through a variable, is
    # missed.
    # todoruleid: python.regex-injection
    re.compile(incoming.query_params["q"][:40])
    return await call_next(incoming)


# Not middleware: a dispatch() method of a class that is not a BaseHTTPMiddleware.
class FilterRouter:
    async def dispatch(self, incoming, call_next):
        # ok: python.regex-injection
        re.compile(incoming.query_params["q"])
        # ok: python.regex-injection
        re.compile(incoming.url.path)
        # ok: python.regex-injection
        re.compile(incoming.url.query)
        # ok: python.regex-injection
        re.compile(str(incoming.url))
        # ok: python.regex-injection
        re.compile(incoming.url.hostname)
        async for chunk in incoming.stream():
            # ok: python.regex-injection
            re.compile(chunk.decode())
        # ok: python.regex-injection
        re.compile(incoming.path_params["item"])
        # ok: python.regex-injection
        re.compile(incoming.headers["X-Value"])
        # ok: python.regex-injection
        re.compile(incoming.cookies["value"])
        # ok: python.regex-injection
        re.compile((await incoming.json())["value"])
        # ok: python.regex-injection
        re.compile((await incoming.body()).decode())
        # ok: python.regex-injection
        re.compile((await incoming.form())["value"])
        # ok: python.regex-injection
        re.compile(incoming.url.path[1:])
        # ok: python.regex-injection
        re.compile(incoming.url.path[:64])
        # ok: python.regex-injection
        re.compile(incoming.url.path[1:64])


# A Flask before_request hook reads flask.request.
@app.before_request
def filter_hook():
    # ruleid: python.regex-injection
    re.compile(request.args["q"])


# Third-party `regex` module: all 12 pattern-accepting functions (positional and pattern= keyword,
# direct imports, and module aliases) plus regex.escape() sanitizer and shadowing guards.
@app.post("/regex-mod/<expr>")
def regex_module_unsafe(expr):
    q = request.args.get("q", "")
    body = request.get_json()
    # ruleid: python.regex-injection
    a1 = regex.compile(q, regex.IGNORECASE)
    # ruleid: python.regex-injection
    a2 = regex.compile(pattern=q)
    # ruleid: python.regex-injection
    b1 = rx.search(expr, "text")
    # ruleid: python.regex-injection
    b2 = regex.search(pattern=expr, string="text")
    # ruleid: python.regex-injection
    c1 = regex.match("^" + q, "text")
    # ruleid: python.regex-injection
    c2 = rx.match(pattern=q, string="text")
    # ruleid: python.regex-injection
    d1 = regex.fullmatch(body["rule"], body["value"])
    # ruleid: python.regex-injection
    d2 = regex.fullmatch(pattern=body["rule"], string="v")
    # ruleid: python.regex-injection
    e1 = regex.sub("(%s)" % q, r"[\1]", "text")
    # ruleid: python.regex-injection
    e2 = regex.sub(pattern=q, repl="", string="text")
    # ruleid: python.regex-injection
    f1 = regex.subn(q, "", "text")
    # ruleid: python.regex-injection
    f2 = regex.subn(pattern=q, repl="", string="text")
    # ruleid: python.regex-injection
    g1 = regex.subf(q, "{0}", "text")
    # ruleid: python.regex-injection
    g2 = regex.subf(pattern=q, format="{0}", string="text")
    # ruleid: python.regex-injection
    h1 = regex.subfn(q, "{0}", "text")
    # ruleid: python.regex-injection
    h2 = regex.subfn(pattern=q, format="{0}", string="text")
    # ruleid: python.regex-injection
    i1 = regex.split(q, "a,b;c")
    # ruleid: python.regex-injection
    i2 = regex.split(pattern=q, string="a,b")
    # ruleid: python.regex-injection
    j1 = list(regex.splititer(q, "a,b;c"))
    # ruleid: python.regex-injection
    j2 = list(regex.splititer(pattern=q, string="a,b"))
    # ruleid: python.regex-injection
    k1 = regex.findall(q, "text")
    # ruleid: python.regex-injection
    k2 = regex.findall(pattern=q, string="text")
    # ruleid: python.regex-injection
    l1 = list(regex.finditer(q, "text"))
    # ruleid: python.regex-injection
    l2 = list(regex.finditer(pattern=q, string="text"))
    # Direct imports from regex.
    # ruleid: python.regex-injection
    m1 = rx_compile(q)
    # ruleid: python.regex-injection
    m2 = rx_search(q, "text")
    # ruleid: python.regex-injection
    m3 = rx_subf(q, "{0}", "text")
    # ruleid: python.regex-injection
    m4 = list(rx_splititer(q, "a,b"))
    return str(
        (
            a1, a2, b1, b2, c1, c2, d1, d2, e1, e2, f1, f2,
            g1, g2, h1, h2, i1, i2, j1, j2, k1, k2, l1, l2,
            m1, m2, m3, m4,
        )
    )


@app.route("/regex-mod-safe/<kind>")
def regex_module_safe(kind):
    q = request.args.get("q", "")
    # Escaped with regex.escape (including special_only and map forms).
    # ok: python.regex-injection
    a = regex.compile(regex.escape(q), regex.IGNORECASE)
    # ok: python.regex-injection
    b = regex.search(r"\b" + regex.escape(q, special_only=True) + r"\b", "text")
    # ok: python.regex-injection
    c = regex.compile("|".join(map(regex.escape, request.args.getlist("w"))))
    # ok: python.regex-injection
    d = rx.compile("|".join(map(rx_escape, request.args.getlist("w"))))
    # Request data in subject or replacement position, not pattern.
    # ok: python.regex-injection
    e = regex.search(r"^\w+$", q)
    # ok: python.regex-injection
    f = regex.match(SLUG, q)
    # ok: python.regex-injection
    g = regex.fullmatch(SLUG, q)
    # ok: python.regex-injection
    h = regex.sub(r"\s+", " ", q)
    # ok: python.regex-injection
    i = regex.sub(r"\s+", request.args["sep"], q)
    # ok: python.regex-injection
    j = regex.subf(r"(\w+)", "{1}", q)
    # ok: python.regex-injection
    k = regex.split(r",", q)
    # ok: python.regex-injection
    l = list(regex.splititer(r",", q))
    # Constant pattern, allow-list dict lookup, compiled pattern methods, and look-alikes.
    # ok: python.regex-injection
    m = regex.compile(SLUG).match(q)
    # ok: python.regex-injection
    n = regex.findall(FILTERS.get(kind, FILTERS["words"]), q)
    # ok: python.regex-injection
    o = index.match(q)
    return str((a, b, c, d, e, f, g, h, i, j, k, l, m, n, o))


@app.route("/regex-mod-shadow")
def regex_local_shadow():
    # A local variable named `regex` holding a compiled constant pattern is not the regex module.
    regex = re.compile(SLUG)
    # ok: python.regex-injection
    return str(regex.search(request.args["q"]))


def regex_param_shadow(regex):
    # A parameter named `regex` shadows the module name.
    # ok: python.regex-injection
    return regex.match(request.args["q"])


def django_regex_module(request):
    # ruleid: python.regex-injection
    a = regex.search(request.GET["q"], "text")
    # ruleid: python.regex-injection
    b = rx.subf(request.POST["p"], "{0}", "text")
    # ok: python.regex-injection
    c = regex.search(r"^\w+$", request.GET["q"])
    return HttpResponse(str((a, b, c)))


@api.post("/regex-mod-api/{sep}")
async def fastapi_regex_module(sep: str, rule: Rule):
    # ruleid: python.regex-injection
    a = regex.compile(rule.pattern)
    # ruleid: python.regex-injection
    b = list(rx.splititer(sep, "a,b"))
    # ok: python.regex-injection
    c = regex.fullmatch(r"[A-Za-z_]+", rule.name)
    return {"ok": all((a, b, c))}


fake_escaper = None


@app.route("/regex-mod-exact-and-alias")
def regex_module_exact_and_alias():
    q = request.args["q"]
    # regex.Regex is a documented alias for regex.compile.
    # ruleid: python.regex-injection
    r1 = regex.Regex(q)
    # ruleid: python.regex-injection
    r2 = regex.Regex(pattern=q)
    # ok: python.regex-injection
    r3 = regex.Regex(SLUG).search(q)
    # Sinks nested inside re.escape / regex.escape / map(..., escape) must still be reported.
    # ruleid: python.regex-injection
    n1 = re.escape(str(re.search(q, "text")))
    # ruleid: python.regex-injection
    n2 = list(map(re.escape, [str(re.compile(q))]))
    # ruleid: python.regex-injection
    n3 = regex.escape(str(regex.search(q, "text")))
    # ruleid: python.regex-injection
    n4 = list(map(regex.escape, [str(regex.compile(q))]))
    return str((r1, r2, r3, n1, n2, n3, n4))


@app.route("/regex-mod-fake-escape")
def regex_local_shadow_escape():
    # A shadowed local `regex` object's `.escape()` must not sanitize an `re` sink.
    regex = fake_escaper
    # ruleid: python.regex-injection
    return str(re.compile(regex.escape(request.args["q"])))


def regex_param_shadow_escape(regex):
    # A shadowed parameter `regex` object's `.escape()` must not sanitize an `re` sink.
    # ruleid: python.regex-injection
    return re.compile(regex.escape(request.args["q"]))


# Django ORM __regex and __iregex lookups: filter(), exclude(), get(), Q(), and dict unpacking.
class Article:
    objects = None


def django_orm_regex_unsafe(request, slug):
    q = request.GET["q"]
    qs = Article.objects.all()
    # ruleid: python.regex-injection
    a1 = Article.objects.filter(title__regex=q)
    # ruleid: python.regex-injection
    a2 = Article.objects.filter(author__bio__iregex="^" + q)
    # ruleid: python.regex-injection
    a3 = qs.exclude(email__regex=f"^{q}")
    # ruleid: python.regex-injection
    a4 = qs.exclude(email__iregex=request.POST["p"])
    # ruleid: python.regex-injection
    a5 = Article.objects.get(slug__regex=slug)
    # ruleid: python.regex-injection
    a6 = Article.objects.get(slug__iregex=q)
    # ruleid: python.regex-injection
    a7 = Article.objects.filter(Q(title__regex=q))
    # ruleid: python.regex-injection
    a8 = Q(body__iregex=request.GET["b"])
    # ruleid: python.regex-injection
    a9 = django.db.models.Q(code__regex=q)
    # ruleid: python.regex-injection
    a10 = Article.objects.filter(**{"title__regex": q})
    # ruleid: python.regex-injection
    a10b = Article.objects.filter(**{r"title__regex": q})
    # ruleid: python.regex-injection
    a11 = qs.exclude(**{"author__bio__iregex": q})
    # ruleid: python.regex-injection
    a12 = Article.objects.get(**{"slug__regex": slug})
    # ruleid: python.regex-injection
    a13 = Q(**{"email__iregex": q})
    return HttpResponse(str((a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a10b, a11, a12, a13)))


class ArticleSearchView(View):
    def get(self, request):
        q = self.request.GET.get("q", "")
        # ruleid: python.regex-injection
        items = Article.objects.filter(title__iregex=q)
        return HttpResponse(str(items))


@app.route("/django-orm-flask")
def flask_django_orm():
    q = request.args["q"]
    # ruleid: python.regex-injection
    return str(Article.objects.filter(title__regex=q))


@api.get("/django-orm-fastapi")
async def fastapi_django_orm(pattern: str):
    # ruleid: python.regex-injection
    return {"items": str(Article.objects.filter(title__iregex=pattern))}


def django_orm_regex_safe(request, kind):
    q = request.GET["q"]
    qs = Article.objects.all()
    # Escaped with re.escape or regex.escape.
    # ok: python.regex-injection
    s1 = Article.objects.filter(title__regex=re.escape(q))
    # ok: python.regex-injection
    s2 = qs.exclude(bio__iregex=regex.escape(q))
    # ok: python.regex-injection
    s3 = Q(email__regex=re.escape(q))
    # ok: python.regex-injection
    s4 = Article.objects.filter(**{"title__regex": re.escape(q)})
    # Non-regex Django ORM lookups.
    # ok: python.regex-injection
    s5 = Article.objects.filter(title__icontains=q)
    # ok: python.regex-injection
    s6 = Article.objects.filter(title__exact=q)
    # ok: python.regex-injection
    s7 = Article.objects.filter(title__startswith=q)
    # ok: python.regex-injection
    s8 = qs.exclude(body__contains=q)
    # ok: python.regex-injection
    s9 = Q(title__icontains=q)
    # ok: python.regex-injection
    s10 = Article.objects.filter(**{"title__icontains": q})
    # Constant regex literals and allow-list lookups.
    # ok: python.regex-injection
    s11 = Article.objects.filter(title__regex=r"^\d+$")
    # ok: python.regex-injection
    s12 = Q(title__iregex=SLUG)
    # ok: python.regex-injection
    s13 = Article.objects.filter(title__regex=FILTERS.get(kind, FILTERS["words"]))
    # ok: python.regex-injection
    s14 = Article.objects.filter(**{"title__regex": r"^\d+$"})
    # Keyword argument without a Django lookup suffix (`__regex`/`__iregex`).
    # ok: python.regex-injection
    s15 = Article.objects.get(regex=q)
    # A lookup dict built in a variable and unpacked later is missed (Known limits).
    filters = {"title__regex": q}
    # todoruleid: python.regex-injection
    m1 = Article.objects.filter(**filters)
    return HttpResponse(
        str((s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12, s13, s14, s15, m1))
    )



