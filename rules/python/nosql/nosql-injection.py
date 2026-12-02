from typing import Annotated, Any, Dict, Mapping, Optional
from unittest import mock
import json

import bson
from bson.objectid import ObjectId
from django.http import HttpResponse, JsonResponse
from django.views import View
from fastapi import Body, Depends, FastAPI, Request, Security
from flask import Flask, request
import mongoengine
from mongoengine import Document, StringField
from motor.motor_asyncio import AsyncIOMotorClient, AsyncIOMotorCollection
from pydantic import BaseModel
import pymongo
from pymongo import MongoClient
from pymongo.collection import Collection
from starlette.middleware.base import BaseHTTPMiddleware

app = Flask(__name__)
api = FastAPI()

client = MongoClient("mongodb://localhost:27017/")
db = client["shop"]
users = db["users"]
attr_db = client.shop
attr_users = attr_db.users
inline_sub_users = MongoClient("mongodb://localhost:27017/")["shop"]["users"]
inline_attr_users = MongoClient("mongodb://localhost:27017/").shop.users
two_sub_users = client["shop"]["users"]
two_attr_users = client.shop.users
get_users = db.get_collection("users")
direct_users = Collection(db, "users")

motor_client = AsyncIOMotorClient("mongodb://localhost:27017/")
motor_db = motor_client["shop"]
motor_users = motor_db["users"]
motor_attr_db = motor_client.shop
motor_attr_users = motor_attr_db.users
motor_inline_sub = AsyncIOMotorClient("mongodb://localhost:27017/")["shop"]["users"]
motor_inline_attr = AsyncIOMotorClient("mongodb://localhost:27017/").shop.users
motor_two_sub = motor_client["shop"]["users"]
motor_two_attr = motor_client.shop.users


def get_text():
    return "hello world"


def get_untyped_collection():
    return users


class FakeAudit:
    def record(self, *args):
        return args


audit = FakeAudit()

ALLOWED_ROLES = {
    "member": "member",
    "viewer": "viewer",
}
SAVED_FILTERS = {"default": "guest"}


class Page(Document):
    title = StringField()
    author = StringField()


class LoginModel(BaseModel):
    username: str
    password: str


class RawFilterModel(BaseModel):
    query: dict


def get_config() -> dict:
    return {"env": "prod"}


ConfigDep = Annotated[dict, Depends(get_config)]


# Flask + PyMongo: JSON bodies can carry MongoDB operator dicts such as {"$ne": ""}.
@app.post("/login")
def flask_login():
    body = request.get_json()
    # ruleid: python.nosql-injection
    u1 = users.find_one({"email": body["email"], "password": body["password"]})
    # ruleid: python.nosql-injection
    u2 = users.find_one({"user": request.json["user"]})
    # ruleid: python.nosql-injection
    u3 = users.find(body)
    # Bound collection forms for positional .find(body).
    # ruleid: python.nosql-injection
    u3b = attr_users.find(body)
    # ruleid: python.nosql-injection
    u3b1 = inline_sub_users.find(body)
    # ruleid: python.nosql-injection
    u3b2 = inline_attr_users.find(body)
    # ruleid: python.nosql-injection
    u3b3 = two_sub_users.find(body)
    # ruleid: python.nosql-injection
    u3b4 = two_attr_users.find(body)
    # ruleid: python.nosql-injection
    u3c = get_users.find(body)
    # ruleid: python.nosql-injection
    u3d = direct_users.find(body)
    # ruleid: python.nosql-injection
    u3e = db.get_collection("users").find(body)
    # ruleid: python.nosql-injection
    u3f = Collection(db, "users").find(body)
    # ruleid: python.nosql-injection
    u3g = MongoClient("mongodb://localhost:27017/")["shop"]["users"].find(body)
    # ruleid: python.nosql-injection
    u3h = AsyncIOMotorClient("mongodb://localhost:27017/")["shop"]["users"].find(body)
    # ruleid: python.nosql-injection
    u4 = users.find(filter=json.loads(request.data))
    raw_parsed = json.loads(request.get_data(as_text=True))
    # ruleid: python.nosql-injection
    u5 = users.find_one({"token": raw_parsed["token"]})
    # json.loads on a query string turns a plain string into an arbitrary dict.
    # ruleid: python.nosql-injection
    u6 = users.find_one({"user": json.loads(request.args["filter"])})
    # json.load on an uploaded file stream produces an arbitrary dict too.
    # ruleid: python.nosql-injection
    u6b = users.find_one(json.load(request.files["payload"]))
    # ruleid: python.nosql-injection
    u7 = users.find({"$or": [{"email": body["email"]}, {"active": True}]})
    # Calling str() on one field must NOT clear operator injection on another field in the dict.
    mixed_q = {"tenant": str(body["tenant"]), "password": body["password"]}
    # ruleid: python.nosql-injection
    u8 = users.find_one(mixed_q)
    body["tenant"] = str(body["tenant"])
    # ruleid: python.nosql-injection
    u9 = users.find_one({"password": body["password"]})
    return str((u1, u2, u3, u3b, u3b1, u3b2, u3b3, u3b4, u3c, u3d, u3e, u3f, u3g, u3h, u4, u5, u6, u6b, u7, u8, u9))


def find_with_typed_collection(coll: Collection, mcoll: AsyncIOMotorCollection):
    body = request.get_json()
    # ruleid: python.nosql-injection
    a = coll.find(body)
    # ruleid: python.nosql-injection
    b = mcoll.find(body)
    return (a, b)


@app.post("/crud")
def flask_crud():
    body = request.get_json()
    # ruleid: python.nosql-injection
    a = users.find_one_and_update({"_id": body["id"]}, {"$set": {"seen": True}})
    # ruleid: python.nosql-injection
    b = users.find_one_and_replace({"email": body["email"]}, {"email": "fixed"})
    # ruleid: python.nosql-injection
    c = users.find_one_and_delete({"token": body["token"]})
    # ruleid: python.nosql-injection
    d = users.update_one({"email": body["email"]}, {"$set": {"active": True}})
    # ruleid: python.nosql-injection
    e = users.update_many({"role": body["role"]}, {"$set": {"active": False}})
    # ruleid: python.nosql-injection
    f = users.replace_one({"code": body["code"]}, {"code": "x"})
    # ruleid: python.nosql-injection
    g = users.delete_one({"user": body["user"]})
    # ruleid: python.nosql-injection
    h = users.delete_many(body["criteria"])
    # ruleid: python.nosql-injection
    i = users.count_documents({"owner": body["owner"]})
    # ruleid: python.nosql-injection
    j = users.distinct("team", {"owner": body["owner"]})
    # ruleid: python.nosql-injection
    j2 = users.distinct("team", body["filter"])
    # ruleid: python.nosql-injection
    j3 = users.distinct("team", filter={"owner": body["owner"]})
    # ruleid: python.nosql-injection
    k = users.distinct("team", filter=body["filter"])
    # ruleid: python.nosql-injection
    m = users.aggregate([{"$match": {"team": body["team"]}}, {"$count": "n"}])
    # ruleid: python.nosql-injection
    m2 = users.aggregate(pipeline=[{"$match": {"team": body["team"]}}])
    # ruleid: python.nosql-injection
    n = users.aggregate([{"$match": body["match"]}])
    # ruleid: python.nosql-injection
    n2 = users.aggregate(pipeline=[{"$match": body["match"]}])
    # ruleid: python.nosql-injection
    o = users.aggregate(body["pipeline"])
    # ruleid: python.nosql-injection
    p = users.aggregate(pipeline=body["pipeline"])
    # ruleid: python.nosql-injection
    q = users.update_one(filter={"email": body["email"]}, update={"$set": {"ok": True}})
    # ruleid: python.nosql-injection
    q2 = users.delete_one(filter=body["criteria"])
    # Untyped JSON update documents can carry update operators such as {"$set": {"is_admin": True}}.
    # ruleid: python.nosql-injection
    u_doc1 = users.update_one({"_id": "fixed"}, body)
    # ruleid: python.nosql-injection
    u_doc2 = users.update_one({"_id": "fixed"}, update=body)
    # ruleid: python.nosql-injection
    u_doc3 = users.update_many({"role": "user"}, body["patch"])
    # ruleid: python.nosql-injection
    u_doc4 = users.find_one_and_update({"_id": "fixed"}, body["patch"])
    # Dict propagator tracking with JSON body.
    bag = {"k": "v"}
    bag["q"] = body["q"]
    # ruleid: python.nosql-injection
    r = users.find_one({"q": bag.get("q")})
    # Mutated table is not an allow-list.
    # ruleid: python.nosql-injection
    s = users.find_one({"role": SAVED_FILTERS.get(body["role"])})
    return str((a, b, c, d, e, f, g, h, i, j, j2, j3, k, m, m2, n, n2, o, p, q, q2, u_doc1, u_doc2, u_doc3, u_doc4, r, s))


@app.post("/save-filter")
def save_filter():
    SAVED_FILTERS[request.form["k"]] = request.get_json()
    return "ok"


# Flask + PyMongo: safe forms (plain query/form/header/cookie/path strings, str(), int(), ObjectId,
# $eq, string formatting, constants, allow-lists, estimated_document_count, look-alikes).
@app.route("/safe/<slug>", methods=["GET", "POST"])
def flask_safe(slug):
    body = request.get_json() or {}
    # Query, form, header, cookie and path parameters are strings and cannot smuggle operator dicts.
    # ok: python.nosql-injection
    a1 = users.find_one({"user": request.args["u"]})
    # ok: python.nosql-injection
    a2 = users.find_one({"user": request.args.get("u")})
    # ok: python.nosql-injection
    a3 = users.find_one({"user": request.form["u"]})
    # ok: python.nosql-injection
    a4 = users.find_one({"agent": request.headers["User-Agent"]})
    # ok: python.nosql-injection
    a5 = users.find_one({"sid": request.cookies["sid"]})
    # ok: python.nosql-injection
    a6 = users.find_one({"slug": slug})
    # Explicit conversions and $eq neutralize operator injection.
    # ok: python.nosql-injection
    b1 = users.find_one({"user": str(body["user"])})
    safe_user = str(body["user"])
    # ok: python.nosql-injection
    b2 = users.find_one({"user": safe_user})
    # ok: python.nosql-injection
    b3 = users.find_one({"user": {"$eq": body["user"]}})
    by_eq = {"user": {"$eq": body["user"]}}
    # ok: python.nosql-injection
    b3b = users.find_one(by_eq)
    # ok: python.nosql-injection
    b4 = users.find_one({"_id": ObjectId(body["id"])})
    # ok: python.nosql-injection
    b5 = users.find_one({"_id": bson.ObjectId(body["id"])})
    # ok: python.nosql-injection
    b6 = users.find({"age": int(body["age"])})
    # ok: python.nosql-injection
    b7 = users.find({"score": float(body["score"])})
    # ok: python.nosql-injection
    b8 = users.find({"active": bool(body["active"])})
    # String formatting / concatenation cannot produce an operator dict.
    # ok: python.nosql-injection
    c1 = users.find({"tag": f"team-{body['team']}"})
    # ok: python.nosql-injection
    c2 = users.find({"tag": "team-" + body["team"]})
    # Constants and allow-lists.
    # ok: python.nosql-injection
    d1 = users.find_one({"email": "admin@example.com"})
    # ok: python.nosql-injection
    d2 = users.find_one({"role": ALLOWED_ROLES.get(body["role"], "viewer")})
    # ok: python.nosql-injection
    d3 = users.find_one({"role": ALLOWED_ROLES[body["role"]]})
    # Methods/positions that do not take a query filter.
    # ok: python.nosql-injection
    e1 = users.estimated_document_count()
    # ok: python.nosql-injection
    e2 = users.distinct("team")
    # ok: python.nosql-injection
    e3 = users.update_one({"_id": "fixed"}, {"$set": {"bio": body["bio"]}})
    # Inserting a document or filtering with $or of str() values is not operator injection.
    # ok: python.nosql-injection
    e4 = users.insert_one({"email": body["email"]})
    # ok: python.nosql-injection
    e4b = users.insert_one({"items": [{"email": body["email"]}]})
    # ok: python.nosql-injection
    e5 = users.find({"$or": [{"email": str(body["email"])}, {"active": True}]})
    # Non-logical array field match (not $or/$and/$nor).
    # ok: python.nosql-injection
    e5b = users.find({"tags": [{"name": body["name"]}]})
    # Look-alikes: str.find() and bytes.find() on strings/bytes/variables must stay quiet.
    # ok: python.nosql-injection
    e6 = "hello world".find(body["sub"])
    # ok: python.nosql-injection
    e7 = b"hello world".find(body["sub"])
    text = get_text()
    # ok: python.nosql-injection
    e8 = text.find(body["sub"])
    # Non-Mongo methods receiving a JSON dict or dict literal stay quiet.
    # ok: python.nosql-injection
    e9 = audit.record("profile", body)
    # ok: python.nosql-injection
    e10 = audit.record({"user": body["user"]})
    # ok: python.nosql-injection
    e11 = audit.record({"$or": [{"email": body["email"]}]})
    return str((a1, a2, a3, a4, a5, a6, b1, b2, b3, b3b, b4, b5, b6, b7, b8, c1, c2, d1, d2, d3, e1, e2, e3, e4, e4b, e5, e5b, e6, e7, e8, e9, e10, e11))


# Server-side JavaScript sinks ($where, $function, $accumulator) are vulnerable to ANY request
# string, including query/form/path parameters and str()-converted JSON values.
@app.route("/js-sinks/<field>", methods=["GET", "POST"])
def flask_js_sinks(field):
    body = request.get_json() or {}
    # ruleid: python.nosql-injection
    a = users.find({"$where": "this.name == '" + request.args["u"] + "'"})
    # ruleid: python.nosql-injection
    b = users.find({"$where": f"this.{field} > 0"})
    # str() counts as a conversion that removes operators, so $where built with str() is missed
    # (Known limits).
    # todoruleid: python.nosql-injection
    c = users.find({"$where": "this.user == '" + str(body["user"]) + "'"})
    code = f"function() {{ return this.tag == '{request.form['tag']}'; }}"
    # ruleid: python.nosql-injection
    d = users.find({"$expr": {"$function": {"body": code, "args": [], "lang": "js"}}})
    e = users.aggregate(
        [
            {
                "$group": {
                    "_id": "$team",
                    "total": {
                        "$accumulator": {
                            "init": "function() { return 0; }",
                            # ruleid: python.nosql-injection
                            "accumulate": "function(s, v) { return s + v." + request.args["m"] + "; }",
                            "accumulateArgs": ["$$ROOT"],
                            "merge": "function(a, b) { return a + b; }",
                            "lang": "js",
                        }
                    },
                }
            }
        ]
    )
    # ok: python.nosql-injection
    s1 = users.find({"$where": "this.credits > this.debits"})
    # ok: python.nosql-injection
    s2 = users.find({"$where": "this.age > %d" % int(request.args["age"])})
    # Non-JS fields inside $accumulator (such as accumulateArgs) are not server-side JS.
    # ok: python.nosql-injection
    s3 = users.aggregate(
        [
            {
                "$group": {
                    "_id": "$team",
                    "total": {
                        "$accumulator": {
                            "init": "function() { return 0; }",
                            "accumulate": "function(s, v) { return s + v; }",
                            "accumulateArgs": [request.args["arg"]],
                            "merge": "function(a, b) { return a + b; }",
                            "lang": "js",
                        }
                    },
                }
            }
        ]
    )
    return str((a, b, c, d, e, s1, s2, s3))


# Django + PyMongo and MongoEngine.
def django_nosql_unsafe(request, slug):
    data = json.loads(request.body)
    decoded = json.loads(request.body.decode("utf-8"))
    # ruleid: python.nosql-injection
    a = users.find_one({"email": data["email"]})
    # ruleid: python.nosql-injection
    b = users.find(decoded)
    # ruleid: python.nosql-injection
    c = Page.objects(__raw__=data)
    # ruleid: python.nosql-injection
    d = Page.objects(__raw__={"author": data["author"]})
    # ruleid: python.nosql-injection
    e = Page.objects.filter(__raw__=data)
    # ruleid: python.nosql-injection
    f = Page.objects.filter(__raw__={"author": data["author"]})
    # MongoEngine .where() and .exec_js() run server-side JavaScript on any request string.
    # ruleid: python.nosql-injection
    g = Page.objects.where("this.title == '" + request.GET["t"] + "'")
    # ruleid: python.nosql-injection
    h = Page.objects.filter(author="alice").where(where_clause=f"this.slug == '{slug}'")
    # ruleid: python.nosql-injection
    i = Page.objects.exec_js(f"function() {{ return '{request.POST['code']}'; }}")
    # ruleid: python.nosql-injection
    j = Page.objects.exec_js(code=request.GET["js"])
    return JsonResponse({"ok": bool((a, b, c, d, e, f, g, h, i, j))})


class PageView(View):
    def post(self, request):
        data = json.loads(self.request.body)
        # ruleid: python.nosql-injection
        p = Page.objects(__raw__=data)
        return HttpResponse(str(p))


def django_nosql_safe(request):
    data = json.loads(request.body)
    # Django GET/POST values are strings, not nested operator dicts.
    # ok: python.nosql-injection
    a = users.find_one({"user": request.GET["u"]})
    # ok: python.nosql-injection
    b = users.find_one({"user": request.GET.get("u")})
    # ok: python.nosql-injection
    c = users.find_one({"user": request.POST["u"]})
    # ok: python.nosql-injection
    d = Page.objects(__raw__={"author": str(data["author"])})
    # ok: python.nosql-injection
    d2 = Page.objects(__raw__={"author": f"prefix-{data['author']}"})
    # ok: python.nosql-injection
    e = Page.objects(__raw__={"author": request.GET["u"]})
    # ok: python.nosql-injection
    f = Page.objects(author=request.GET["u"])
    # ok: python.nosql-injection
    g = Page.objects(__raw__={"author": "alice"})
    # ok: python.nosql-injection
    h = Page.objects.where("this.views > 10")
    # ok: python.nosql-injection
    i = Page.objects.exec_js("function() { return 1; }")
    return HttpResponse(str((a, b, c, d, d2, e, f, g, h, i)))


# FastAPI / Starlette + Motor.
@api.post("/motor/dict")
async def fastapi_dict(body: dict):
    # ruleid: python.nosql-injection
    a = await motor_users.find_one({"user": body["user"]})
    # ruleid: python.nosql-injection
    b = await motor_users.find_one(body)
    # ruleid: python.nosql-injection
    b2 = motor_users.find(body)
    # ruleid: python.nosql-injection
    b3 = motor_attr_users.find(body)
    # ruleid: python.nosql-injection
    b4 = motor_inline_sub.find(body)
    # ruleid: python.nosql-injection
    b5 = motor_inline_attr.find(body)
    # ruleid: python.nosql-injection
    b6 = motor_two_sub.find(body)
    # ruleid: python.nosql-injection
    b7 = motor_two_attr.find(body)
    # ok: python.nosql-injection
    c = await motor_users.find_one({"user": str(body["user"])})
    return {"ok": bool((a, b, b2, b3, b4, b5, b6, b7, c))}


@api.post("/motor/nullable-dict")
async def fastapi_nullable_dict(
    opt_body: Optional[dict] = None,
    union_body: dict[str, Any] | None = None,
    rev_union: None | dict = None,
    ann_opt: Annotated[dict | None, Body()] = None,
    opt_str: Optional[str] = None,
    union_str: str | None = None,
):
    # ruleid: python.nosql-injection
    a = await motor_users.find_one({"u": opt_body["u"]})
    # ruleid: python.nosql-injection
    b = await motor_users.find_one({"u": union_body["u"]})
    # ruleid: python.nosql-injection
    c = await motor_users.find_one({"u": rev_union["u"]})
    # ruleid: python.nosql-injection
    d = await motor_users.find_one({"u": ann_opt["u"]})
    # ok: python.nosql-injection
    s1 = await motor_users.find_one({"u": opt_str})
    # ok: python.nosql-injection
    s2 = await motor_users.find_one({"u": union_str})
    return {"ok": bool((a, b, c, d, s1, s2))}


@api.post("/motor/typed-dict")
async def fastapi_typed_dict(
    body: dict[str, Any],
    extra: Dict[str, Any],
    mapping: Mapping[str, Any],
    raw_any: Any = Body(...),
    ann_body: Annotated[dict, Body()] = None,
    cfg: ConfigDep = None,
    dep: dict = Depends(get_config),
    sec: dict = Security(get_config),
    ann_dep: Annotated[dict, Depends(get_config)] = None,
    ann_sec: Annotated[dict, Security(get_config)] = None,
):
    # ruleid: python.nosql-injection
    a = await motor_users.find_one({"user": body["user"]})
    # ruleid: python.nosql-injection
    b = await motor_users.find_one({"extra": extra["k"]})
    # ruleid: python.nosql-injection
    c = await motor_users.find_one({"m": mapping["k"]})
    # ruleid: python.nosql-injection
    d = await motor_users.find_one({"a": raw_any["k"]})
    # ruleid: python.nosql-injection
    e = await motor_users.find_one({"ann": ann_body["k"]})
    # Dependencies are not request data.
    # ok: python.nosql-injection
    f = await motor_users.find_one(cfg)
    # ok: python.nosql-injection
    g = await motor_users.find_one(dep)
    # ok: python.nosql-injection
    h = await motor_users.find_one(sec)
    # ok: python.nosql-injection
    i = await motor_users.find_one(ann_dep)
    # ok: python.nosql-injection
    j = await motor_users.find_one(ann_sec)
    return {"ok": bool((a, b, c, d, e, f, g, h, i, j))}


@api.get("/motor/get-dict")
async def fastapi_get_dict(body: dict):
    # ruleid: python.nosql-injection
    return await motor_users.find_one(body)


@api.put("/motor/put-dict")
async def fastapi_put_dict(body: dict):
    # ruleid: python.nosql-injection
    return await motor_users.find_one(body)


@api.patch("/motor/patch-dict")
async def fastapi_patch_dict(body: dict):
    # ruleid: python.nosql-injection
    return await motor_users.find_one(body)


@api.delete("/motor/delete-dict")
async def fastapi_delete_dict(body: dict):
    # ruleid: python.nosql-injection
    return await motor_users.delete_one(body)


@mock.patch("app.mailer.send")
def test_mock_patch_dict(body: dict):
    # @mock.patch must not collide with FastAPI @app.patch().
    # ok: python.nosql-injection
    return users.find_one(body)


@api.post("/motor/raw-request")
async def fastapi_raw_request(request: Request):
    data = await request.json()
    # ruleid: python.nosql-injection
    return await motor_users.find_one({"user": data["user"]})


@api.post("/motor/pydantic")
async def fastapi_pydantic(body: LoginModel, q: str = ""):
    # Typed Pydantic BaseModel fields and typed str params cannot smuggle MongoDB operator dicts.
    # ok: python.nosql-injection
    a = await motor_users.find_one({"user": body.username, "password": body.password})
    # ok: python.nosql-injection
    b = await motor_users.find_one({"user": q})
    # Server-side JS still rejects typed strings from requests.
    # ruleid: python.nosql-injection
    c = motor_users.find({"$where": f"this.user == '{q}'"})
    # ruleid: python.nosql-injection
    d = motor_users.find({"$where": f"this.user == '{body.username}'"})
    return {"ok": bool((a, b, c, d))}


class AuditMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, incoming, call_next):
        data = await incoming.json()
        # ruleid: python.nosql-injection
        await motor_users.find_one({"user": data["user"]})
        # ruleid: python.nosql-injection
        motor_users.find({"$where": f"this.p == '{incoming.query_params['p']}'"})
        # ok: python.nosql-injection
        await motor_users.find_one({"p": incoming.query_params["p"]})
        return await call_next(incoming)


@api.middleware("http")
async def audit_http_middleware(incoming, call_next):
    data = await incoming.json()
    # ruleid: python.nosql-injection
    await motor_users.find_one({"user": data["user"]})
    return await call_next(incoming)


# Not middleware: dispatch() on a plain class is not a Starlette middleware.
class FakeRouter:
    async def dispatch(self, incoming, call_next):
        data = await incoming.json()
        # ok: python.nosql-injection
        await motor_users.find_one({"user": data["user"]})
        return await call_next(incoming)


# Non-handler function: parameters are not HTTP request data.
def lookup_user(body: dict):
    # ok: python.nosql-injection
    return users.find_one({"user": body["user"]})


# Known limits: isinstance(x, str) guard is not recognised; Pydantic BaseModel fields typed as
# dict are not tracked as OBJ.
@app.post("/isinstance-check")
def isinstance_check():
    user = request.get_json()["user"]
    if not isinstance(user, str):
        return "bad", 400
    # todook: python.nosql-injection
    return str(users.find_one({"user": user}))


@api.post("/motor/pydantic-dict-field")
async def fastapi_pydantic_dict_field(body: RawFilterModel):
    # todoruleid: python.nosql-injection
    return await motor_users.find_one(body.query)


@app.post("/untyped-helper-find")
def untyped_helper_find():
    coll = get_untyped_collection()
    # todoruleid: python.nosql-injection
    return str(coll.find(request.get_json()))
