import json
import re
import regex
import socket
from typing import Annotated

from django.http import HttpResponse, JsonResponse
from django.views import View
from fastapi import Depends, FastAPI, Path, Request
from flask import Flask, request
import ldap
import ldap.dn
import ldap.filter
import ldap3
from ldap3 import Connection, Server
from ldap3.utils.conv import escape_filter_chars
from ldap3.utils.dn import escape_rdn
from pydantic import BaseModel
from starlette.middleware.base import BaseHTTPMiddleware

app = Flask(__name__)
api = FastAPI()

server = Server("ldap://localhost")
conn = Connection(server)
ldap_conn = ldap.initialize("ldap://localhost")

ALLOWED_BASES = {
    "eng": "ou=eng,dc=example,dc=com",
    "ops": "ou=ops,dc=example,dc=com",
}
DYNAMIC_BASES = {"eng": "ou=eng,dc=example,dc=com"}


# Flask + ldap3: search filter, search base DN, paged_search, Connection/rebind user DN.
@app.route("/ldap3/<dept>")
def flask_ldap3_unsafe(dept):
    u = request.args["u"]
    ou = request.form["ou"]
    body = request.get_json()
    # ruleid: python.ldap-injection
    conn.search("dc=example,dc=com", f"(uid={u})")
    # ruleid: python.ldap-injection
    conn.search(f"ou={ou},dc=example,dc=com", "(objectClass=*)")
    # ruleid: python.ldap-injection
    conn.search(search_base="dc=example,dc=com", search_filter=f"(cn={request.headers['X-User']})")
    # ruleid: python.ldap-injection
    conn.search(search_base=f"ou={dept},dc=example,dc=com", search_filter="(objectClass=*)")
    # ruleid: python.ldap-injection
    conn.extend.standard.paged_search("dc=example,dc=com", f"(mail={body['email']})")
    # ruleid: python.ldap-injection
    conn.extend.standard.paged_search(f"ou={ou},dc=example,dc=com", "(objectClass=*)")
    # ruleid: python.ldap-injection
    conn.extend.standard.paged_search(search_base="dc=example,dc=com", search_filter=f"(uid={u})")
    # ruleid: python.ldap-injection
    conn.extend.standard.paged_search(search_base=f"ou={ou},dc=example,dc=com", search_filter="(objectClass=*)")
    # ruleid: python.ldap-injection
    c1 = Connection(server, f"cn={u},dc=example,dc=com", password="secret")
    # ruleid: python.ldap-injection
    c2 = Connection(server, user=f"cn={request.cookies['cn']},dc=example,dc=com", password="secret")
    # ruleid: python.ldap-injection
    conn.rebind(f"cn={u},dc=example,dc=com", "secret")
    # ruleid: python.ldap-injection
    conn.rebind(user=f"cn={u},dc=example,dc=com", password="secret")
    # Cross-escaper mistakes: filter escaper in DN and DN escaper in filter MUST be reported.
    # ruleid: python.ldap-injection
    conn.search(f"cn={escape_filter_chars(u)},dc=example,dc=com", "(objectClass=*)")
    # ruleid: python.ldap-injection
    conn.search("dc=example,dc=com", f"(uid={escape_rdn(u)})")
    # ruleid: python.ldap-injection
    c3 = Connection(server, user=f"cn={escape_filter_chars(u)},dc=example,dc=com", password="p")
    # Dict propagators and mutated table.
    bag = {"k": "v"}
    bag["u"] = u
    # ruleid: python.ldap-injection
    conn.search("dc=example,dc=com", f"(uid={bag.get('u')})")
    # ruleid: python.ldap-injection
    conn.search(DYNAMIC_BASES[dept], "(objectClass=*)")
    # Sliced request data.
    # ruleid: python.ldap-injection
    conn.search("dc=example,dc=com", f"(uid={request.args['u'][:32]})")
    return str((c1, c2, c3))


@app.post("/bases")
def add_base():
    DYNAMIC_BASES[request.form["k"]] = request.form["v"]
    return "ok"


@app.route("/ldap3-safe/<dept>")
def flask_ldap3_safe(dept):
    u = request.args["u"]
    ou = request.args["ou"]
    # Matching escapers: escape_filter_chars for filter, escape_rdn for DN.
    # ok: python.ldap-injection
    conn.search("dc=example,dc=com", f"(uid={escape_filter_chars(u)})")
    # ok: python.ldap-injection
    conn.search("dc=example,dc=com", escape_filter_chars(u))
    # ok: python.ldap-injection
    conn.search(f"cn={escape_rdn(ou)},dc=example,dc=com", "(objectClass=*)")
    # ok: python.ldap-injection
    conn.search(f"cn={escape_rdn(ou)},dc=example,dc=com", f"(uid={escape_filter_chars(u)})")
    # ok: python.ldap-injection
    c1 = Connection(server, user=f"cn={escape_rdn(u)},dc=example,dc=com", password="secret")
    # ok: python.ldap-injection
    conn.rebind(user=f"cn={escape_rdn(u)},dc=example,dc=com", password="secret")
    # Constants, allow-list, int conversion, harmless argument positions.
    # ok: python.ldap-injection
    conn.search("dc=example,dc=com", "(objectClass=person)")
    # ok: python.ldap-injection
    conn.search(ALLOWED_BASES[dept], f"(uid={int(request.args['id'])})")
    # ok: python.ldap-injection
    conn.search(ALLOWED_BASES.get(dept, "ou=eng,dc=example,dc=com"), "(objectClass=*)")
    # ok: python.ldap-injection
    conn.search("dc=example,dc=com", "(objectClass=*)", attributes=[u])
    # ok: python.ldap-injection
    c2 = Connection(server, user="cn=svc,dc=example,dc=com", password=u)
    return str((c1, c2))


# Flask + python-ldap: search, search_s, search_st, search_ext, search_ext_s, simple_bind*, bind*.
@app.route("/pyldap")
def flask_pyldap_unsafe():
    u = request.args["u"]
    ou = request.args["ou"]
    # ruleid: python.ldap-injection
    ldap_conn.search("dc=example,dc=com", ldap.SCOPE_SUBTREE, f"(uid={u})")
    # ruleid: python.ldap-injection
    ldap_conn.search(base="dc=example,dc=com", scope=ldap.SCOPE_SUBTREE, filterstr=f"(uid={u})")
    # ruleid: python.ldap-injection
    ldap_conn.search(f"ou={ou},dc=example,dc=com", ldap.SCOPE_SUBTREE)
    # ruleid: python.ldap-injection
    ldap_conn.search(base=f"ou={ou},dc=example,dc=com", scope=ldap.SCOPE_SUBTREE)
    # ruleid: python.ldap-injection
    ldap_conn.search_s("dc=example,dc=com", ldap.SCOPE_SUBTREE, f"(uid={u})")
    # ruleid: python.ldap-injection
    ldap_conn.search_s(f"ou={ou},dc=example,dc=com", ldap.SCOPE_SUBTREE, "(objectClass=*)")
    # ruleid: python.ldap-injection
    ldap_conn.search_s(base="dc=example,dc=com", scope=ldap.SCOPE_SUBTREE, filterstr=f"(uid={u})")
    # ruleid: python.ldap-injection
    ldap_conn.search_s(base=f"ou={ou},dc=example,dc=com", scope=ldap.SCOPE_SUBTREE, filterstr="(objectClass=*)")
    # ruleid: python.ldap-injection
    ldap_conn.search_st("dc=example,dc=com", ldap.SCOPE_SUBTREE, f"(uid={u})")
    # ruleid: python.ldap-injection
    ldap_conn.search_st(base="dc=example,dc=com", scope=ldap.SCOPE_SUBTREE, filterstr=f"(uid={u})")
    # ruleid: python.ldap-injection
    ldap_conn.search_st(f"ou={ou},dc=example,dc=com", ldap.SCOPE_SUBTREE)
    # ruleid: python.ldap-injection
    ldap_conn.search_st(base=f"ou={ou},dc=example,dc=com", scope=ldap.SCOPE_SUBTREE)
    # ruleid: python.ldap-injection
    ldap_conn.search_ext("dc=example,dc=com", ldap.SCOPE_SUBTREE, f"(uid={u})")
    # ruleid: python.ldap-injection
    ldap_conn.search_ext(base="dc=example,dc=com", scope=ldap.SCOPE_SUBTREE, filterstr=f"(uid={u})")
    # ruleid: python.ldap-injection
    ldap_conn.search_ext(f"ou={ou},dc=example,dc=com", ldap.SCOPE_SUBTREE)
    # ruleid: python.ldap-injection
    ldap_conn.search_ext(base=f"ou={ou},dc=example,dc=com", scope=ldap.SCOPE_SUBTREE)
    # ruleid: python.ldap-injection
    ldap_conn.search_ext_s("dc=example,dc=com", ldap.SCOPE_SUBTREE, f"(uid={u})")
    # ruleid: python.ldap-injection
    ldap_conn.search_ext_s(base="dc=example,dc=com", scope=ldap.SCOPE_SUBTREE, filterstr=f"(uid={u})")
    # ruleid: python.ldap-injection
    ldap_conn.search_ext_s(f"ou={ou},dc=example,dc=com", ldap.SCOPE_SUBTREE)
    # ruleid: python.ldap-injection
    ldap_conn.search_ext_s(base=f"ou={ou},dc=example,dc=com", scope=ldap.SCOPE_SUBTREE)
    # ruleid: python.ldap-injection
    ldap_conn.simple_bind_s(f"cn={u},dc=example,dc=com", "secret")
    # ruleid: python.ldap-injection
    ldap_conn.simple_bind_s(who=f"cn={u},dc=example,dc=com", cred="secret")
    # ruleid: python.ldap-injection
    ldap_conn.simple_bind(f"cn={u},dc=example,dc=com", "secret")
    # ruleid: python.ldap-injection
    ldap_conn.simple_bind(who=f"cn={u},dc=example,dc=com", cred="secret")
    # ruleid: python.ldap-injection
    ldap_conn.bind_s(f"cn={u},dc=example,dc=com", "secret")
    # ruleid: python.ldap-injection
    ldap_conn.bind_s(who=f"cn={u},dc=example,dc=com", cred="secret")
    # ruleid: python.ldap-injection
    ldap_conn.bind(f"cn={u},dc=example,dc=com", "secret")
    # ruleid: python.ldap-injection
    ldap_conn.bind(who=f"cn={u},dc=example,dc=com", cred="secret")
    # Tainted template passed to filter_format is NOT safe.
    # ruleid: python.ldap-injection
    ldap_conn.search_s("dc=example,dc=com", ldap.SCOPE_SUBTREE, ldap.filter.filter_format(u, ["x"]))
    # Cross-escaper mistakes in python-ldap MUST be reported.
    # ruleid: python.ldap-injection
    ldap_conn.search_s(f"cn={ldap.filter.escape_filter_chars(u)},dc=example,dc=com", ldap.SCOPE_SUBTREE, "(objectClass=*)")
    # ruleid: python.ldap-injection
    ldap_conn.search_s(ldap.filter.filter_format("cn=%s,dc=example,dc=com", [u]), ldap.SCOPE_SUBTREE, "(objectClass=*)")
    # ruleid: python.ldap-injection
    ldap_conn.simple_bind_s(f"cn={ldap.filter.escape_filter_chars(u)},dc=example,dc=com", "secret")
    # ruleid: python.ldap-injection
    ldap_conn.search_s("dc=example,dc=com", ldap.SCOPE_SUBTREE, f"(uid={ldap.dn.escape_dn_chars(u)})")
    return "ok"


@app.route("/pyldap-safe")
def flask_pyldap_safe():
    u = request.args["u"]
    ou = request.args["ou"]
    # ok: python.ldap-injection
    ldap_conn.search_s("dc=example,dc=com", ldap.SCOPE_SUBTREE, f"(uid={ldap.filter.escape_filter_chars(u)})")
    # ok: python.ldap-injection
    ldap_conn.search_s("dc=example,dc=com", ldap.SCOPE_SUBTREE, ldap.filter.filter_format("(uid=%s)", [u]))
    # ok: python.ldap-injection
    ldap_conn.search_s(f"cn={ldap.dn.escape_dn_chars(ou)},dc=example,dc=com", ldap.SCOPE_SUBTREE, "(objectClass=*)")
    # ok: python.ldap-injection
    ldap_conn.simple_bind_s(f"cn={ldap.dn.escape_dn_chars(u)},dc=example,dc=com", "secret")
    # ok: python.ldap-injection
    ldap_conn.simple_bind_s("cn=svc,dc=example,dc=com", u)
    # Look-alikes in a file that also imports ldap/ldap3: re.search, regex.search and socket.bind.
    # ok: python.ldap-injection
    m1 = re.search(r"^\w+$", u)
    # ok: python.ldap-injection
    m1b = re.search(u, "text")
    # ok: python.ldap-injection
    m1c = re.search(r"^\w+$", "text", u)
    # ok: python.ldap-injection
    m2 = re.compile(r"^\w+$").search(u)
    # ok: python.ldap-injection
    m3 = regex.search(r"^\w+$", u)
    # ok: python.ldap-injection
    m3b = regex.search(u, "text")
    # ok: python.ldap-injection
    m3c = regex.search(r"^\w+$", "text", u)
    sock = socket.socket()
    # ok: python.ldap-injection
    sock.bind((u, 8080))
    return str((m1, m1b, m1c, m2, m3, m3b, m3c))


# Django views and CBV.
def django_ldap(request, uid):
    payload = json.loads(request.body)
    # ruleid: python.ldap-injection
    conn.search("dc=example,dc=com", f"(uid={uid})")
    # ruleid: python.ldap-injection
    ldap_conn.search_s(f"ou={payload['ou']},dc=example,dc=com", ldap.SCOPE_SUBTREE, "(objectClass=*)")
    # ok: python.ldap-injection
    conn.search("dc=example,dc=com", f"(uid={escape_filter_chars(request.GET['u'])})")
    return JsonResponse({"ok": True})


class DirectoryView(View):
    def post(self, request):
        # ruleid: python.ldap-injection
        conn.search("dc=example,dc=com", f"(cn={self.request.POST['cn']})")
        return HttpResponse("ok")


# FastAPI and Starlette middleware.
class UserLookup(BaseModel):
    username: str
    org: str


def get_base_dn():
    return "ou=default,dc=example,dc=com"


BaseDnDep = Annotated[str, Depends(get_base_dn)]


@api.post("/ldap/{org}")
async def fastapi_ldap(
    org: str,
    body: UserLookup,
    request: Request,
    uid: Annotated[int, Path()] = 1,
    base_dn: BaseDnDep = "ou=default,dc=example,dc=com",
    dep_dn: str = Depends(get_base_dn),
):
    # ruleid: python.ldap-injection
    conn.search("dc=example,dc=com", f"(uid={body.username})")
    # ruleid: python.ldap-injection
    conn.search(f"ou={org},dc=example,dc=com", "(objectClass=*)")
    # ruleid: python.ldap-injection
    ldap_conn.simple_bind_s(f"cn={request.headers['X-CN']},dc=example,dc=com", "secret")
    # Safe: dependencies, int path param, matching escapers.
    # ok: python.ldap-injection
    conn.search(base_dn, f"(uid={uid})")
    # ok: python.ldap-injection
    conn.search(dep_dn, f"(uid={escape_filter_chars(body.username)})")
    return {"ok": True}


class LdapAuditMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, incoming, call_next):
        # ruleid: python.ldap-injection
        conn.search("dc=example,dc=com", f"(uid={incoming.headers['X-User']})")
        return await call_next(incoming)


@api.middleware("http")
async def ldap_http_middleware(incoming, call_next):
    # ruleid: python.ldap-injection
    ldap_conn.search_s(f"ou={incoming.query_params['ou']},dc=example,dc=com", ldap.SCOPE_SUBTREE)
    return await call_next(incoming)


# Non-handler helper: parameters are not HTTP request data.
def find_entry(uid: str):
    # ok: python.ldap-injection
    return conn.search("dc=example,dc=com", f"(uid={uid})")


# Known limits: mixing an escaped value and a raw tainted value in the same filter expression is
# missed because the FILTER_ESC label propagates across the string; membership allow-list checks
# are not recognised.
@app.route("/mixed")
def mixed_escaped_and_raw():
    u = request.args["u"]
    dept = request.args["dept"]
    # todoruleid: python.ldap-injection
    conn.search("dc=example,dc=com", f"(&(uid={escape_filter_chars(u)})(ou={dept}))")
    if dept not in ("eng", "ops"):
        return "bad", 400
    # todook: python.ldap-injection
    conn.search(f"ou={dept},dc=example,dc=com", "(objectClass=*)")
    return "ok"
