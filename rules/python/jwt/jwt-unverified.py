import jwt
from jwt import PyJWT, api_jwt, decode as pyjwt_decode
from jose import jwt as jose_jwt
from jose.jwt import get_unverified_claims
from authlib.jose import JsonWebSignature, JsonWebToken, jwt as authlib_jwt
from joserfc import jws as joserfc_jws, jwt as joserfc_jwt


# PyJWT: signature verification disabled via options or legacy verify=False.
def pyjwt_unverified(token, key):
    # ruleid: python.jwt-unverified
    a = jwt.decode(token, options={"verify_signature": False})
    # ruleid: python.jwt-unverified
    b = jwt.decode(token, key, algorithms=["HS256"], options={"verify_exp": True, "verify_signature": False})
    # ruleid: python.jwt-unverified
    c = jwt.decode_complete(token, options={"verify_signature": False})
    # ruleid: python.jwt-unverified
    d = api_jwt.decode(token, options={"verify_signature": False})
    # ruleid: python.jwt-unverified
    e = api_jwt.decode_complete(token, options={"verify_signature": False})
    # ruleid: python.jwt-unverified
    f = pyjwt_decode(token, verify=False)
    # ruleid: python.jwt-unverified
    g = jwt.decode(token, key, verify=False)
    # ruleid: python.jwt-unverified
    h = api_jwt.decode(token, verify=False)
    # ruleid: python.jwt-unverified
    i = PyJWT().decode(token, options={"verify_signature": False})
    # ruleid: python.jwt-unverified
    j = PyJWT().decode(token, verify=False)
    # ruleid: python.jwt-unverified
    k = PyJWT().decode_complete(token, options={"verify_signature": False})
    client = PyJWT()
    # ruleid: python.jwt-unverified
    m = client.decode(token, options={"verify_signature": False})
    # ruleid: python.jwt-unverified
    n = client.decode(token, verify=False)
    # ruleid: python.jwt-unverified
    o = client.decode_complete(token, options={"verify_signature": False})
    opts = {"verify_signature": False}
    # ruleid: python.jwt-unverified
    p = jwt.decode(token, options=opts)
    # ruleid: python.jwt-unverified
    q = jwt.decode_complete(token, options=opts)
    mut_opts = {}
    mut_opts["verify_signature"] = False
    # ruleid: python.jwt-unverified
    r = jwt.decode(token, options=mut_opts)
    return a, b, c, d, e, f, g, h, i, j, k, m, n, o, p, q, r


# PyJWT: "none" algorithm enabled in decode or encode.
def pyjwt_none_alg(token, key, payload):
    # ruleid: python.jwt-unverified
    a = jwt.decode(token, key, algorithms=["none"])
    # ruleid: python.jwt-unverified
    b = jwt.decode(token, key, algorithms=["HS256", "none"])
    # ruleid: python.jwt-unverified
    c = jwt.decode(token, key, algorithms=("None",))
    # ruleid: python.jwt-unverified
    d = jwt.decode(token, key, algorithms={"NONE"})
    # ruleid: python.jwt-unverified
    e = jwt.decode(token, key, ["none"])
    # ruleid: python.jwt-unverified
    f = jwt.decode_complete(token, key, algorithms=["none"])
    # ruleid: python.jwt-unverified
    g = api_jwt.decode(token, key, algorithms=["none"])
    # ruleid: python.jwt-unverified
    h = PyJWT().decode(token, key, algorithms=["none"])
    client = PyJWT()
    # ruleid: python.jwt-unverified
    i = client.decode(token, key, algorithms=["none"])
    algs = ["RS256", "none"]
    # ruleid: python.jwt-unverified
    j = jwt.decode(token, key, algorithms=algs)
    # ruleid: python.jwt-unverified
    k = jwt.encode(payload, None, algorithm="none")
    return a, b, c, d, e, f, g, h, i, j, k


# python-jose: get_unverified_claims, verify_signature=False, and "none" algorithm.
def python_jose_unverified(token, key, payload):
    # ruleid: python.jwt-unverified
    a = jose_jwt.get_unverified_claims(token)
    # ruleid: python.jwt-unverified
    b = get_unverified_claims(token)
    # ruleid: python.jwt-unverified
    c = jose_jwt.decode(token, key, options={"verify_signature": False})
    opts = {"verify_signature": False, "verify_aud": False}
    # ruleid: python.jwt-unverified
    d = jose_jwt.decode(token, key, options=opts)
    # ruleid: python.jwt-unverified
    e = jose_jwt.decode(token, key, algorithms=["none"])
    # ruleid: python.jwt-unverified
    f = jose_jwt.decode(token, key, algorithms="none")
    # ruleid: python.jwt-unverified
    g = jose_jwt.decode(token, key, ["HS256", "none"])
    algs = ["none"]
    # ruleid: python.jwt-unverified
    h = jose_jwt.decode(token, key, algorithms=algs)
    # ruleid: python.jwt-unverified
    i = jose_jwt.encode(payload, key, algorithm="none")
    return a, b, c, d, e, f, g, h, i


# Authlib and joserfc: "none" algorithm enabled.
def authlib_and_joserfc_none(token, key, payload):
    # ruleid: python.jwt-unverified
    a = JsonWebToken(["none"])
    # ruleid: python.jwt-unverified
    b = JsonWebToken(["RS256", "none"])
    # ruleid: python.jwt-unverified
    c = JsonWebToken(algorithms=["none"])
    # ruleid: python.jwt-unverified
    d = JsonWebToken("none")
    # ruleid: python.jwt-unverified
    e = JsonWebSignature(["none"])
    # ruleid: python.jwt-unverified
    f = JsonWebSignature(algorithms=["HS256", "none"])
    # ruleid: python.jwt-unverified
    g = authlib_jwt.encode({"alg": "none"}, payload, key)
    # ruleid: python.jwt-unverified
    h = joserfc_jwt.decode(token, key, algorithms=["none"])
    # ruleid: python.jwt-unverified
    i = joserfc_jwt.decode(token, key, algorithms=["RS256", "NONE"])
    # ruleid: python.jwt-unverified
    j = joserfc_jws.JWSRegistry(algorithms=["none"])
    # ruleid: python.jwt-unverified
    k = joserfc_jws.deserialize_compact(token, key, algorithms=["none"])
    # ruleid: python.jwt-unverified
    m = joserfc_jwt.encode({"alg": "none"}, payload, key)
    # ruleid: python.jwt-unverified
    n = joserfc_jws.serialize_compact({"alg": "none"}, b"data", key)
    algs = ["HS256", "none"]
    # ruleid: python.jwt-unverified
    o = JsonWebToken(algs)
    # ruleid: python.jwt-unverified
    p = joserfc_jwt.decode(token, key, algorithms=algs)
    return a, b, c, d, e, f, g, h, i, j, k, m, n, o, p


# Safe: verified decoding, header-only inspection, disabling non-signature claims only.
def safe_jwt_usage(token, key, payload):
    # ok: python.jwt-unverified
    a = jwt.decode(token, key, algorithms=["RS256"])
    # ok: python.jwt-unverified
    b = jwt.decode(token, key, algorithms=["HS256"], options={"verify_exp": False})
    # ok: python.jwt-unverified
    c = jwt.decode(token, key, algorithms=["RS256"], options={"verify_signature": True, "verify_aud": False})
    # ok: python.jwt-unverified
    d = jwt.decode(token, key, algorithms=["RS256"], verify=True)
    # ok: python.jwt-unverified
    e = jwt.get_unverified_header(token)
    # ok: python.jwt-unverified
    f = jwt.decode_complete(token, key, algorithms=["ES256"])
    # ok: python.jwt-unverified
    g = jwt.encode(payload, key, algorithm="HS256")
    # ok: python.jwt-unverified
    h = PyJWT().decode(token, key, algorithms=["RS256"])
    # ok: python.jwt-unverified
    i = jose_jwt.decode(token, key, algorithms=["RS256"])
    # ok: python.jwt-unverified
    j = jose_jwt.decode(token, key, algorithms=["RS256"], options={"verify_exp": False})
    # ok: python.jwt-unverified
    k = jose_jwt.get_unverified_header(token)
    # ok: python.jwt-unverified
    m = jose_jwt.get_unverified_headers(token)
    # ok: python.jwt-unverified
    n = jose_jwt.encode(payload, key, algorithm="RS256")
    # ok: python.jwt-unverified
    o = JsonWebToken(["RS256"]).decode(token, key)
    # ok: python.jwt-unverified
    p = JsonWebSignature(["ES256"])
    # ok: python.jwt-unverified
    q = authlib_jwt.encode({"alg": "RS256"}, payload, key)
    # ok: python.jwt-unverified
    r = joserfc_jwt.decode(token, key, algorithms=["RS256"])
    # ok: python.jwt-unverified
    s = joserfc_jws.JWSRegistry(algorithms=["ES256"])
    # ok: python.jwt-unverified
    t = joserfc_jwt.encode({"alg": "HS256"}, payload, key)
    alg_map = {"none": ["RS256"]}
    # ok: python.jwt-unverified
    u = jwt.decode(token, key, algorithms=alg_map.get("none", ["RS256"]))
    return a, b, c, d, e, f, g, h, i, j, k, m, n, o, p, q, r, s, t, u


# Safe: look-alike decode() methods on unrelated classes.
class CustomDecoder:
    def decode(self, data, verify=False, options=None, algorithms=None):
        return data

    def get_unverified_claims(self, data):
        return {}


def safe_lookalikes(token):
    dec = CustomDecoder()
    # ok: python.jwt-unverified
    a = dec.decode(token, verify=False)
    # ok: python.jwt-unverified
    b = dec.decode(token, options={"verify_signature": False})
    # ok: python.jwt-unverified
    c = dec.decode(token, algorithms=["none"])
    # ok: python.jwt-unverified
    d = dec.get_unverified_claims(token)
    return a, b, c, d


# Known limits: options unpacked via **kwargs are not read.
def limit_unpacked_kwargs(token):
    kwargs = {"options": {"verify_signature": False}}
    # todoruleid: python.jwt-unverified
    return jwt.decode(token, **kwargs)


# Known limits: algorithm list mutated after creation is not followed.
def limit_mutated_algorithms(token, key):
    algs = ["HS256"]
    algs.append("none")
    # todoruleid: python.jwt-unverified
    return jwt.decode(token, key, algorithms=algs)
