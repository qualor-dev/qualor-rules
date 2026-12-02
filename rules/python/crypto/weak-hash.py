import hashlib
import hashlib as hl
import hmac
from hashlib import file_digest, md5, new as hash_new, sha1, sha256
from cryptography.hazmat.primitives import hashes, hmac as crypto_hmac
from cryptography.hazmat.primitives.hashes import MD5 as CryptoMD5, SHA1 as CryptoSHA1, SHA256 as CryptoSHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.twofactor.hotp import HOTP
from cryptography.hazmat.primitives.twofactor.totp import TOTP
from Crypto.Hash import (
    BLAKE2b as PyCryptoBLAKE2b,
    HMAC as PyCryptoHMAC,
    MD2 as PyCryptoMD2,
    MD4 as PyCryptoMD4,
    MD5 as PyCryptoMD5,
    SHA as PyCryptoSHA,
    SHA1 as PyCryptoSHA1,
    SHA256 as PyCryptoSHA256,
)
from Cryptodome.Hash import (
    HMAC as PyCryptodomeHMAC,
    MD2 as PyCryptodomeMD2,
    MD4 as PyCryptodomeMD4,
    MD5 as PyCryptodomeMD5,
    SHA as PyCryptodomeSHA,
    SHA1 as PyCryptodomeSHA1,
    SHA256 as PyCryptodomeSHA256,
)


# --- hashlib: unsafe forms ---


def hashlib_unsafe(data: bytes, fileobj):
    # ruleid: python.weak-hash
    h1 = hashlib.md5(data)
    # ruleid: python.weak-hash
    h2 = hashlib.sha1(data)
    # ruleid: python.weak-hash
    h3 = hashlib.md5(data, usedforsecurity=True)
    # ruleid: python.weak-hash
    h4 = hashlib.sha1(data, usedforsecurity=True)
    # Aliased module and directly imported constructors.
    # ruleid: python.weak-hash
    h5 = hl.md5(data)
    # ruleid: python.weak-hash
    h6 = hl.sha1(data)
    # ruleid: python.weak-hash
    h7 = md5(data)
    # ruleid: python.weak-hash
    h8 = sha1(data)
    # hashlib.new with weak algorithm names (various cases and spellings).
    # ruleid: python.weak-hash
    h9 = hashlib.new("md5", data)
    # ruleid: python.weak-hash
    h10 = hashlib.new("MD5", data)
    # ruleid: python.weak-hash
    h11 = hashlib.new("sha1", data)
    # ruleid: python.weak-hash
    h12 = hashlib.new("SHA1", data)
    # ruleid: python.weak-hash
    h13 = hashlib.new("sha-1", data)
    # ruleid: python.weak-hash
    h14 = hashlib.new("SHA-1", data)
    # ruleid: python.weak-hash
    h15 = hashlib.new("md4", data)
    # ruleid: python.weak-hash
    h16 = hashlib.new("MD2", data)
    # ruleid: python.weak-hash
    h17 = hashlib.new("sha", data)
    # ruleid: python.weak-hash
    h18 = hashlib.new(name="md5", data=data)
    # ruleid: python.weak-hash
    h19 = hash_new("sha1", data)
    # Local constant propagated into hashlib.new.
    alg = "md5"
    # ruleid: python.weak-hash
    h20 = hashlib.new(alg, data)
    # Python 3.11+ hashlib.file_digest with weak algorithm name or constructor.
    # ruleid: python.weak-hash
    h21 = hashlib.file_digest(fileobj, "md5")
    # ruleid: python.weak-hash
    h22 = hashlib.file_digest(fileobj, "SHA-1")
    # ruleid: python.weak-hash
    h23 = hashlib.file_digest(fileobj, hashlib.md5)
    # ruleid: python.weak-hash
    h24 = hashlib.file_digest(fileobj, hashlib.sha1)
    # ruleid: python.weak-hash
    h25 = hashlib.file_digest(fileobj, md5)
    # ruleid: python.weak-hash
    h26 = hashlib.file_digest(fileobj, digest="md5")
    # ruleid: python.weak-hash
    h27 = hashlib.file_digest(fileobj, digest=hashlib.md5)
    # ruleid: python.weak-hash
    h28 = hashlib.file_digest(fileobj, digest=hashlib.sha1)
    # ruleid: python.weak-hash
    h29 = file_digest(fileobj, "sha1")
    return (
        h1, h2, h3, h4, h5, h6, h7, h8, h9, h10,
        h11, h12, h13, h14, h15, h16, h17, h18, h19, h20,
        h21, h22, h23, h24, h25, h26, h27, h28, h29,
    )


# --- cryptography: unsafe forms ---


def cryptography_unsafe(data: bytes):
    # ruleid: python.weak-hash
    d1 = hashes.Hash(hashes.MD5())
    d1.update(data)
    # ruleid: python.weak-hash
    d2 = hashes.Hash(hashes.SHA1())
    d2.update(data)
    # Direct imports of MD5 / SHA1.
    # ruleid: python.weak-hash
    d3 = hashes.Hash(CryptoMD5())
    d3.update(data)
    # ruleid: python.weak-hash
    d4 = hashes.Hash(CryptoSHA1())
    d4.update(data)
    # Assigned to a local variable and passed to Hash (not HMAC).
    # ruleid: python.weak-hash
    weak_alg = hashes.SHA1()
    d5 = hashes.Hash(weak_alg)
    d5.update(data)
    return d1, d2, d3, d4, d5


# --- PyCryptodome (Crypto.Hash and Cryptodome.Hash): unsafe forms ---


def pycryptodome_unsafe(data: bytes):
    # ruleid: python.weak-hash
    c1 = PyCryptoMD2.new(data)
    # ruleid: python.weak-hash
    c2 = PyCryptoMD4.new(data)
    # ruleid: python.weak-hash
    c3 = PyCryptoMD5.new(data)
    # ruleid: python.weak-hash
    c4 = PyCryptoSHA.new(data)
    # ruleid: python.weak-hash
    c5 = PyCryptoSHA1.new(data)
    # ruleid: python.weak-hash
    d1 = PyCryptodomeMD2.new(data)
    # ruleid: python.weak-hash
    d2 = PyCryptodomeMD4.new(data)
    # ruleid: python.weak-hash
    d3 = PyCryptodomeMD5.new(data)
    # ruleid: python.weak-hash
    d4 = PyCryptodomeSHA.new(data)
    # ruleid: python.weak-hash
    d5 = PyCryptodomeSHA1.new(data)
    return c1, c2, c3, c4, c5, d1, d2, d3, d4, d5


# --- Safe forms (ok:) ---


def hashlib_safe(data: bytes, key: bytes, fileobj):
    # Explicit non-security marker (Python 3.9+ usedforsecurity=False).
    # ok: python.weak-hash
    s1 = hashlib.md5(data, usedforsecurity=False)
    # ok: python.weak-hash
    s2 = hashlib.sha1(data, usedforsecurity=False)
    # ok: python.weak-hash
    s3 = hashlib.md5(usedforsecurity=False)
    # ok: python.weak-hash
    s4 = md5(data, usedforsecurity=False)
    # ok: python.weak-hash
    s5 = sha1(data, usedforsecurity=False)
    # ok: python.weak-hash
    s6 = hashlib.new("md5", data, usedforsecurity=False)
    # ok: python.weak-hash
    s7 = hashlib.new(name="sha1", data=data, usedforsecurity=False)

    # Strong hash functions.
    # ok: python.weak-hash
    s8 = hashlib.sha256(data)
    # ok: python.weak-hash
    s9 = hashlib.sha384(data)
    # ok: python.weak-hash
    s10 = hashlib.sha512(data)
    # ok: python.weak-hash
    s11 = hashlib.blake2b(data)
    # ok: python.weak-hash
    s12 = hashlib.blake2s(data)
    # ok: python.weak-hash
    s13 = hashlib.sha3_256(data)
    # ok: python.weak-hash
    s14 = hashlib.new("sha256", data)
    # ok: python.weak-hash
    s15 = sha256(data)
    # ok: python.weak-hash
    s16 = hashlib.file_digest(fileobj, "sha256")
    # ok: python.weak-hash
    s17 = hashlib.file_digest(fileobj, hashlib.sha256)
    # ok: python.weak-hash
    s18 = hashlib.file_digest(fileobj, lambda: hashlib.md5(usedforsecurity=False))

    # HMAC-SHA1 / HMAC-MD5 (TOTP, webhooks, OAuth signatures).
    # ok: python.weak-hash
    m1 = hmac.new(key, data, hashlib.sha1)
    # ok: python.weak-hash
    m2 = hmac.new(key, data, digestmod=hashlib.md5)
    # ok: python.weak-hash
    m3 = hmac.new(key, data, "sha1")
    # ok: python.weak-hash
    m4 = hmac.HMAC(key, data, hashlib.sha1)
    # ok: python.weak-hash
    m5 = hmac.digest(key, data, hashlib.sha1)
    # ok: python.weak-hash
    m6 = hmac.digest(key, data, "md5")
    # ok: python.weak-hash
    m7 = hashlib.pbkdf2_hmac("sha1", data, key, 100000)

    return (
        s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12, s13, s14, s15, s16, s17, s18,
        m1, m2, m3, m4, m5, m6, m7,
    )


def cryptography_safe(data: bytes, key: bytes, salt: bytes):
    # Strong hash algorithms.
    # ok: python.weak-hash
    d1 = hashes.Hash(hashes.SHA256())
    # ok: python.weak-hash
    d2 = hashes.Hash(hashes.SHA384())
    # ok: python.weak-hash
    d3 = hashes.Hash(hashes.SHA512())
    # ok: python.weak-hash
    d4 = hashes.Hash(hashes.BLAKE2b(64))
    # ok: python.weak-hash
    d5 = hashes.Hash(CryptoSHA256())

    # HMAC / HOTP / TOTP / PBKDF2HMAC / HKDF / HKDFExpand using SHA-1 or MD5.
    # ok: python.weak-hash
    m1 = crypto_hmac.HMAC(key, hashes.SHA1())
    # ok: python.weak-hash
    m2 = crypto_hmac.HMAC(key, hashes.MD5())
    # ok: python.weak-hash
    m3 = crypto_hmac.HMAC(key, algorithm=CryptoSHA1())
    # ok: python.weak-hash
    m4 = HOTP(key, 6, hashes.SHA1())
    # ok: python.weak-hash
    m5 = TOTP(key, 6, hashes.SHA1(), 30)
    # ok: python.weak-hash
    k1 = PBKDF2HMAC(algorithm=hashes.SHA1(), length=32, salt=salt, iterations=600000)
    # ok: python.weak-hash
    k2 = HKDF(algorithm=hashes.SHA1(), length=32, salt=salt, info=b"ctx")
    # ok: python.weak-hash
    k3 = HKDFExpand(algorithm=hashes.SHA1(), length=32, info=b"ctx")

    # Local variable passed only to HMAC / HOTP / TOTP / PBKDF2HMAC / HKDF / HKDFExpand
    # (positional and keyword algorithm= forms).
    # ok: python.weak-hash
    hmac_alg = hashes.SHA1()
    m6 = crypto_hmac.HMAC(key, hmac_alg)
    # ok: python.weak-hash
    hmac_kw_alg = hashes.SHA1()
    m6b = crypto_hmac.HMAC(key, algorithm=hmac_kw_alg)
    # ok: python.weak-hash
    hmac_md5_alg = hashes.MD5()
    m7 = crypto_hmac.HMAC(key, hmac_md5_alg)
    # ok: python.weak-hash
    hmac_md5_kw_alg = hashes.MD5()
    m7b = crypto_hmac.HMAC(key, algorithm=hmac_md5_kw_alg)
    # ok: python.weak-hash
    totp_alg = hashes.SHA1()
    m8 = TOTP(key, 6, totp_alg, 30)
    # ok: python.weak-hash
    totp_kw_alg = hashes.SHA1()
    m8b = TOTP(key, 6, algorithm=totp_kw_alg, time_step=30)
    # ok: python.weak-hash
    hotp_alg = hashes.SHA1()
    m9 = HOTP(key, 6, hotp_alg)
    # ok: python.weak-hash
    hotp_kw_alg = hashes.SHA1()
    m9b = HOTP(key, 6, algorithm=hotp_kw_alg)
    # ok: python.weak-hash
    pbkdf2_sha1_alg = hashes.SHA1()
    k4 = PBKDF2HMAC(algorithm=pbkdf2_sha1_alg, length=32, salt=salt, iterations=600000)
    # ok: python.weak-hash
    pbkdf2_sha1_pos = hashes.SHA1()
    k4b = PBKDF2HMAC(pbkdf2_sha1_pos, 32, salt, 600000)
    # ok: python.weak-hash
    pbkdf2_md5_alg = hashes.MD5()
    k5 = PBKDF2HMAC(pbkdf2_md5_alg, 32, salt, 600000)
    # ok: python.weak-hash
    pbkdf2_md5_kw = hashes.MD5()
    k5b = PBKDF2HMAC(algorithm=pbkdf2_md5_kw, length=32, salt=salt, iterations=600000)
    # ok: python.weak-hash
    hkdf_sha1_alg = hashes.SHA1()
    k6 = HKDF(algorithm=hkdf_sha1_alg, length=32, salt=salt, info=b"ctx")
    # ok: python.weak-hash
    hkdf_sha1_pos = hashes.SHA1()
    k6b = HKDF(hkdf_sha1_pos, 32, salt, b"ctx")
    # ok: python.weak-hash
    hkdf_md5_alg = hashes.MD5()
    k7 = HKDF(hkdf_md5_alg, 32, salt, b"ctx")
    # ok: python.weak-hash
    hkdf_md5_kw = hashes.MD5()
    k7b = HKDF(algorithm=hkdf_md5_kw, length=32, salt=salt, info=b"ctx")
    # ok: python.weak-hash
    hkdf_exp_sha1_alg = hashes.SHA1()
    k8 = HKDFExpand(algorithm=hkdf_exp_sha1_alg, length=32, info=b"ctx")
    # ok: python.weak-hash
    hkdf_exp_sha1_pos = hashes.SHA1()
    k8b = HKDFExpand(hkdf_exp_sha1_pos, 32, b"ctx")
    # ok: python.weak-hash
    hkdf_exp_md5_alg = hashes.MD5()
    k9 = HKDFExpand(hkdf_exp_md5_alg, 32, b"ctx")
    # ok: python.weak-hash
    hkdf_exp_md5_kw = hashes.MD5()
    k9b = HKDFExpand(algorithm=hkdf_exp_md5_kw, length=32, info=b"ctx")

    return (
        d1, d2, d3, d4, d5,
        m1, m2, m3, m4, m5, m6, m6b, m7, m7b, m8, m8b, m9, m9b,
        k1, k2, k3, k4, k4b, k5, k5b, k6, k6b, k7, k7b, k8, k8b, k9, k9b,
    )


def pycryptodome_safe(data: bytes, key: bytes):
    # Strong hash algorithms.
    # ok: python.weak-hash
    c1 = PyCryptoSHA256.new(data)
    # ok: python.weak-hash
    c2 = PyCryptodomeSHA256.new(data)
    # ok: python.weak-hash
    c3 = PyCryptoBLAKE2b.new(data=data, digest_bits=256)

    # PyCryptodome HMAC with MD5 / SHA1 (module or hash object).
    # ok: python.weak-hash
    m1 = PyCryptoHMAC.new(key, data, digestmod=PyCryptoSHA1)
    # ok: python.weak-hash
    m2 = PyCryptoHMAC.new(key, data, digestmod=PyCryptoMD5.new())
    # ok: python.weak-hash
    m3 = PyCryptodomeHMAC.new(key, data, digestmod=PyCryptodomeSHA1)
    # ok: python.weak-hash
    m4 = PyCryptodomeHMAC.new(key, data, digestmod=PyCryptodomeMD5.new())
    return c1, c2, c3, m1, m2, m3, m4


class CustomHasher:
    def md5(self, data):
        return data

    def sha1(self, data):
        return data

    def new(self, alg, data):
        return data


def shadowing_safe(hashlib, data):
    # Parameter named `hashlib` shadows the stdlib module.
    # ok: python.weak-hash
    return hashlib.md5(data)


def local_shadowing_safe(data):
    hashlib = CustomHasher()
    # Local variable `hashlib` shadows the stdlib module.
    # ok: python.weak-hash
    return hashlib.md5(data)


# --- Known limits ---


def limits(data: bytes, alg_name: str):
    # Dynamic algorithm name from a parameter or config is not resolved.
    # todoruleid: python.weak-hash
    h1 = hashlib.new(alg_name, data)

    # Dynamic constructor lookup via getattr is not followed.
    # todoruleid: python.weak-hash
    h2 = getattr(hashlib, "md5")(data)

    return h1, h2
