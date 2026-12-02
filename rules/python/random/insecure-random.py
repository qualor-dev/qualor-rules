import asyncio
import os
import random
import random as rnd
import secrets
import string
import time
import uuid
from random import (
    Random,
    SystemRandom,
    choice,
    choices,
    getrandbits,
    randbytes,
    randint,
    random as rand_float,
    randrange,
    sample,
)

ALPHABET = string.ascii_letters + string.digits


class FakeRandom:
    def choice(self, seq):
        return seq[0]

    def randbytes(self, n):
        return b"\x00" * n


my_random = FakeRandom()


# --- Unsafe: random.randbytes anywhere (raw random bytes are typically keys/nonces/tokens) ---


def raw_randbytes():
    # ruleid: python.insecure-random
    buf = random.randbytes(16)
    # ruleid: python.insecure-random
    raw = rnd.randbytes(32)
    # ruleid: python.insecure-random
    direct = randbytes(16)
    # ruleid: python.insecure-random
    inline_rng = random.Random().randbytes(16)
    rng = random.Random()
    # ruleid: python.insecure-random
    inst_bytes = rng.randbytes(24)
    return buf, raw, direct, inline_rng, inst_bytes


# --- Unsafe: security-named variable assignments across all covered random functions ---


def security_variables():
    # ruleid: python.insecure-random
    token = "".join(random.choice(ALPHABET) for _ in range(32))
    # ruleid: python.insecure-random
    api_key = "".join(random.choices(ALPHABET, k=40))
    # ruleid: python.insecure-random
    password = "".join(random.sample(ALPHABET, 16))
    # ruleid: python.insecure-random
    otp = str(random.randint(100000, 999999))
    # ruleid: python.insecure-random
    pin = f"{random.randrange(0, 10000):04d}"
    # ruleid: python.insecure-random
    nonce = hex(random.getrandbits(128))
    # ruleid: python.insecure-random
    salt = str(random.random())
    # Annotated assignment.
    # ruleid: python.insecure-random
    csrf_token: str = "".join(random.choices(ALPHABET, k=32))
    # Loop accumulation via augmented assignment.
    reset_code = ""
    for _ in range(8):
        # ruleid: python.insecure-random
        reset_code += random.choice(string.digits)
    # Direct imports and aliased module.
    # ruleid: python.insecure-random
    secret = "".join(choice(ALPHABET) for _ in range(24))
    # ruleid: python.insecure-random
    session_id = hex(rnd.getrandbits(128))
    # ruleid: python.insecure-random
    invite_code = "".join(choices(ALPHABET, k=12))
    # ruleid: python.insecure-random
    recovery_code = "".join(sample(ALPHABET, 10))
    # ruleid: python.insecure-random
    verification_code = str(randint(100000, 999999))
    # ruleid: python.insecure-random
    auth_code = str(randrange(100000, 999999))
    # ruleid: python.insecure-random
    bearer_token = str(rand_float())
    return (
        token,
        api_key,
        password,
        otp,
        pin,
        nonce,
        salt,
        csrf_token,
        reset_code,
        secret,
        session_id,
        invite_code,
        recovery_code,
        verification_code,
        auth_code,
        bearer_token,
    )


# --- Unsafe: random.Random() instances (variable-bound and inline) ---


def random_instances(user):
    rng = random.Random()
    # ruleid: python.insecure-random
    secret_key = hex(rng.getrandbits(256))
    # ruleid: python.insecure-random
    verifier = "".join(rng.choice(ALPHABET) for _ in range(43))
    # ruleid: python.insecure-random
    passwd = "".join(rng.choices(ALPHABET, k=16))
    # ruleid: python.insecure-random
    otp_code = str(rng.randint(100000, 999999))
    # ruleid: python.insecure-random
    pin_code = str(rng.randrange(1000, 9999))
    # ruleid: python.insecure-random
    backup_code = "".join(rng.sample(ALPHABET, 8))
    # ruleid: python.insecure-random
    oauth_state = str(rng.random())
    # Inline Random() constructor across all covered methods.
    # ruleid: python.insecure-random
    challenge = "".join(Random().choices(ALPHABET, k=32))
    # ruleid: python.insecure-random
    user.reset_token = "".join(random.Random(42).choice(ALPHABET) for _ in range(24))
    # ruleid: python.insecure-random
    inline_otp = str(random.Random().randint(100000, 999999))
    # ruleid: python.insecure-random
    inline_pin = str(random.Random().randrange(1000, 9999))
    # ruleid: python.insecure-random
    inline_pwd = "".join(random.Random().sample(ALPHABET, 16))
    # ruleid: python.insecure-random
    inline_nonce = hex(random.Random().getrandbits(128))
    # ruleid: python.insecure-random
    inline_salt = str(random.Random().random())
    return (
        secret_key,
        verifier,
        passwd,
        otp_code,
        pin_code,
        backup_code,
        oauth_state,
        challenge,
        inline_otp,
        inline_pin,
        inline_pwd,
        inline_nonce,
        inline_salt,
    )


# --- Unsafe: security-named attributes, dict subscripts, dict literals, keyword arguments ---


def security_structures(user, session, create_account):
    # ruleid: python.insecure-random
    user.password = "".join(random.choices(ALPHABET, k=16))
    # ruleid: python.insecure-random
    user.api_key = hex(random.getrandbits(128))
    # ruleid: python.insecure-random
    user.reset_code += random.choice(string.digits)
    # ruleid: python.insecure-random
    session["csrf_token"] = "".join(random.choice(ALPHABET) for _ in range(32))
    # ruleid: python.insecure-random
    session["nonce"] = hex(random.getrandbits(96))
    payload = {
        # ruleid: python.insecure-random
        "token": "".join(random.choice(ALPHABET) for _ in range(32)),
        # ruleid: python.insecure-random
        "api_key": "".join(random.choices(ALPHABET, k=32)),
        # ruleid: python.insecure-random
        "otp": str(random.randint(100000, 999999)),
        # ruleid: python.insecure-random
        "pin": str(random.randrange(1000, 9999)),
        # ruleid: python.insecure-random
        "password": "".join(random.sample(ALPHABET, 16)),
        # ruleid: python.insecure-random
        "salt": hex(random.getrandbits(64)),
        # ruleid: python.insecure-random
        "nonce": str(random.random()),
    }
    create_account(
        username="alice",
        # ruleid: python.insecure-random
        password="".join(random.Random().choice(ALPHABET) for _ in range(16)),
        # ruleid: python.insecure-random
        invite_token="".join(random.Random().choices(ALPHABET, k=16)),
        # ruleid: python.insecure-random
        otp=str(random.Random().randint(100000, 999999)),
        # ruleid: python.insecure-random
        pin=str(random.Random().randrange(1000, 9999)),
        # ruleid: python.insecure-random
        secret="".join(random.Random().sample(ALPHABET, 16)),
        # ruleid: python.insecure-random
        nonce=hex(random.Random().getrandbits(128)),
        # ruleid: python.insecure-random
        salt=str(random.Random().random()),
    )
    return payload


def security_structures_non_join(create_account, pool):
    # Non-"".join(...) values in dict literals and keyword arguments, plus multiline "".join(...)
    # deduplication check (the dict value line stays ok; only the inner random call reports).
    payload = {
        # ruleid: python.insecure-random
        "token": random.choice(pool),
        # ruleid: python.insecure-random
        "api_key": "-".join(random.choices(ALPHABET, k=4)),
        # ruleid: python.insecure-random
        "password": str(random.sample(ALPHABET, 16)),
        # ok: python.insecure-random
        "csrf_token": "".join(
            # ruleid: python.insecure-random
            random.choices(ALPHABET, k=32)
        ),
    }
    create_account(
        # ruleid: python.insecure-random
        password=random.Random().choice(pool),
        # ruleid: python.insecure-random
        invite_token="-".join(random.Random().choices(ALPHABET, k=4)),
        # ruleid: python.insecure-random
        secret=str(random.Random().sample(ALPHABET, 16)),
    )
    return payload


# --- Unsafe: standalone "".join(...) alphabet builders outside security-named contexts ---


def gen_str(n: int = 32) -> str:
    # ruleid: python.insecure-random
    return "".join(random.choice(ALPHABET) for _ in range(n))


def make_code(n: int = 16) -> str:
    # ruleid: python.insecure-random
    return "".join([random.choice(ALPHABET) for _ in range(n)])


def get_csrf_token() -> str:
    # ruleid: python.insecure-random
    return "".join(random.choices(ALPHABET, k=32))


def standalone_alphabet_builders():
    # ruleid: python.insecure-random
    code = "".join(random.sample(ALPHABET, 12))
    # ruleid: python.insecure-random
    s = "".join(random.Random().choices(ALPHABET, k=20))
    rng = random.Random()
    # ruleid: python.insecure-random
    v = "".join(rng.choice(ALPHABET) for _ in range(24))
    return code, s, v


# --- Unsafe: security-named generator functions and methods ---


def generate_token(length: int = 32) -> str:
    # ruleid: python.insecure-random
    return "".join(random.choice(ALPHABET) for _ in range(length))


def make_password() -> str:
    chars = []
    for _ in range(16):
        # ruleid: python.insecure-random
        chars.append(random.choice(ALPHABET))
    return "".join(chars)


def create_otp() -> str:
    # ruleid: python.insecure-random
    return f"{random.randint(0, 999999):06d}"


def build_oauth_state() -> str:
    # ruleid: python.insecure-random
    return "".join(random.choices(ALPHABET, k=24))


def mint_cookie_secret() -> str:
    # ruleid: python.insecure-random
    return hex(random.getrandbits(256))


class AuthService:
    def new_session_key(self) -> str:
        # ruleid: python.insecure-random
        return hex(random.getrandbits(128))

    def generate_reset_code(self) -> str:
        # ruleid: python.insecure-random
        return str(random.randrange(100000, 999999))


# --- Safe: secrets module, random.SystemRandom, os.urandom, uuid.uuid4 ---


def safe_csprng():
    # ok: python.insecure-random
    token = secrets.token_hex(32)
    # ok: python.insecure-random
    url_token = secrets.token_urlsafe(32)
    # ok: python.insecure-random
    key_bytes = secrets.token_bytes(32)
    # ok: python.insecure-random
    password = "".join(secrets.choice(ALPHABET) for _ in range(20))
    # ok: python.insecure-random
    otp = str(secrets.randbelow(1000000))
    # ok: python.insecure-random
    nonce = hex(secrets.randbits(128))
    # random.SystemRandom uses os.urandom (CSPRNG).
    # ok: python.insecure-random
    sr_token = "".join(random.SystemRandom().choice(ALPHABET) for _ in range(32))
    # ok: python.insecure-random
    sr_key = "".join(random.SystemRandom().choices(ALPHABET, k=32))
    # ok: python.insecure-random
    sr_otp = str(random.SystemRandom().randint(100000, 999999))
    # ok: python.insecure-random
    sr_pin = str(random.SystemRandom().randrange(1000, 9999))
    # ok: python.insecure-random
    sr_sample = "".join(random.SystemRandom().sample(ALPHABET, 16))
    # ok: python.insecure-random
    sr_bits = hex(random.SystemRandom().getrandbits(128))
    # ok: python.insecure-random
    sr_bytes = random.SystemRandom().randbytes(32)
    sysrng = random.SystemRandom()
    # ok: python.insecure-random
    csrf_token = "".join(sysrng.choice(ALPHABET) for _ in range(32))
    sysrng2 = SystemRandom()
    # ok: python.insecure-random
    secret_key = hex(sysrng2.getrandbits(256))
    # ok: python.insecure-random
    os_salt = os.urandom(16)
    # ok: python.insecure-random
    session_id = str(uuid.uuid4())
    return (
        token,
        url_token,
        key_bytes,
        password,
        otp,
        nonce,
        sr_token,
        sr_key,
        sr_otp,
        sr_pin,
        sr_sample,
        sr_bits,
        sr_bytes,
        csrf_token,
        secret_key,
        os_salt,
        session_id,
    )


# --- Safe: non-security random uses (backoff jitter, shuffling, sampling, display order) ---


def safe_non_security(items, servers, rows, backends, attempt):
    # ok: python.insecure-random
    backoff = (2 ** attempt) + random.uniform(0, 1)
    # ok: python.insecure-random
    jitter = random.random() * 0.5
    # ok: python.insecure-random
    random.shuffle(items)
    # ok: python.insecure-random
    chosen_server = random.choice(servers)
    # ok: python.insecure-random
    sample_rows = random.sample(rows, 5)
    # ok: python.insecure-random
    roll = random.randint(1, 6)
    # ok: python.insecure-random
    idx = random.randrange(0, len(items))
    # ok: python.insecure-random
    backend = random.choices(backends, weights=[3, 1], k=1)[0]
    # ok: python.insecure-random
    color_code = f"#{random.randint(0, 0xFFFFFF):06x}"
    # ok: python.insecure-random
    country_code = random.choice(["US", "FI", "DE"])
    # ok: python.insecure-random
    game_state = random.choice(["idle", "running"])
    # ok: python.insecure-random
    cache_key = f"bucket-{random.randint(0, 15)}"
    # ok: python.insecure-random
    bits = random.getrandbits(16)
    return (
        backoff,
        jitter,
        chosen_server,
        sample_rows,
        roll,
        idx,
        backend,
        color_code,
        country_code,
        game_state,
        cache_key,
        bits,
    )


# --- Safe: mixed calls/dicts where only non-security fields use random ---


def safe_mixed_contexts(send_invite, secret_service, token_cache):
    # Sibling keyword argument: token is safe, delay is jitter.
    send_invite(
        token=secrets.token_urlsafe(32),
        # ok: python.insecure-random
        delay=random.randint(1, 5),
    )
    # Sibling dict entry: token is safe, jitter is non-security.
    record = {
        "token": secrets.token_hex(16),
        # ok: python.insecure-random
        "jitter": random.randint(1, 5),
    }
    # Security-named receiver object/dict, but non-security attribute/key being assigned.
    # ok: python.insecure-random
    secret_service.delay = random.randint(1, 5)
    # ok: python.insecure-random
    token_cache["jitter"] = random.randint(1, 5)
    return record


def handle_login_retry(attempt: int) -> float:
    # A handler mentioning login/auth performing backoff jitter, not generating a secret.
    # ok: python.insecure-random
    backoff = (2 ** attempt) + random.randint(1, 5)
    return backoff


def create_shipping_label() -> int:
    # Unrelated words containing short stems ("pin" in "shipping", "salt" in "basalt") stay quiet.
    # ok: python.insecure-random
    return random.randint(0, 1)


def make_basalt_tile() -> str:
    # ok: python.insecure-random
    return random.choice(["dark", "light"])


def rotate_api_key_with_backoff() -> str:
    # Retry backoff jitter inside time.sleep() in a rotation helper is not secret generation.
    # ok: python.insecure-random
    time.sleep(0.5 + random.random())
    return secrets.token_urlsafe(32)


async def refresh_oauth_token_with_backoff() -> str:
    # Retry backoff jitter inside asyncio.sleep() in a token refresh helper stays quiet.
    # ok: python.insecure-random
    await asyncio.sleep(random.randint(1, 3))
    return secrets.token_urlsafe(32)


# --- Safe: look-alike objects and shadowed local/parameter names ---


def safe_lookalikes():
    # ok: python.insecure-random
    token = my_random.choice(ALPHABET)
    # ok: python.insecure-random
    raw = my_random.randbytes(16)
    return token, raw


def shadowed_param(random):
    # ok: python.insecure-random
    token = random.choice(ALPHABET)
    # ok: python.insecure-random
    raw = random.randbytes(16)
    return token, raw


def shadowed_local():
    random = secrets.SystemRandom()
    # ok: python.insecure-random
    token = "".join(random.choice(ALPHABET) for _ in range(32))
    return token


# --- Known limits ---


def helper_rng(rng):
    # A random.Random() instance received as a parameter cannot be distinguished from SystemRandom.
    # todoruleid: python.insecure-random
    token = hex(rng.getrandbits(128))
    return token


def dynamic_lookup():
    # Dynamic attribute lookup via getattr is not followed.
    # todoruleid: python.insecure-random
    token = getattr(random, "randbytes")(16)
    return token


def indirect_var_assignment(user):
    # A random call assigned to a generic temporary variable and later stored in a security field.
    # todoruleid: python.insecure-random
    val = random.randint(100000, 999999)
    user.otp = str(val)
    return user


def instance_in_dict_literal():
    # A random.Random() variable inside a non-"".join() dict literal outside a generator function.
    rng = random.Random()
    return {
        # todoruleid: python.insecure-random
        "token": str(rng.randint(100000, 999999)),
    }

