from cryptography.fernet import Fernet
from cryptography.hazmat.decrepit.ciphers import algorithms as decrepit_algorithms
from cryptography.hazmat.decrepit.ciphers.algorithms import (
    ARC4 as DecrepitARC4,
    Blowfish as DecrepitBlowfish,
    CAST5 as DecrepitCAST5,
    IDEA as DecrepitIDEA,
    SEED as DecrepitSEED,
    TripleDES as DecrepitTripleDES,
)
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.ciphers.algorithms import (
    AES,
    ARC4,
    Blowfish,
    CAST5,
    IDEA,
    SEED,
    TripleDES,
)
from cryptography.hazmat.primitives.ciphers.modes import CBC, CTR, ECB, GCM
from Crypto.Cipher import (
    AES as CryptoAES,
    ARC2 as CryptoARC2,
    ARC4 as CryptoARC4,
    Blowfish as CryptoBlowfish,
    CAST as CryptoCAST,
    ChaCha20_Poly1305 as CryptoChaCha,
    DES as CryptoDES,
    DES3 as CryptoDES3,
)
from Cryptodome.Cipher import (
    AES as DomeAES,
    ARC2 as DomeARC2,
    ARC4 as DomeARC4,
    Blowfish as DomeBlowfish,
    DES as DomeDES,
    DES3 as DomeDES3,
)


# Unsafe: cryptography decrepit ciphers from hazmat.primitives.ciphers.algorithms.
def cryptography_primitives_weak(key, iv):
    # ruleid: python.weak-cipher
    c1 = Cipher(algorithms.TripleDES(key), modes.CBC(iv))
    # ruleid: python.weak-cipher
    c2 = Cipher(algorithms.ARC4(key), mode=None)
    # ruleid: python.weak-cipher
    c3 = Cipher(algorithms.Blowfish(key), modes.CBC(iv))
    # ruleid: python.weak-cipher
    c4 = Cipher(algorithms.CAST5(key), modes.CBC(iv))
    # ruleid: python.weak-cipher
    c5 = Cipher(algorithms.IDEA(key), modes.CBC(iv))
    # ruleid: python.weak-cipher
    c6 = Cipher(algorithms.SEED(key), modes.CBC(iv))
    # Direct imported names.
    # ruleid: python.weak-cipher
    c7 = Cipher(TripleDES(key), CBC(iv))
    # ruleid: python.weak-cipher
    c8 = Cipher(ARC4(key), mode=None)
    # ruleid: python.weak-cipher
    c9 = Cipher(Blowfish(key), CBC(iv))
    # ruleid: python.weak-cipher
    c10 = Cipher(CAST5(key), CBC(iv))
    # ruleid: python.weak-cipher
    c11 = Cipher(IDEA(key), CBC(iv))
    # ruleid: python.weak-cipher
    c12 = Cipher(SEED(key), CBC(iv))
    return c1, c2, c3, c4, c5, c6, c7, c8, c9, c10, c11, c12


# Unsafe: cryptography decrepit ciphers from hazmat.decrepit.ciphers.algorithms.
def cryptography_decrepit_weak(key, iv):
    # ruleid: python.weak-cipher
    c1 = Cipher(decrepit_algorithms.TripleDES(key), modes.CBC(iv))
    # ruleid: python.weak-cipher
    c2 = Cipher(decrepit_algorithms.ARC4(key), mode=None)
    # ruleid: python.weak-cipher
    c3 = Cipher(decrepit_algorithms.Blowfish(key), modes.CBC(iv))
    # ruleid: python.weak-cipher
    c4 = Cipher(decrepit_algorithms.CAST5(key), modes.CBC(iv))
    # ruleid: python.weak-cipher
    c5 = Cipher(decrepit_algorithms.IDEA(key), modes.CBC(iv))
    # ruleid: python.weak-cipher
    c6 = Cipher(decrepit_algorithms.SEED(key), modes.CBC(iv))
    # Direct imported names.
    # ruleid: python.weak-cipher
    c7 = Cipher(DecrepitTripleDES(key), CBC(iv))
    # ruleid: python.weak-cipher
    c8 = Cipher(DecrepitARC4(key), mode=None)
    # ruleid: python.weak-cipher
    c9 = Cipher(DecrepitBlowfish(key), CBC(iv))
    # ruleid: python.weak-cipher
    c10 = Cipher(DecrepitCAST5(key), CBC(iv))
    # ruleid: python.weak-cipher
    c11 = Cipher(DecrepitIDEA(key), CBC(iv))
    # ruleid: python.weak-cipher
    c12 = Cipher(DecrepitSEED(key), CBC(iv))
    return c1, c2, c3, c4, c5, c6, c7, c8, c9, c10, c11, c12


# Unsafe: cryptography ECB mode (even with AES).
def cryptography_ecb(key):
    # ruleid: python.weak-cipher
    c1 = Cipher(algorithms.AES(key), modes.ECB())
    # ruleid: python.weak-cipher
    c2 = Cipher(AES(key), ECB())
    return c1, c2


# Unsafe: PyCryptodome (Crypto.Cipher) weak ciphers and MODE_ECB.
def pycryptodome_crypto_weak(key, iv):
    # ruleid: python.weak-cipher
    c1 = CryptoDES.new(key, CryptoDES.MODE_CBC, iv)
    # ruleid: python.weak-cipher
    c2 = CryptoDES3.new(key, CryptoDES3.MODE_CBC, iv)
    # ruleid: python.weak-cipher
    c3 = CryptoARC2.new(key, CryptoARC2.MODE_CBC, iv)
    # ruleid: python.weak-cipher
    c4 = CryptoARC4.new(key)
    # ruleid: python.weak-cipher
    c5 = CryptoBlowfish.new(key, CryptoBlowfish.MODE_CBC, iv)
    # ruleid: python.weak-cipher
    c6 = CryptoAES.new(key, CryptoAES.MODE_ECB)
    # ruleid: python.weak-cipher
    c7 = CryptoAES.new(key, mode=CryptoAES.MODE_ECB)
    # ruleid: python.weak-cipher
    c8 = CryptoCAST.new(key, CryptoCAST.MODE_ECB)
    ecb_mode = CryptoAES.MODE_ECB
    # ruleid: python.weak-cipher
    c9 = CryptoAES.new(key, ecb_mode)
    # ruleid: python.weak-cipher
    c10 = CryptoAES.new(key, mode=ecb_mode)
    return c1, c2, c3, c4, c5, c6, c7, c8, c9, c10


# Unsafe: PyCryptodome (Cryptodome.Cipher) weak ciphers and MODE_ECB.
def pycryptodome_dome_weak(key, iv):
    # ruleid: python.weak-cipher
    c1 = DomeDES.new(key, DomeDES.MODE_CBC, iv)
    # ruleid: python.weak-cipher
    c2 = DomeDES3.new(key, DomeDES3.MODE_CBC, iv)
    # ruleid: python.weak-cipher
    c3 = DomeARC2.new(key, DomeARC2.MODE_CBC, iv)
    # ruleid: python.weak-cipher
    c4 = DomeARC4.new(key)
    # ruleid: python.weak-cipher
    c5 = DomeBlowfish.new(key, DomeBlowfish.MODE_CBC, iv)
    # ruleid: python.weak-cipher
    c6 = DomeAES.new(key, DomeAES.MODE_ECB)
    # ruleid: python.weak-cipher
    c7 = DomeAES.new(key, mode=DomeAES.MODE_ECB)
    ecb_mode = DomeAES.MODE_ECB
    # ruleid: python.weak-cipher
    c8 = DomeAES.new(key, ecb_mode)
    # ruleid: python.weak-cipher
    c9 = DomeAES.new(key, mode=ecb_mode)
    return c1, c2, c3, c4, c5, c6, c7, c8, c9


# Safe: AES with GCM/CBC/CTR, ChaCha20Poly1305, Fernet, and validation checks.
def safe_ciphers(key, iv, nonce, mode_obj, mode_const):
    # ok: python.weak-cipher
    c1 = Cipher(algorithms.AES(key), modes.GCM(nonce))
    # ok: python.weak-cipher
    c2 = Cipher(algorithms.AES(key), modes.CBC(iv))
    # ok: python.weak-cipher
    c3 = Cipher(algorithms.AES(key), modes.CTR(nonce))
    # ok: python.weak-cipher
    c4 = Cipher(AES(key), GCM(nonce))
    # ok: python.weak-cipher
    c5 = Cipher(AES(key), CTR(nonce))
    # ok: python.weak-cipher
    c6 = AESGCM(key)
    # ok: python.weak-cipher
    c7 = ChaCha20Poly1305(key)
    # ok: python.weak-cipher
    c8 = Fernet(key)
    # ok: python.weak-cipher
    c9 = CryptoAES.new(key, CryptoAES.MODE_GCM)
    # ok: python.weak-cipher
    c10 = CryptoAES.new(key, CryptoAES.MODE_CBC, iv=iv)
    # ok: python.weak-cipher
    c11 = CryptoAES.new(key, CryptoAES.MODE_CTR)
    # ok: python.weak-cipher
    c12 = CryptoChaCha.new(key=key)
    # ok: python.weak-cipher
    c13 = DomeAES.new(key, DomeAES.MODE_GCM)
    # Validation checks referencing ECB without using it for encryption.
    # ok: python.weak-cipher
    if isinstance(mode_obj, modes.ECB):
        raise ValueError("ECB mode is forbidden")
    # ok: python.weak-cipher
    if mode_const == CryptoAES.MODE_ECB:
        raise ValueError("ECB mode is forbidden")
    return c1, c2, c3, c4, c5, c6, c7, c8, c9, c10, c11, c12, c13


# Safe: look-alike classes with the same names outside cryptography and PyCryptodome.
class LocalECB:
    pass


class LocalDES:
    MODE_ECB = 1

    @staticmethod
    def new(key, mode=None):
        return (key, mode)


class LocalBlowfish:
    def __init__(self, key):
        self.key = key


def safe_lookalikes(key):
    # ok: python.weak-cipher
    a = LocalECB()
    # ok: python.weak-cipher
    b = LocalDES.new(key, LocalDES.MODE_ECB)
    # ok: python.weak-cipher
    c = LocalBlowfish(key)
    return a, b, c


# Known limits: numeric ECB mode constant (1) and unpacked **kwargs are not read.
def limits(key):
    # todoruleid: python.weak-cipher
    a = CryptoAES.new(key, 1)
    opts = {"mode": CryptoAES.MODE_ECB}
    # todoruleid: python.weak-cipher
    b = CryptoAES.new(key, **opts)
    # todoruleid: python.weak-cipher
    c = getattr(algorithms, "Blowfish")(key)
    return a, b, c
