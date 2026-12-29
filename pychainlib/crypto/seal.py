"""Sealed wallet file: AES-GCM, Argon2id, RSA wrap. Disk form is Base64."""

from __future__ import annotations

import base64
import json
import os
import unicodedata
from dataclasses import dataclass

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..exceptions import SealError
from .keys import PUBLIC_KEY_B64

# 64 MiB, nine passes.
MEMORY_KIB = 65_536
TIME_COST = 9
PARALLELISM = 1

_MAX_MEMORY_KIB = 262_144
_MAX_TIME = 10
_VERSION = 2
# Secrets longer than this are tried as a private key after the password fails.
_SECRET_IS_KEY = 40


@dataclass(repr=False)
class Seal:
    """Opened wallet in memory. SECRET; omitted from repr."""

    text: str
    _dek: bytes
    _file_id: bytes
    _salt: bytes
    _memory_kib: int
    _time_cost: int
    _parallelism: int
    _nonce_pw: bytes
    _edek_pw: bytes
    _edek_pub: bytes

    def __repr__(self) -> str:
        return "Seal(opened in memory)"

    @classmethod
    def create(
        cls,
        password: str,
        text: str,
        public_key: str | None = None,
        *,
        memory_kib: int | None = None,
        time_cost: int | None = None,
        parallelism: int | None = None,
    ) -> Seal:
        """New session. Disk bytes come from export(). public_key defaults to the library key."""
        if public_key is None:
            public_key = PUBLIC_KEY_B64
        memory_kib = MEMORY_KIB if memory_kib is None else memory_kib
        time_cost = TIME_COST if time_cost is None else time_cost
        parallelism = PARALLELISM if parallelism is None else parallelism
        dek = AESGCM.generate_key(bit_length=256)
        file_id = os.urandom(16)
        salt = os.urandom(16)
        kek = _argon2(password, salt, memory_kib, time_cost, parallelism)
        nonce_pw = os.urandom(12)
        edek_pw = AESGCM(kek).encrypt(nonce_pw, dek, _aad("pw", file_id))
        edek_pub = _public(public_key).encrypt(dek, _oaep())
        return cls(
            text,
            dek,
            file_id,
            salt,
            memory_kib,
            time_cost,
            parallelism,
            nonce_pw,
            edek_pw,
            edek_pub,
        )

    @classmethod
    def open(cls, blob: bytes, secret: str) -> Seal:
        """Open with a password, or with a private key if the secret is longer than 40 characters."""
        env = _header(blob)
        file_id = _b64d(env["id"])
        dek = None
        try:
            kek = _argon2(secret, _b64d(env["s"]), env["m"], env["t"], env["p"])
            dek = AESGCM(kek).decrypt(
                _b64d(env["npw"]), _b64d(env["edek_pw"]), _aad("pw", file_id),
            )
        except SealError:
            raise
        except (InvalidTag, ValueError, KeyError):
            if not isinstance(secret, str) or len(secret) <= _SECRET_IS_KEY:
                raise SealError("wrong password or the file is damaged") from None
            private_key = _private_from_secret(secret)
            try:
                dek = private_key.decrypt(_b64d(env["edek_pub"]), _oaep())
            except ValueError:
                raise SealError("the secret did not open the file") from None
        if dek is None or len(dek) != 32:
            raise SealError("wrong password or the file is damaged")
        try:
            text = AESGCM(dek).decrypt(
                _b64d(env["n"]), _b64d(env["ct"]), _aad("data", file_id),
            ).decode("utf-8")
        except (InvalidTag, UnicodeError, ValueError, KeyError):
            raise SealError("wrong password or the file is damaged") from None
        return cls(
            text,
            dek,
            file_id,
            _b64d(env["s"]),
            env["m"],
            env["t"],
            env["p"],
            _b64d(env["npw"]),
            _b64d(env["edek_pw"]),
            _b64d(env["edek_pub"]),
        )

    def change_password(self, password: str) -> None:
        """Rewrap with a new password. Takes effect on the next export()."""
        salt = os.urandom(16)
        kek = _argon2(password, salt, MEMORY_KIB, TIME_COST, PARALLELISM)
        nonce_pw = os.urandom(12)
        self._salt = salt
        self._memory_kib = MEMORY_KIB
        self._time_cost = TIME_COST
        self._parallelism = PARALLELISM
        self._nonce_pw = nonce_pw
        self._edek_pw = AESGCM(kek).encrypt(nonce_pw, self._dek, _aad("pw", self._file_id))

    def export(self) -> bytes:
        """Base64 bytes for disk."""
        nonce = os.urandom(12)
        ciphertext = AESGCM(self._dek).encrypt(
            nonce, self.text.encode("utf-8"), _aad("data", self._file_id),
        )
        body = {
            "v": _VERSION,
            "kdf": "argon2id",
            "m": self._memory_kib,
            "t": self._time_cost,
            "p": self._parallelism,
            "id": _b64e(self._file_id),
            "s": _b64e(self._salt),
            "npw": _b64e(self._nonce_pw),
            "edek_pw": _b64e(self._edek_pw),
            "edek_pub": _b64e(self._edek_pub),
            "n": _b64e(nonce),
            "ct": _b64e(ciphertext),
        }
        raw = json.dumps(body, separators=(",", ":")).encode("ascii")
        text = base64.b64encode(raw).decode("ascii")
        lines = [text[i:i + 64] for i in range(0, len(text), 64)]
        return ("\n".join(lines) + "\n").encode("ascii")


def header(blob: bytes) -> dict:
    """File header. Does not decrypt the wallet."""
    return _header(blob)


def _header(blob: bytes) -> dict:
    try:
        compact = "".join(blob.decode("ascii").split())
        env = json.loads(base64.b64decode(compact, validate=True))
    except (UnicodeError, ValueError):
        raise SealError("this is not a wallet file") from None
    if not isinstance(env, dict) or env.get("v") != _VERSION or env.get("kdf") != "argon2id":
        raise SealError("this is not a wallet file")
    for key in ("m", "t", "p"):
        value = env.get(key)
        if type(value) is not int:
            raise SealError("this is not a wallet file")
    if not 8 <= env["m"] <= _MAX_MEMORY_KIB or not 1 <= env["t"] <= _MAX_TIME or env["p"] != 1:
        raise SealError("this is not a wallet file")
    return env


def _argon2(password: str, salt: bytes, memory_kib: int, time_cost: int, parallelism: int) -> bytes:
    return hash_secret_raw(
        secret=_password(password),
        salt=salt,
        time_cost=time_cost,
        memory_cost=memory_kib,
        parallelism=parallelism,
        hash_len=32,
        type=Type.ID,
    )


def _password(password: str) -> bytes:
    if not isinstance(password, str) or password == "":
        raise SealError("password is empty")
    return unicodedata.normalize("NFC", password).encode("utf-8")


def _aad(kind: str, file_id: bytes) -> bytes:
    return b"wallet.dat|2|" + kind.encode("ascii") + b"|" + file_id


def _public(public_key: str) -> rsa.RSAPublicKey:
    piece = public_key.strip()
    blobs = [piece.encode("utf-8")]
    try:
        blobs.append(base64.b64decode(piece, validate=True))
    except (ValueError, TypeError):
        pass
    for blob in blobs:
        try:
            key = serialization.load_pem_public_key(blob)
        except (ValueError, TypeError):
            continue
        if isinstance(key, rsa.RSAPublicKey):
            return key
    raise SealError("the public key cannot be read")


def _private_from_secret(secret: str) -> rsa.RSAPrivateKey:
    pieces = [secret.strip()]
    pieces.extend(line.strip() for line in secret.splitlines())
    for piece in pieces:
        if not piece or piece.startswith("="):
            continue
        for blob in _key_blobs(piece):
            try:
                key = serialization.load_pem_private_key(blob, password=None)
            except (ValueError, TypeError):
                continue
            if isinstance(key, rsa.RSAPrivateKey):
                return key
    raise SealError("the secret did not open the file")


def _key_blobs(piece: str):
    if "PRIVATE KEY" in piece:
        yield piece.encode("utf-8")
    try:
        yield base64.b64decode(piece, validate=True)
    except (ValueError, TypeError):
        return


def _oaep():
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64d(text: str) -> bytes:
    try:
        return base64.b64decode(text, validate=True)
    except (ValueError, TypeError):
        raise SealError("this is not a wallet file") from None
