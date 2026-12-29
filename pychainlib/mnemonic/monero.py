"""Native Monero mnemonic: 24 key words plus a CRC32 checksum word. 1626-word list, not BIP-39."""

import hashlib
import secrets
import zlib
from collections.abc import Sequence
from functools import cache
from pathlib import Path

from ..crypto.curves.monero import MONERO_CURVE, sc_reduce32
from ..exceptions import InvalidMnemonicError
from .base import Mnemonic

_WORDLIST_DIR = Path(__file__).resolve().parent / "wordlists"

#: SHA-256 of the official English Monero list (1626 words, one per line).
WORDLIST_SHA256 = "eaa6bce7dd92f4d6dd74f224264e0ef4ad21095d68ec77616b26ceb599baf4f7"

WORDLIST_SIZE = 1626
PREFIX_LENGTH = 3
SEED_BYTES = 32
WORDS_WITHOUT_CHECKSUM = 24
WORDS_WITH_CHECKSUM = 25


class MoneroWordlist:
    """English Monero wordlist. Hash-checked on load."""

    def __init__(self, words: Sequence[str]) -> None:
        if len(words) != WORDLIST_SIZE:
            raise InvalidMnemonicError(f"Monero wordlist has {len(words)} words, need {WORDLIST_SIZE}")
        self._words = tuple(words)
        self._index = {word: i for i, word in enumerate(self._words)}
        self._prefix = {word[:PREFIX_LENGTH]: i for i, word in enumerate(self._words)}
        if len(self._prefix) != WORDLIST_SIZE:
            raise InvalidMnemonicError("Monero wordlist prefixes are not unique")

    @classmethod
    @cache
    def load(cls) -> "MoneroWordlist":
        path = _WORDLIST_DIR / "monero_english.txt"
        if not path.exists():
            raise InvalidMnemonicError("English Monero wordlist is missing")
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != WORDLIST_SHA256:
            raise InvalidMnemonicError("Monero wordlist is damaged: hash did not match the reference")
        return cls(raw.decode("utf-8").split())

    def word(self, index: int) -> str:
        return self._words[index]

    def index(self, word: str) -> int:
        """Full word or unique three-letter prefix, as monero-wallet-cli accepts."""
        word = word.lower()
        if word in self._index:
            return self._index[word]
        if len(word) >= PREFIX_LENGTH and word[:PREFIX_LENGTH] in self._prefix:
            return self._prefix[word[:PREFIX_LENGTH]]
        raise InvalidMnemonicError(f"word {word!r} is not in the Monero wordlist")


def _encode_block(chunk: bytes, wordlist: MoneroWordlist) -> tuple[str, str, str]:
    """4 little-endian bytes → three words."""
    value = int.from_bytes(chunk, "little")
    w1 = value % WORDLIST_SIZE
    w2 = (value // WORDLIST_SIZE + w1) % WORDLIST_SIZE
    w3 = (value // WORDLIST_SIZE // WORDLIST_SIZE + w2) % WORDLIST_SIZE
    return wordlist.word(w1), wordlist.word(w2), wordlist.word(w3)


def _decode_block(w1: int, w2: int, w3: int) -> bytes:
    """Three word indices → 4 bytes. Values above 32 bits are invalid."""
    value = (w1
             + WORDLIST_SIZE * ((w2 - w1) % WORDLIST_SIZE)
             + WORDLIST_SIZE * WORDLIST_SIZE * ((w3 - w2) % WORDLIST_SIZE))
    if value >= 2**32:
        raise InvalidMnemonicError("three Monero words do not add up to 32 bits")
    return value.to_bytes(4, "little")


def _checksum_word(words: Sequence[str]) -> str:
    """CRC32 of the concatenated three-letter prefixes, remainder modulo 24."""
    trimmed = "".join(word[:PREFIX_LENGTH] for word in words)
    index = zlib.crc32(trimmed.encode("utf-8")) % WORDS_WITHOUT_CHECKSUM
    return words[index]


class MoneroLegacyMnemonic(Mnemonic):
    """25-word Monero mnemonic."""

    def __init__(self, spend_key: bytes, wordlist: MoneroWordlist | None = None) -> None:
        wordlist = wordlist or MoneroWordlist.load()
        reduced = sc_reduce32(spend_key)
        if not MONERO_CURVE.is_valid_private_key(reduced):
            raise InvalidMnemonicError("spend key is zero after reduction")
        self._wordlist = wordlist
        self._spend_key = reduced
        body: list[str] = []
        for offset in range(0, SEED_BYTES, 4):
            body.extend(_encode_block(reduced[offset:offset + 4], wordlist))
        self._words = tuple(body + [_checksum_word(body)])

    @classmethod
    def generate(cls, wordlist: MoneroWordlist | None = None) -> "MoneroLegacyMnemonic":
        """Random spend key, as Monero desktop does."""
        while True:
            try:
                return cls(secrets.token_bytes(SEED_BYTES), wordlist)
            except InvalidMnemonicError:
                continue

    @classmethod
    def from_spend_key(cls, spend_key: bytes, wordlist: MoneroWordlist | None = None) -> "MoneroLegacyMnemonic":
        if len(spend_key) != SEED_BYTES:
            raise InvalidMnemonicError(f"spend key must be 32 bytes, got {len(spend_key)}")
        return cls(spend_key, wordlist)

    @classmethod
    def from_phrase(cls, phrase: str | Sequence[str],
                    wordlist: MoneroWordlist | None = None) -> "MoneroLegacyMnemonic":
        """24 or 25 words → spend key. 25 words require a matching checksum."""
        wordlist = wordlist or MoneroWordlist.load()
        words = phrase.split() if isinstance(phrase, str) else list(phrase)
        words = [word.lower() for word in words]
        if len(words) not in (WORDS_WITHOUT_CHECKSUM, WORDS_WITH_CHECKSUM):
            raise InvalidMnemonicError(f"{len(words)} words; Monero has 24 or 25")
        indices = [wordlist.index(word) for word in words]
        body = indices[:WORDS_WITHOUT_CHECKSUM]
        raw = bytearray()
        for i in range(0, WORDS_WITHOUT_CHECKSUM, 3):
            raw.extend(_decode_block(body[i], body[i + 1], body[i + 2]))
        mnemonic = cls(bytes(raw), wordlist)
        if len(words) == WORDS_WITH_CHECKSUM:
            expected = wordlist.index(mnemonic.words[-1])
            if indices[-1] != expected:
                raise InvalidMnemonicError("Monero checksum word did not match — a typo or a swap")
        return mnemonic

    @classmethod
    def is_valid(cls, phrase: str, wordlist: MoneroWordlist | None = None) -> bool:
        try:
            cls.from_phrase(phrase, wordlist)
            return True
        except InvalidMnemonicError:
            return False

    @property
    def words(self) -> tuple[str, ...]:
        return self._words

    @property
    def entropy(self) -> bytes:
        """Spend key that these words record. SECRET."""
        return self._spend_key

    def to_seed(self, passphrase: str = "") -> bytes:
        """Spend key. Monero has no BIP-32 seed. SECRET."""
        if passphrase:
            raise InvalidMnemonicError("seed offset for 25 Monero words is not supported yet")
        return self._spend_key

    def __eq__(self, other: object) -> bool:
        return isinstance(other, MoneroLegacyMnemonic) and self._spend_key == other._spend_key

    def __hash__(self) -> int:
        return hash(self._spend_key)
