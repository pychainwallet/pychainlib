"""BIP-39 mnemonic: entropy, words, and 64-byte seed."""

import hashlib
import secrets
import unicodedata
from collections.abc import Sequence
from functools import cache
from pathlib import Path

from ..crypto.hashes import sha256
from ..exceptions import InvalidMnemonicError
from .base import Mnemonic

_WORDLIST_DIR = Path(__file__).resolve().parent / "wordlists"

#: SHA-256 of the official wordlists. A swapped word would yield a valid phrase for a different wallet.
_WORDLIST_SHA256 = {
    "english": "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda",
}

WORDS_TO_STRENGTH = {12: 128, 15: 160, 18: 192, 21: 224, 24: 256}


class Wordlist:
    """BIP-39 wordlist of 2048 words. Cached per language."""

    SIZE = 2048

    def __init__(self, words: Sequence[str], language: str) -> None:
        if len(words) != self.SIZE:
            raise InvalidMnemonicError(f"the wordlist has {len(words)} words, but {self.SIZE} are required")
        self.language = language
        self._words = tuple(words)
        self._index = {word: i for i, word in enumerate(self._words)}

    @classmethod
    @cache
    def load(cls, language: str = "english") -> "Wordlist":
        """Load the built-in wordlist and verify its SHA-256."""
        path = _WORDLIST_DIR / f"{language}.txt"
        if not path.exists():
            raise InvalidMnemonicError(f"no wordlist for language {language!r}")
        raw = path.read_bytes()
        expected = _WORDLIST_SHA256.get(language)
        if expected and hashlib.sha256(raw).hexdigest() != expected:
            raise InvalidMnemonicError(f"wordlist {language!r} is damaged: its hash does not match the reference")
        return cls(raw.decode("utf-8").split(), language)

    def word(self, index: int) -> str:
        return self._words[index]

    def index(self, word: str) -> int:
        try:
            return self._index[word]
        except KeyError:
            raise InvalidMnemonicError(f"word {word!r} is not in the BIP-39 wordlist ({self.language})") from None

    def __contains__(self, word: str) -> bool:
        return word in self._index


class Bip39Mnemonic(Mnemonic):
    """BIP-39 mnemonic."""

    def __init__(self, entropy: bytes, wordlist: Wordlist | None = None) -> None:
        """Words are derived from entropy."""
        if len(entropy) * 8 not in WORDS_TO_STRENGTH.values():
            raise InvalidMnemonicError(f"entropy is {len(entropy) * 8} bits; allowed values are 128/160/192/224/256")
        self._wordlist = wordlist or Wordlist.load()
        self._entropy = bytes(entropy)
        self._words = self._entropy_to_words(self._entropy, self._wordlist)

    # ---------------------------------------------------------------- factories

    @classmethod
    def generate(cls, words: int = 12, wordlist: Wordlist | None = None) -> "Bip39Mnemonic":
        """New phrase from secrets.token_bytes."""
        if words not in WORDS_TO_STRENGTH:
            raise InvalidMnemonicError(f"word count is {words}; allowed values are {sorted(WORDS_TO_STRENGTH)}")
        return cls(secrets.token_bytes(WORDS_TO_STRENGTH[words] // 8), wordlist)

    @classmethod
    def from_entropy(cls, entropy: bytes, wordlist: Wordlist | None = None) -> "Bip39Mnemonic":
        return cls(entropy, wordlist)

    @classmethod
    def from_phrase(cls, phrase: str | Sequence[str], wordlist: Wordlist | None = None) -> "Bip39Mnemonic":
        """Parse words and verify the checksum."""
        wordlist = wordlist or Wordlist.load()
        words = phrase.split() if isinstance(phrase, str) else list(phrase)
        words = [unicodedata.normalize("NFKD", w).lower() for w in words]
        if len(words) not in WORDS_TO_STRENGTH:
            raise InvalidMnemonicError(f"{len(words)} words; allowed values are {sorted(WORDS_TO_STRENGTH)}")

        bits = "".join(f"{wordlist.index(w):011b}" for w in words)
        checksum_len = len(bits) // 33            # ENT/32
        entropy_bits, checksum = bits[:-checksum_len], bits[-checksum_len:]
        entropy = int(entropy_bits, 2).to_bytes(len(entropy_bits) // 8, "big")

        if cls._checksum_bits(entropy) != checksum:
            raise InvalidMnemonicError("the phrase checksum does not match — a typo, or the words are out of order")
        return cls(entropy, wordlist)

    @classmethod
    def is_valid(cls, phrase: str, wordlist: Wordlist | None = None) -> bool:
        """True if the phrase parses and the checksum matches."""
        try:
            cls.from_phrase(phrase, wordlist)
            return True
        except InvalidMnemonicError:
            return False

    # ---------------------------------------------------------------- Mnemonic interface

    @property
    def words(self) -> tuple[str, ...]:
        return self._words

    @property
    def entropy(self) -> bytes:
        return self._entropy

    def to_seed(self, passphrase: str = "") -> bytes:
        """PBKDF2-HMAC-SHA512 seed, 2048 rounds. A different passphrase is a different wallet. SECRET."""
        password = unicodedata.normalize("NFKD", self.phrase).encode()
        salt = unicodedata.normalize("NFKD", "mnemonic" + passphrase).encode()
        return hashlib.pbkdf2_hmac("sha512", password, salt, 2048)

    # ---------------------------------------------------------------- internals

    @staticmethod
    def _checksum_bits(entropy: bytes) -> str:
        """First ENT/32 bits of SHA-256(entropy), as '0'/'1'."""
        length = len(entropy) * 8 // 32
        return f"{int.from_bytes(sha256(entropy), 'big'):0256b}"[:length]

    @classmethod
    def _entropy_to_words(cls, entropy: bytes, wordlist: Wordlist) -> tuple[str, ...]:
        bits = f"{int.from_bytes(entropy, 'big'):0{len(entropy) * 8}b}" + cls._checksum_bits(entropy)
        return tuple(wordlist.word(int(bits[i:i + 11], 2)) for i in range(0, len(bits), 11))

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Bip39Mnemonic) and self._entropy == other._entropy

    def __hash__(self) -> int:
        return hash(self._entropy)
