"""Monero wallet facade. 12-word BIP-39 (Cake) or native 25 words. 25 words cannot recover the original 12."""

from .crypto.curves.monero import sc_reduce32
from .exceptions import InvalidMnemonicError
from .hd.bip32 import BIP32
from .mnemonic.base import Mnemonic
from .mnemonic.bip39 import WORDS_TO_STRENGTH, Bip39Mnemonic
from .mnemonic.monero import MoneroLegacyMnemonic
from .models import MoneroAccount
from .networks.monero import Monero, view_key_from_spend

#: Cake Wallet / Exodus path: Monero coin type = 128.
CAKE_PATH = "m/44'/128'/0'/0/0"


def spend_key_from_bip39(mnemonic: Bip39Mnemonic, passphrase: str = "",
                         cake_account: int = 0) -> bytes:
    """Cake Wallet spend key from BIP-39. Ledger hashes the same path with keccak first."""
    seed = mnemonic.to_seed(passphrase)
    path = f"m/44'/128'/{cake_account}'/0/0"
    node = BIP32.master_from_seed(seed).derive(path)
    return sc_reduce32(node.private_key.secret)


def _looks_like_legacy(words: list[str]) -> bool:
    return len(words) in (24, 25)


class MoneroCore:
    """A Monero wallet: words, spend/view keys, accounts as in desktop."""

    def __init__(self, spend_secret: bytes, mnemonic: Mnemonic, *,
                 bip39: Bip39Mnemonic | None = None, passphrase: str = "") -> None:
        self._spend_secret = sc_reduce32(spend_secret)
        self._view_secret = view_key_from_spend(self._spend_secret)
        self._mnemonic = mnemonic
        self._bip39 = bip39
        self._passphrase = passphrase
        self._legacy = MoneroLegacyMnemonic.from_spend_key(self._spend_secret)
        self._network = Monero()

    # ------------------------------------------------------------------ factories

    @classmethod
    def generate(cls, words: int = 12, passphrase: str = "") -> "MoneroCore":
        """New wallet. words=12 is BIP-39 Cake; words=25 is native Monero."""
        if words == 12:
            mnemonic = Bip39Mnemonic.generate(12)
            return cls.from_mnemonic(mnemonic.phrase, passphrase)
        if words == 25:
            if passphrase:
                raise InvalidMnemonicError("BIP-39 passphrase does not apply to native 25 words")
            legacy = MoneroLegacyMnemonic.generate()
            return cls(legacy.entropy, legacy)
        raise InvalidMnemonicError("MoneroCore.generate accepts 12 BIP-39 words or 25 Monero words")

    @classmethod
    def from_mnemonic(cls, phrase: str, passphrase: str = "") -> "MoneroCore":
        """Restore from BIP-39 or 24/25 Monero words. 24 words are tried as BIP-39 first."""
        words = phrase.split()
        if len(words) == 25:
            if passphrase:
                raise InvalidMnemonicError("BIP-39 passphrase does not apply to native 25 words")
            legacy = MoneroLegacyMnemonic.from_phrase(phrase)
            return cls(legacy.entropy, legacy)
        if len(words) in WORDS_TO_STRENGTH and Bip39Mnemonic.is_valid(phrase):
            bip39 = Bip39Mnemonic.from_phrase(phrase)
            spend = spend_key_from_bip39(bip39, passphrase)
            return cls(spend, bip39, bip39=bip39, passphrase=passphrase)
        if _looks_like_legacy(words):
            if passphrase:
                raise InvalidMnemonicError("BIP-39 passphrase does not apply to native Monero words")
            legacy = MoneroLegacyMnemonic.from_phrase(phrase)
            return cls(legacy.entropy, legacy)
        raise InvalidMnemonicError("need a BIP-39 phrase or 25 Monero words")

    @classmethod
    def from_entropy(cls, entropy: bytes, passphrase: str = "") -> "MoneroCore":
        """16 bytes: BIP-39 entropy then Cake. 32 bytes: native spend key."""
        if len(entropy) == 16:
            bip39 = Bip39Mnemonic.from_entropy(entropy)
            spend = spend_key_from_bip39(bip39, passphrase)
            return cls(spend, bip39, bip39=bip39, passphrase=passphrase)
        if len(entropy) == 32:
            if passphrase:
                raise InvalidMnemonicError("BIP-39 passphrase does not apply to a spend key")
            legacy = MoneroLegacyMnemonic.from_spend_key(entropy)
            return cls(legacy.entropy, legacy)
        raise InvalidMnemonicError("MoneroCore entropy: 16 bytes for BIP-39 or 32 bytes for a spend key")

    @classmethod
    def from_legacy_mnemonic(cls, phrase: str) -> "MoneroCore":
        """Open from 24/25 Monero words."""
        legacy = MoneroLegacyMnemonic.from_phrase(phrase)
        return cls(legacy.entropy, legacy)

    # ------------------------------------------------------------------ shared data

    @property
    def mnemonic(self) -> Mnemonic:
        """Phrase the wallet was opened with. SECRET."""
        return self._mnemonic

    @property
    def legacy_mnemonic(self) -> MoneroLegacyMnemonic:
        """Same keys as 25 words. SECRET."""
        return self._legacy

    @property
    def spend_secret(self) -> bytes:
        """Root private spend key, 32 little-endian bytes. SECRET."""
        return self._spend_secret

    @property
    def view_secret(self) -> bytes:
        """Root private view key. SECRET."""
        return self._view_secret

    @property
    def network(self) -> Monero:
        return self._network

    def to_legacy_mnemonic(self) -> str:
        """Export 25 words. Native wallets return the same 25 words."""
        return self._legacy.phrase

    # ------------------------------------------------------------------ accounts

    def account(self, account: int = 0) -> MoneroAccount:
        """Primary address of the account, index 0."""
        return self.subaddress(account, 0)

    def subaddress(self, account: int = 0, index: int = 0) -> MoneroAccount:
        """Subaddress (account, index). (0, 0) is the standard 4… address."""
        return self._network.account_from_keys(
            self._spend_secret, self._view_secret, account, index)

    def accounts(self, count: int = 3, start: int = 0) -> list[MoneroAccount]:
        """Primary addresses of accounts start..start+count-1."""
        return [self.account(i) for i in range(start, start + count)]

    def subaddresses(self, account: int = 0, count: int = 5, start: int = 0) -> list[MoneroAccount]:
        """Subaddresses start..start+count-1 of one account."""
        return [self.subaddress(account, i) for i in range(start, start + count)]

    def is_valid_address(self, address: str) -> bool:
        return self._network.is_valid_address(address)

    def __repr__(self) -> str:
        kind = "bip39" if self._bip39 is not None else "legacy"
        return f"MoneroCore({kind}, {self._mnemonic!r})"
