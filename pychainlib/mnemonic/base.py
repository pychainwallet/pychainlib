"""Mnemonic interface: BIP-39 and 25-word Monero."""

from abc import ABC, abstractmethod


class Mnemonic(ABC):
    """Words, entropy, and seed material. SECRET."""

    @property
    @abstractmethod
    def words(self) -> tuple[str, ...]:
        """The words, in order. SECRET."""

    @property
    @abstractmethod
    def entropy(self) -> bytes:
        """The random bytes that these words write down. SECRET."""

    @abstractmethod
    def to_seed(self, passphrase: str = "") -> bytes:
        """Key-derivation material. BIP-39 returns 64 bytes. SECRET."""

    @property
    def phrase(self) -> str:
        """Words joined by spaces. SECRET."""
        return " ".join(self.words)

    def __len__(self) -> int:
        return len(self.words)

    def __repr__(self) -> str:
        return f"{type(self).__name__}(<{len(self)} words hidden>)"
