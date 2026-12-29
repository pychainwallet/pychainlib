"""HD tree interfaces: KeyDeriver and HDKey."""

from abc import ABC, abstractmethod

from ..crypto.curves.base import Curve
from ..crypto.keys import PrivateKey, PublicKey
from .path import DerivationPath


class HDKey(ABC):
    """HD tree node with a private key."""

    @property
    @abstractmethod
    def private_key(self) -> PrivateKey: ...

    @property
    @abstractmethod
    def public_key(self) -> PublicKey: ...

    @abstractmethod
    def derive(self, path: DerivationPath | str) -> "HDKey":
        """Derive a child. Path indexes are relative to this node."""


class KeyDeriver(ABC):
    """Build an HD tree from a seed."""

    curve: Curve

    @abstractmethod
    def master_from_seed(self, seed: bytes) -> HDKey:
        """Seed to master key. SECRET."""
