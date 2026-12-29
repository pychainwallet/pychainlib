"""Address encoder interface: public key to address string."""

from abc import ABC, abstractmethod

from ..crypto.keys import PublicKey


class AddressEncoder(ABC):
    """Encode a public key and validate addresses of this format."""

    #: Short name of the format, for example "p2wpkh".
    name: str

    @abstractmethod
    def encode(self, public_key: PublicKey) -> str:
        """Public key -> address."""

    @abstractmethod
    def is_valid(self, address: str) -> bool:
        """True if alphabet, length, and checksum match this format. Checksum does not catch a swapped address."""

    def __repr__(self) -> str:
        return f"{type(self).__name__}()"
