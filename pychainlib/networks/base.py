"""Network interface. BIP-32 is optional; path and xpub live on separate protocols."""

from abc import ABC, abstractmethod
from typing import ClassVar, Protocol, runtime_checkable

from ..crypto.keys import PrivateKey, PublicKey
from ..hd.path import DerivationPath
from ..models import Account


class Network(ABC):
    """Abstract network."""

    #: Primary name ("bitcoin"). The registry looks the network up by this name and by aliases.
    name: ClassVar[str]
    #: Coin ticker ("BTC").
    symbol: ClassVar[str]
    #: Extra names ("btc").
    aliases: ClassVar[tuple[str, ...]] = ()

    @property
    @abstractmethod
    def address_types(self) -> tuple[str, ...]:
        """Names of the supported address formats."""

    @property
    @abstractmethod
    def default_address_type(self) -> str:
        """Default address format."""

    @abstractmethod
    def derive_account(self, seed: bytes, account: int = 0, *, index: int = 0,
                       change: bool = False, address_type: str | None = None) -> Account:
        """Account as this network's wallets derive it. index is the address inside the account."""

    @abstractmethod
    def address_from_public_key(self, public_key: PublicKey, address_type: str | None = None) -> str:
        """Public key to address of the requested format."""

    @abstractmethod
    def is_valid_address(self, address: str) -> bool:
        """True if the address is valid for any format of this network."""

    @abstractmethod
    def export_private_key(self, private_key: PrivateKey) -> str:
        """Private key in the import format of this network. SECRET."""

    def __repr__(self) -> str:
        return f"{type(self).__name__}(name={self.name!r})"


@runtime_checkable
class SupportsPathDerivation(Protocol):
    """Network can derive an arbitrary path."""

    def derive_path(self, seed: bytes, path: DerivationPath | str,
                    address_type: str | None = None) -> Account: ...


@runtime_checkable
class SupportsAccountXpub(Protocol):
    """Network can produce an account xpub."""

    def account_xpub(self, seed: bytes, account: int = 0, address_type: str | None = None) -> str: ...
