"""HD networks with BIP-44 paths. Bip32Network adds xpub; Solana uses SLIP-10 without xpub."""

from abc import abstractmethod
from dataclasses import dataclass
from typing import ClassVar

from ..addresses.base import AddressEncoder
from ..crypto.curves.base import Curve
from ..crypto.keys import PrivateKey, PublicKey
from ..exceptions import UnsupportedOperationError
from ..hd.base import HDKey, KeyDeriver
from ..hd.bip32 import BIP32, XPRV_VERSION, XPUB_VERSION, ExtendedPrivateKey
from ..hd.path import DerivationPath
from ..models import Account
from .base import Network


@dataclass(frozen=True, slots=True)
class AddressType:
    """Address format: purpose, encoder, and SLIP-132 version bytes."""

    name: str
    purpose: int
    encoder: AddressEncoder
    xprv_version: int = XPRV_VERSION
    xpub_version: int = XPUB_VERSION
    description: str = ""


class Bip44Network(Network):
    """HD network with BIP-44 paths."""

    #: Network number in SLIP-44: 0 — Bitcoin, 60 — Ethereum/BSC, 195 — TRON, 501 — Solana, 1 — testnet.
    coin_type: ClassVar[int]
    #: Tree strategy. BIP-32 on secp256k1 by default; Solana substitutes SLIP-10 ed25519.
    deriver: ClassVar[KeyDeriver] = BIP32
    #: Default address format (None — the first one from _address_type_specs).
    DEFAULT_ADDRESS_TYPE: ClassVar[str | None] = None

    def __init__(self) -> None:
        specs = self._address_type_specs()
        self._types: dict[str, AddressType] = {spec.name: spec for spec in specs}
        self._default = self.DEFAULT_ADDRESS_TYPE or specs[0].name

    @abstractmethod
    def _address_type_specs(self) -> tuple[AddressType, ...]:
        """Address formats of this network."""

    # ------------------------------------------------------------------ network info

    @property
    def curve(self) -> Curve:
        return self.deriver.curve

    @property
    def address_types(self) -> tuple[str, ...]:
        return tuple(self._types)

    @property
    def default_address_type(self) -> str:
        return self._default

    def address_type(self, name: str | None = None) -> AddressType:
        """AddressType by name. None means the default."""
        name = name or self._default
        if name not in self._types:
            raise UnsupportedOperationError(
                f"{self.name}: no address format {name!r}, available: {', '.join(self._types)}")
        return self._types[name]

    # ------------------------------------------------------------------ paths

    def path_for(self, account: int = 0, *, index: int = 0, change: bool = False,
                 address_type: str | None = None) -> DerivationPath:
        """Strict BIP-44: account is the third number. Ethereum and TRON override this."""
        purpose = self.address_type(address_type).purpose
        return DerivationPath.bip44(purpose, self.coin_type, account, int(change), index)

    # ------------------------------------------------------------------ derivation

    def master_key(self, seed: bytes) -> HDKey:
        """Tree root. BIP-32 networks share one; Solana uses a different HMAC key."""
        return self.deriver.master_from_seed(seed)

    def derive_account(self, seed: bytes, account: int = 0, *, index: int = 0,
                       change: bool = False, address_type: str | None = None) -> Account:
        path = self.path_for(account, index=index, change=change, address_type=address_type)
        return self.derive_path(seed, path, address_type)

    def derive_path(self, seed: bytes, path: DerivationPath | str,
                    address_type: str | None = None) -> Account:
        """Key and address for an arbitrary path."""
        spec = self.address_type(address_type)
        path = DerivationPath.parse(path) if isinstance(path, str) else path
        node = self.master_key(seed).derive(path)
        private_key = node.private_key
        public_key = private_key.public_key
        return Account(
            network=self.name,
            address_type=spec.name,
            path=path,
            address=spec.encoder.encode(public_key),
            public_key=public_key,
            private_key=private_key,
            exported_key=self.export_private_key(private_key),
        )

    # ------------------------------------------------------------------ addresses and keys

    def address_from_public_key(self, public_key: PublicKey, address_type: str | None = None) -> str:
        return self.address_type(address_type).encoder.encode(public_key)

    def is_valid_address(self, address: str) -> bool:
        return any(spec.encoder.is_valid(address) for spec in self._types.values())

    def export_private_key(self, private_key: PrivateKey) -> str:
        """Hex without 0x. SECRET."""
        return private_key.to_hex()


class Bip32Network(Bip44Network):
    """BIP-32 HD network. Can produce an account xpub."""

    deriver: ClassVar[KeyDeriver] = BIP32

    def master_key(self, seed: bytes) -> ExtendedPrivateKey:
        """BIP-32 master. SECRET."""
        return BIP32.master_from_seed(seed)

    def account_path(self, account: int = 0, address_type: str | None = None) -> DerivationPath:
        """Account node path m / purpose' / coin_type' / account'."""
        return self.path_for(account, address_type=address_type).parent.parent

    def account_xpub(self, seed: bytes, account: int = 0, address_type: str | None = None) -> str:
        """Account xpub/ypub/zpub. Watch-only; cannot spend."""
        spec = self.address_type(address_type)
        node = self.master_key(seed).derive(self.account_path(account, spec.name))
        return node.neuter().serialize(spec.xpub_version)
