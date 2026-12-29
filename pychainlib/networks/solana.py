"""Solana: SLIP-10 ed25519, Phantom path m/44'/501'/N'/0'. No xpub."""

from ..addresses.solana import SolanaAddressEncoder
from ..crypto.keys import PrivateKey
from ..encoding.base58 import b58encode
from ..exceptions import UnsupportedOperationError
from ..hd.path import DerivationPath, hardened
from ..hd.slip10 import SLIP10_ED25519
from .bip44 import AddressType, Bip44Network
from .registry import register_network


@register_network
class Solana(Bip44Network):
    name = "solana"
    symbol = "SOL"
    aliases = ("sol",)
    coin_type = 501
    deriver = SLIP10_ED25519

    def _address_type_specs(self) -> tuple[AddressType, ...]:
        return (AddressType("solana", 44, SolanaAddressEncoder(), description="Base58 of the ed25519 public key"),)

    def path_for(self, account: int = 0, *, index: int = 0, change: bool = False,
                 address_type: str | None = None) -> DerivationPath:
        if index or change:
            raise UnsupportedOperationError("in Solana (Phantom scheme) an account has one address: use the account number")
        self.address_type(address_type)
        return DerivationPath((hardened(44), hardened(self.coin_type), hardened(account), hardened(0)))

    def export_private_key(self, private_key: PrivateKey) -> str:
        """Phantom/Solflare export: Base58(secret ‖ public). SECRET."""
        return b58encode(private_key.secret + private_key.public_key.data)
