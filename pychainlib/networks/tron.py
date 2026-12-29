"""TRON. Same 20-byte id as Ethereum; coin type 195; T… addresses."""

from ..addresses.tron import TronAddressEncoder
from ..exceptions import UnsupportedOperationError
from ..hd.path import DerivationPath
from .bip44 import AddressType, Bip32Network
from .registry import register_network


@register_network
class Tron(Bip32Network):
    """Account N is m/44'/195'/0'/0/N. Account 0 matches Trust Wallet."""

    name = "tron"
    symbol = "TRX"
    aliases = ("trx",)
    coin_type = 195

    def _address_type_specs(self) -> tuple[AddressType, ...]:
        return (AddressType("tron", 44, TronAddressEncoder(), description="T… (0x41 + Base58Check)"),)

    def path_for(self, account: int = 0, *, index: int = 0, change: bool = False,
                 address_type: str | None = None) -> DerivationPath:
        if index or change:
            raise UnsupportedOperationError("in TRON an account has one address: use the account number")
        self.address_type(address_type)
        return DerivationPath.bip44(44, self.coin_type, 0, 0, account)

    def account_path(self, account: int = 0, address_type: str | None = None) -> DerivationPath:
        if account:
            raise UnsupportedOperationError("one xpub for every account: account=0")
        return DerivationPath.parse("m/44'/195'/0'")
