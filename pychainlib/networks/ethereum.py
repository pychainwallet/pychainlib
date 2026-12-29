"""Ethereum. Other EVM networks subclass this and change name and ticker."""

from ..addresses.ethereum import EthereumAddressEncoder
from ..exceptions import UnsupportedOperationError
from ..hd.path import DerivationPath
from .bip44 import AddressType, Bip32Network
from .registry import register_network


@register_network
class Ethereum(Bip32Network):
    """MetaMask scheme: account N is m/44'/60'/0'/0/N. Ledger Live uses m/44'/60'/N'/0/0."""

    name = "ethereum"
    symbol = "ETH"
    aliases = ("eth", "evm")
    coin_type = 60

    def _address_type_specs(self) -> tuple[AddressType, ...]:
        return (AddressType("evm", 44, EthereumAddressEncoder(), description="0x… with an EIP-55 checksum"),)

    def path_for(self, account: int = 0, *, index: int = 0, change: bool = False,
                 address_type: str | None = None) -> DerivationPath:
        if index or change:
            raise UnsupportedOperationError(
                "in Ethereum an account has one address: use the account number, not index/change")
        self.address_type(address_type)
        return DerivationPath.bip44(44, self.coin_type, 0, 0, account)

    def account_path(self, account: int = 0, address_type: str | None = None) -> DerivationPath:
        """MetaMask xpub is at m/44'/60'/0'. account must be 0."""
        if account:
            raise UnsupportedOperationError("in the MetaMask scheme one xpub covers every account: account=0")
        return DerivationPath.parse("m/44'/60'/0'")
