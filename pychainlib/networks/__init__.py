"""Networks. Importing this package registers built-in networks in default_registry. Monero is not registered."""

from .base import Network, SupportsAccountXpub, SupportsPathDerivation
from .bip44 import AddressType, Bip32Network, Bip44Network
from .registry import NetworkRegistry, default_registry, register_network

# Import order is the order in core.networks and derive_all().
from .bitcoin import Bitcoin, BitcoinTestnet  # noqa: E402
from .ethereum import Ethereum  # noqa: E402
from .bsc import BnbSmartChain  # noqa: E402
from .tron import Tron  # noqa: E402
from .solana import Solana  # noqa: E402
from .monero import Monero  # noqa: E402

__all__ = [
    "Network", "SupportsAccountXpub", "SupportsPathDerivation",
    "AddressType", "Bip44Network", "Bip32Network",
    "NetworkRegistry", "default_registry", "register_network",
    "Bitcoin", "BitcoinTestnet", "Ethereum", "BnbSmartChain", "Tron", "Solana", "Monero",
]
