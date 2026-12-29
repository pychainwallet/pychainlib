"""BNB Smart Chain. Same keys and addresses as Ethereum; coin type 60, not SLIP-44 9006."""

from .ethereum import Ethereum
from .registry import register_network


@register_network
class BnbSmartChain(Ethereum):
    """BSC. Same address as Ethereum for the same account."""

    name = "bsc"
    symbol = "BNB"
    aliases = ("bnb", "bep20", "binance-smart-chain")
