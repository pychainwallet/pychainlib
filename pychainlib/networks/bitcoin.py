"""Bitcoin mainnet and testnet. Default address type is p2wpkh. Account is the third path number."""

from typing import ClassVar

from ..addresses.bitcoin import P2PKHEncoder, P2SHP2WPKHEncoder, P2TREncoder, P2WPKHEncoder
from ..crypto.keys import PrivateKey
from ..encoding.base58 import b58check_encode
from .bip44 import AddressType, Bip32Network
from .registry import register_network


@register_network
class Bitcoin(Bip32Network):
    """Bitcoin mainnet."""

    name = "bitcoin"
    symbol = "BTC"
    aliases = ("btc",)
    coin_type = 0
    DEFAULT_ADDRESS_TYPE = "p2wpkh"

    #: bech32 address prefix.
    HRP: ClassVar[str] = "bc"
    #: Version byte for 1… and 3… addresses.
    P2PKH_VERSION: ClassVar[int] = 0x00
    P2SH_VERSION: ClassVar[int] = 0x05
    #: WIF version byte (private-key export): 0x80 -> the key starts with K/L.
    WIF_PREFIX: ClassVar[int] = 0x80
    #: Extended-key versions (prv, pub) per SLIP-132.
    KEY_VERSIONS: ClassVar[dict[str, tuple[int, int]]] = {
        "p2pkh": (0x0488ADE4, 0x0488B21E),         # xprv / xpub
        "p2sh-p2wpkh": (0x049D7878, 0x049D7CB2),   # yprv / ypub
        "p2wpkh": (0x04B2430C, 0x04B24746),        # zprv / zpub
        "p2tr": (0x0488ADE4, 0x0488B21E),          # xprv / xpub (Taproot has no separate prefixes)
    }

    def _address_type_specs(self) -> tuple[AddressType, ...]:
        v = self.KEY_VERSIONS
        return (
            AddressType("p2pkh", 44, P2PKHEncoder(self.P2PKH_VERSION), *v["p2pkh"], "Legacy (1…)"),
            AddressType("p2sh-p2wpkh", 49, P2SHP2WPKHEncoder(self.P2SH_VERSION), *v["p2sh-p2wpkh"],
                        "Nested SegWit (3…)"),
            AddressType("p2wpkh", 84, P2WPKHEncoder(self.HRP), *v["p2wpkh"], "Native SegWit (bc1q…)"),
            AddressType("p2tr", 86, P2TREncoder(self.HRP), *v["p2tr"], "Taproot (bc1p…)"),
        )

    def export_private_key(self, private_key: PrivateKey) -> str:
        """Compressed WIF: Base58Check(prefix ‖ key ‖ 0x01). SECRET."""
        return b58check_encode(bytes([self.WIF_PREFIX]) + private_key.secret + b"\x01")


@register_network
class BitcoinTestnet(Bitcoin):
    """Bitcoin testnet/signet. Same rules, different parameters."""

    name = "bitcoin-testnet"
    symbol = "tBTC"
    aliases = ("tbtc", "btc-testnet")
    coin_type = 1
    HRP = "tb"
    P2PKH_VERSION = 0x6F
    P2SH_VERSION = 0xC4
    WIF_PREFIX = 0xEF
    KEY_VERSIONS = {
        "p2pkh": (0x04358394, 0x043587CF),         # tprv / tpub
        "p2sh-p2wpkh": (0x044A4E28, 0x044A5262),   # uprv / upub
        "p2wpkh": (0x045F18BC, 0x045F1CF6),        # vprv / vpub
        "p2tr": (0x04358394, 0x043587CF),          # tprv / tpub
    }
