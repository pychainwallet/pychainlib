"""Bitcoin address encoders: P2PKH, P2SH-P2WPKH, P2WPKH, P2TR. Version and hrp are constructor args."""

from abc import abstractmethod

from ..crypto.curves.base import TweakableCurve
from ..crypto.hashes import hash160, tagged_hash
from ..crypto.keys import PublicKey
from ..encoding.base58 import b58check_decode, b58check_encode
from ..encoding.bech32 import decode_segwit_address, encode_segwit_address
from ..exceptions import EncodingError, UnsupportedOperationError
from .base import AddressEncoder


class _Base58VersionedEncoder(AddressEncoder):
    """Base58Check(version_byte ‖ 20 bytes)."""

    def __init__(self, version: int) -> None:
        self.version = version

    @abstractmethod
    def _hash(self, public_key: PublicKey) -> bytes:
        """20 payload bytes after the version byte."""

    def encode(self, public_key: PublicKey) -> str:
        return b58check_encode(bytes([self.version]) + self._hash(public_key))

    def is_valid(self, address: str) -> bool:
        try:
            payload = b58check_decode(address)
        except EncodingError:
            return False
        return len(payload) == 21 and payload[0] == self.version


class P2PKHEncoder(_Base58VersionedEncoder):
    """P2PKH. Mainnet version 0x00."""

    name = "p2pkh"

    def __init__(self, version: int = 0x00) -> None:
        super().__init__(version)

    def _hash(self, public_key: PublicKey) -> bytes:
        return hash160(public_key.compressed)


class P2SHP2WPKHEncoder(_Base58VersionedEncoder):
    """P2SH-P2WPKH. Mainnet version 0x05."""

    name = "p2sh-p2wpkh"

    def __init__(self, version: int = 0x05) -> None:
        super().__init__(version)

    def _hash(self, public_key: PublicKey) -> bytes:
        redeem_script = b"\x00\x14" + hash160(public_key.compressed)
        return hash160(redeem_script)


class P2WPKHEncoder(AddressEncoder):
    """Native SegWit v0: bech32(hrp, 0, HASH160(key))."""

    name = "p2wpkh"

    def __init__(self, hrp: str = "bc") -> None:
        self.hrp = hrp

    def encode(self, public_key: PublicKey) -> str:
        return encode_segwit_address(self.hrp, 0, hash160(public_key.compressed))

    def is_valid(self, address: str) -> bool:
        try:
            version, program = decode_segwit_address(self.hrp, address)
        except EncodingError:
            return False
        return version == 0 and len(program) == 20


def taproot_output_key(public_key: PublicKey) -> bytes:
    """BIP-341/86 Taproot output key, x-only. Internal key is lifted with even Y."""
    curve = public_key.curve
    if not isinstance(curve, TweakableCurve):
        raise UnsupportedOperationError("Taproot requires a curve with the public_add_tweak operation")
    x = public_key.x_only
    tweak = tagged_hash("TapTweak", x)
    return curve.public_add_tweak(b"\x02" + x, tweak)[1:]


class P2TREncoder(AddressEncoder):
    """Taproot (SegWit v1): bech32m(hrp, 1, X of the output key)."""

    name = "p2tr"

    def __init__(self, hrp: str = "bc") -> None:
        self.hrp = hrp

    def encode(self, public_key: PublicKey) -> str:
        return encode_segwit_address(self.hrp, 1, taproot_output_key(public_key))

    def is_valid(self, address: str) -> bool:
        try:
            version, program = decode_segwit_address(self.hrp, address)
        except EncodingError:
            return False
        return version == 1 and len(program) == 32
