"""Monero address from spend and view public keys. encode() is unused; use encode_keys/decode."""

from ..crypto.curves.monero import is_valid_point
from ..crypto.hashes import keccak256
from ..crypto.keys import PublicKey
from ..encoding.monero import monero_b58decode, monero_b58encode
from ..exceptions import EncodingError, UnsupportedOperationError
from .base import AddressEncoder

#: Mainnet tags. Testnet and stagenet are not supported yet.
TAG_STANDARD = 18
TAG_INTEGRATED = 19
TAG_SUBADDRESS = 42

_STANDARD_LEN = 69          # 1 + 32 + 32 + 4
_INTEGRATED_LEN = 77        # the same plus 8 bytes of payment id


class MoneroAddressEncoder(AddressEncoder):
    """Check and build Monero mainnet addresses."""

    name = "monero"

    def encode(self, public_key: PublicKey) -> str:
        raise UnsupportedOperationError("a Monero address is built from two keys: spend and view")

    def encode_keys(self, spend_public: bytes, view_public: bytes, *,
                    subaddress: bool = False, payment_id: bytes | None = None) -> str:
        """Spend and view public keys to an address. payment_id yields an integrated address."""
        if not is_valid_point(spend_public) or not is_valid_point(view_public):
            raise EncodingError("Monero public key is not on the curve")
        if payment_id is not None:
            if subaddress:
                raise EncodingError("a subaddress has no integrated form")
            if len(payment_id) != 8:
                raise EncodingError("Monero payment id must be 8 bytes")
            tag = TAG_INTEGRATED
            payload = bytes([tag]) + spend_public + view_public + payment_id
        else:
            tag = TAG_SUBADDRESS if subaddress else TAG_STANDARD
            payload = bytes([tag]) + spend_public + view_public
        checksum = keccak256(payload)[:4]
        return monero_b58encode(payload + checksum)

    def decode(self, address: str) -> dict[str, bytes | str | bool]:
        """Decode to tag, keys, and payment id."""
        try:
            raw = monero_b58decode(address.strip())
        except EncodingError:
            raise
        if len(raw) not in (_STANDARD_LEN, _INTEGRATED_LEN):
            raise EncodingError(f"Monero address after decoding has length {len(raw)}")
        payload, checksum = raw[:-4], raw[-4:]
        if keccak256(payload)[:4] != checksum:
            raise EncodingError("Monero address checksum did not match")
        tag = payload[0]
        spend_public, view_public = payload[1:33], payload[33:65]
        if not is_valid_point(spend_public) or not is_valid_point(view_public):
            raise EncodingError("a key in the Monero address is not on the curve")
        if tag == TAG_STANDARD and len(raw) == _STANDARD_LEN:
            kind = "standard"
            payment_id = b""
        elif tag == TAG_SUBADDRESS and len(raw) == _STANDARD_LEN:
            kind = "subaddress"
            payment_id = b""
        elif tag == TAG_INTEGRATED and len(raw) == _INTEGRATED_LEN:
            kind = "integrated"
            payment_id = payload[65:73]
        else:
            raise EncodingError(f"unknown Monero address tag: {tag}")
        return {
            "kind": kind,
            "spend_public": spend_public,
            "view_public": view_public,
            "payment_id": payment_id,
            "subaddress": kind == "subaddress",
        }

    def is_valid(self, address: str) -> bool:
        try:
            self.decode(address)
            return True
        except (EncodingError, UnsupportedOperationError):
            return False
