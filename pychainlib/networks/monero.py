"""Monero mainnet. No BIP-32 tree. Not registered in default_registry; use MoneroCore."""

from ..addresses.monero import MoneroAddressEncoder
from ..crypto.curves.monero import (
    MONERO_CURVE,
    point_add,
    sc_add,
    sc_mul,
    sc_reduce32,
    scalarmult,
    secret_to_public,
)
from ..crypto.hashes import keccak256
from ..crypto.keys import PrivateKey, PublicKey
from ..exceptions import UnsupportedOperationError
from ..models import MoneroAccount
from .base import Network

_SUBADDRESS_TAG = b"SubAddr\x00"


def hash_to_scalar(data: bytes) -> bytes:
    """Hs from Monero: keccak256, then reduction modulo l."""
    return sc_reduce32(keccak256(data))


def view_key_from_spend(spend_secret: bytes) -> bytes:
    """View key: sc_reduce32(keccak256(spend))."""
    return hash_to_scalar(spend_secret)


def derive_subaddress_keys(spend_secret: bytes, view_secret: bytes,
                           account: int, index: int) -> tuple[bytes, bytes, bytes, bytes]:
    """Keys of (account, index). Returns spend_secret, view_secret, spend_public, view_public."""
    if account < 0 or index < 0:
        raise UnsupportedOperationError("Monero account and subaddress numbers cannot be negative")
    spend_public = secret_to_public(spend_secret)
    view_public = secret_to_public(view_secret)
    if account == 0 and index == 0:
        return spend_secret, view_secret, spend_public, view_public

    material = (_SUBADDRESS_TAG + view_secret
                + account.to_bytes(4, "little") + index.to_bytes(4, "little"))
    tweak = hash_to_scalar(material)
    sub_spend_secret = sc_add(spend_secret, tweak)
    sub_spend_public = point_add(spend_public, secret_to_public(tweak))
    sub_view_secret = sc_mul(view_secret, sub_spend_secret)
    sub_view_public = scalarmult(view_secret, sub_spend_public)
    return sub_spend_secret, sub_view_secret, sub_spend_public, sub_view_public


class Monero(Network):
    """Monero mainnet. Accounts are derived from spend/view, without BIP-44."""

    name = "monero"
    symbol = "XMR"
    aliases = ("xmr",)

    def __init__(self) -> None:
        self._encoder = MoneroAddressEncoder()

    @property
    def address_types(self) -> tuple[str, ...]:
        return ("standard", "subaddress", "integrated")

    @property
    def default_address_type(self) -> str:
        return "standard"

    def derive_account(self, seed: bytes, account: int = 0, *, index: int = 0,
                       change: bool = False, address_type: str | None = None) -> MoneroAccount:
        """seed is a 32-byte spend key, not a BIP-39 seed. index is the subaddress."""
        if change:
            raise UnsupportedOperationError("Monero has no separate change branch: there are accounts and subaddresses")
        if address_type not in (None, "standard", "subaddress"):
            raise UnsupportedOperationError(f"monero: format {address_type!r} is not derived from keys here")
        if len(seed) != 32:
            raise UnsupportedOperationError("Monero.derive_account needs a 32-byte spend key")
        return self.account_from_spend(seed, account, index)

    def account_from_spend(self, spend_secret: bytes, account: int = 0, index: int = 0) -> MoneroAccount:
        view_secret = view_key_from_spend(spend_secret)
        return self.account_from_keys(spend_secret, view_secret, account, index)

    def account_from_keys(self, spend_secret: bytes, view_secret: bytes,
                          account: int = 0, index: int = 0) -> MoneroAccount:
        sub_spend, sub_view, spend_public, view_public = derive_subaddress_keys(
            spend_secret, view_secret, account, index)
        subaddress = not (account == 0 and index == 0)
        kind = "subaddress" if subaddress else "standard"
        address = self._encoder.encode_keys(spend_public, view_public, subaddress=subaddress)
        return MoneroAccount(
            account=account,
            index=index,
            address_type=kind,
            address=address,
            spend_public=PublicKey(spend_public, MONERO_CURVE),
            view_public=PublicKey(view_public, MONERO_CURVE),
            spend_secret=PrivateKey(sub_spend, MONERO_CURVE),
            view_secret=PrivateKey(sub_view, MONERO_CURVE),
        )

    def address_from_public_key(self, public_key: PublicKey, address_type: str | None = None) -> str:
        raise UnsupportedOperationError("a Monero address is built from two public keys, not one")

    def is_valid_address(self, address: str) -> bool:
        return self._encoder.is_valid(address)

    def export_private_key(self, private_key: PrivateKey) -> str:
        """64 little-endian hex characters, as Monero GUI shows. SECRET."""
        return private_key.to_hex()
