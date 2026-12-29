"""Frozen account value objects. Private keys are repr=False."""

from dataclasses import dataclass, field
from typing import Any

from .crypto.keys import PrivateKey, PublicKey
from .hd.path import DerivationPath


@dataclass(frozen=True, slots=True)
class Account:
    """One address and its keys. private_key and exported_key are SECRET."""

    network: str
    address_type: str
    path: DerivationPath
    address: str
    public_key: PublicKey = field(repr=False)
    private_key: PrivateKey = field(repr=False)
    exported_key: str = field(repr=False)

    def to_dict(self, include_secrets: bool = False) -> dict[str, Any]:
        """Dict for JSON or logs. Secrets only if include_secrets is True."""
        data = {
            "network": self.network,
            "address_type": self.address_type,
            "path": str(self.path),
            "address": self.address,
            "public_key": self.public_key.hex(),
        }
        if include_secrets:
            data["private_key"] = self.private_key.to_hex()
            data["exported_key"] = self.exported_key
        return data


@dataclass(frozen=True, slots=True)
class MoneroAccount:
    """One Monero address and keys of (account, index). spend_secret and view_secret are SECRET."""

    account: int
    index: int
    address_type: str
    address: str
    spend_public: PublicKey = field(repr=False)
    view_public: PublicKey = field(repr=False)
    spend_secret: PrivateKey = field(repr=False)
    view_secret: PrivateKey = field(repr=False)

    def to_dict(self, include_secrets: bool = False) -> dict[str, Any]:
        """Dict for JSON or logs. Secrets only if include_secrets is True."""
        data = {
            "network": "monero",
            "account": self.account,
            "index": self.index,
            "address_type": self.address_type,
            "address": self.address,
            "spend_public": self.spend_public.hex(),
            "view_public": self.view_public.hex(),
        }
        if include_secrets:
            data["spend_secret"] = self.spend_secret.to_hex()
            data["view_secret"] = self.view_secret.to_hex()
        return data
