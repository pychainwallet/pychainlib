"""HD wallet facade: mnemonic, seed, and per-network accounts."""

from collections.abc import Iterable

from .exceptions import UnsupportedOperationError
from .hd.bip32 import BIP32, ExtendedPrivateKey
from .hd.path import DerivationPath
from .mnemonic.base import Mnemonic
from .mnemonic.bip39 import Bip39Mnemonic
from .models import Account
from .networks import NetworkRegistry, default_registry
from .networks.base import Network, SupportsAccountXpub, SupportsPathDerivation


def is_valid_address(network: str | Network, address: str,
                     registry: NetworkRegistry | None = None) -> bool:
    """True if the address is valid for the network. "monero"/"xmr" work without the HD registry."""
    if isinstance(network, str) and network.lower() in ("monero", "xmr"):
        from .networks.monero import Monero
        return Monero().is_valid_address(address.strip())
    return (registry or default_registry).get(network).is_valid_address(address.strip())


class CryptoCore:
    """A wallet from one mnemonic: keys and addresses for every registered network."""

    def __init__(self, mnemonic: Mnemonic, passphrase: str = "",
                 registry: NetworkRegistry | None = None) -> None:
        """passphrase is the optional BIP-39 extra word; a different passphrase is a different wallet."""
        self._mnemonic = mnemonic
        self._registry = registry or default_registry
        self._seed = mnemonic.to_seed(passphrase)
        self._master: ExtendedPrivateKey | None = None

    # ------------------------------------------------------------------ factories

    @classmethod
    def generate(cls, words: int = 12, passphrase: str = "",
                 registry: NetworkRegistry | None = None) -> "CryptoCore":
        """New wallet from a random BIP-39 phrase (12/15/18/21/24 words)."""
        return cls(Bip39Mnemonic.generate(words), passphrase, registry)

    @classmethod
    def from_mnemonic(cls, phrase: str, passphrase: str = "",
                      registry: NetworkRegistry | None = None) -> "CryptoCore":
        """Restore from a BIP-39 phrase. Checksum is verified."""
        return cls(Bip39Mnemonic.from_phrase(phrase), passphrase, registry)

    @classmethod
    def from_entropy(cls, entropy: bytes, passphrase: str = "",
                     registry: NetworkRegistry | None = None) -> "CryptoCore":
        return cls(Bip39Mnemonic.from_entropy(entropy), passphrase, registry)

    # ------------------------------------------------------------------ shared data

    @property
    def mnemonic(self) -> Mnemonic:
        """The mnemonic (SECRET)."""
        return self._mnemonic

    @property
    def seed(self) -> bytes:
        """64 bytes of seed (SECRET)."""
        return self._seed

    @property
    def master_key(self) -> ExtendedPrivateKey:
        """BIP-32 master on secp256k1 (SECRET). Solana uses a separate SLIP-10 master."""
        if self._master is None:
            self._master = BIP32.master_from_seed(self._seed)
        return self._master

    @property
    def networks(self) -> list[str]:
        """Registered network names."""
        return self._registry.names()

    def network(self, network: str | Network) -> Network:
        """Network object by name or alias."""
        return self._registry.get(network)

    # ------------------------------------------------------------------ accounts and addresses

    def account(self, network: str | Network, account: int = 0, *, index: int = 0,
                change: bool = False, address_type: str | None = None) -> Account:
        """Account as this network's wallets derive it. Path meaning is network-specific."""
        return self.network(network).derive_account(
            self._seed, account, index=index, change=change, address_type=address_type)

    def addresses(self, network: str | Network, account: int = 0, count: int = 5, *,
                  start: int = 0, change: bool = False, address_type: str | None = None) -> list[Account]:
        """Addresses start..start+count-1 of one account. ETH/TRON raise UnsupportedOperationError."""
        net = self.network(network)
        return [net.derive_account(self._seed, account, index=i, change=change, address_type=address_type)
                for i in range(start, start + count)]

    def derive(self, network: str | Network, path: DerivationPath | str,
               address_type: str | None = None) -> Account:
        """Key and address for an arbitrary derivation path."""
        net = self.network(network)
        if not isinstance(net, SupportsPathDerivation):
            raise UnsupportedOperationError(f"{net.name} does not support path derivation")
        return net.derive_path(self._seed, path, address_type)

    def account_xpub(self, network: str | Network, account: int = 0,
                     address_type: str | None = None) -> str:
        """Account xpub/ypub/zpub for watch-only. Cannot spend."""
        net = self.network(network)
        if not isinstance(net, SupportsAccountXpub):
            raise UnsupportedOperationError(f"{net.name} does not support xpub")
        return net.account_xpub(self._seed, account, address_type)

    def derive_all(self, networks: Iterable[str | Network] | None = None, accounts: int = 1,
                   all_address_types: bool = False) -> dict[str, list[Account]]:
        """Accounts 0..accounts-1 per network. Returns {network: [Account, ...]}."""
        result: dict[str, list[Account]] = {}
        for item in networks if networks is not None else self._registry:
            net = self.network(item)
            types = net.address_types if all_address_types else (net.default_address_type,)
            result[net.name] = [net.derive_account(self._seed, n, address_type=t)
                                for n in range(accounts) for t in types]
        return result

    def __repr__(self) -> str:
        return f"CryptoCore({self._mnemonic!r}, networks={self.networks})"
