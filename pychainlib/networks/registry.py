"""Network registry: name or alias to network object."""

from collections.abc import Iterator

from ..exceptions import UnknownNetworkError
from .base import Network


class NetworkRegistry:
    """A store of networks, looked up by name and alias (case-insensitive)."""

    def __init__(self) -> None:
        self._by_key: dict[str, Network] = {}
        self._networks: list[Network] = []

    def register(self, network: Network) -> Network:
        keys = [network.name, *network.aliases]
        for key in keys:
            if key.lower() in self._by_key:
                raise ValueError(f"name {key!r} is already taken by network {self._by_key[key.lower()].name!r}")
        for key in keys:
            self._by_key[key.lower()] = network
        self._networks.append(network)
        return network

    def get(self, network: "str | Network") -> Network:
        """Lookup by name or alias. A Network instance is returned as-is."""
        if isinstance(network, Network):
            return network
        try:
            return self._by_key[network.lower()]
        except KeyError:
            raise UnknownNetworkError(
                f"network {network!r} is not registered, available: {', '.join(self.names())}") from None

    def names(self) -> list[str]:
        return [n.name for n in self._networks]

    def __contains__(self, name: str) -> bool:
        return name.lower() in self._by_key

    def __iter__(self) -> Iterator[Network]:
        return iter(self._networks)

    def __len__(self) -> int:
        return len(self._networks)


default_registry = NetworkRegistry()


def register_network(cls: type[Network]) -> type[Network]:
    """Instantiate the class and register it in default_registry."""
    default_registry.register(cls())
    return cls
