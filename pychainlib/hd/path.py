"""Derivation path. Hardened indexes accept ', h, and H."""

from dataclasses import dataclass

from ..exceptions import InvalidPathError

HARDENED = 0x80000000
_MAX_INDEX = 0xFFFFFFFF


def hardened(index: int) -> int:
    """Mark index as hardened: index | 2**31."""
    if not 0 <= index < HARDENED:
        raise InvalidPathError(f"index {index} is outside the range 0..2³¹-1")
    return index | HARDENED


def is_hardened(index: int) -> bool:
    return index >= HARDENED


@dataclass(frozen=True, slots=True)
class DerivationPath:
    """A sequence of indexes from the root m. An empty tuple is the master key itself."""

    indices: tuple[int, ...] = ()

    def __post_init__(self) -> None:
        for index in self.indices:
            if not 0 <= index <= _MAX_INDEX:
                raise InvalidPathError(f"index {index} does not fit in 32 bits")

    @classmethod
    def parse(cls, text: str) -> "DerivationPath":
        """Parse m/... Path must start with m. Accepts ', h, and H."""
        parts = text.strip().split("/")
        if parts[0] != "m":
            raise InvalidPathError(f"path must start with 'm': {text!r}")
        indices = []
        for part in parts[1:]:
            is_hard = part[-1:] in ("'", "h", "H")
            number = part[:-1] if is_hard else part
            if not number.isdigit():
                raise InvalidPathError(f"invalid path element {part!r} in {text!r}")
            indices.append(hardened(int(number)) if is_hard else int(number))
        return cls(tuple(indices))

    @classmethod
    def bip44(cls, purpose: int, coin_type: int, account: int, change: int = 0, index: int = 0) -> "DerivationPath":
        """BIP-44 path: m / purpose' / coin_type' / account' / change / index."""
        return cls((hardened(purpose), hardened(coin_type), hardened(account), change, index))

    @property
    def depth(self) -> int:
        return len(self.indices)

    @property
    def parent(self) -> "DerivationPath":
        if not self.indices:
            raise InvalidPathError("the master key has no parent")
        return DerivationPath(self.indices[:-1])

    def child(self, index: int) -> "DerivationPath":
        return DerivationPath(self.indices + (index,))

    def __truediv__(self, index: int) -> "DerivationPath":
        """Same as child()."""
        return self.child(index)

    def __str__(self) -> str:
        parts = ["m"] + [f"{i - HARDENED}'" if is_hardened(i) else str(i) for i in self.indices]
        return "/".join(parts)

    def __repr__(self) -> str:
        return f'DerivationPath("{self}")'
