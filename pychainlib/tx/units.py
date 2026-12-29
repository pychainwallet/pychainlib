"""Amount conversion to integer base units. Float is rejected."""

from decimal import Decimal, InvalidOperation

from ..exceptions import CryptoLibError

WEI_PER_ETH = 10**18
WEI_PER_GWEI = 10**9
SAT_PER_BTC = 10**8
SUN_PER_TRX = 10**6


class AmountError(CryptoLibError, ValueError):
    """Amount is invalid: a float, negative, or more fractional digits than decimals."""


def to_base_units(amount: str | int | Decimal, decimals: int) -> int:
    """Human amount to integer base units. Raises if extra fractional digits would be dropped."""
    if isinstance(amount, float):
        raise AmountError("float is not allowed for money (0.1 + 0.2 != 0.3) — pass a string or Decimal")
    try:
        value = Decimal(amount) * (Decimal(10) ** decimals)
    except InvalidOperation:
        raise AmountError(f"not a number: {amount!r}") from None
    if not value.is_finite():
        raise AmountError(f"not a number: {amount!r}")
    if value != value.to_integral_value():
        raise AmountError(f"{amount} has more than {decimals} fractional digits")
    if value < 0:
        raise AmountError("amount cannot be negative")
    return int(value)


def from_base_units(value: int, decimals: int) -> Decimal:
    """Base units to Decimal. Display only."""
    return Decimal(value) / (Decimal(10) ** decimals)
