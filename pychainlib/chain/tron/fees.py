"""TRON Bandwidth and Energy fee math. Missing chain parameters fall back to DEFAULTS."""

from __future__ import annotations

from dataclasses import dataclass

from ...exceptions import ChainError

# Today's mainnet values, for the case when the node did not send a parameter.
DEFAULTS = {
    "getTransactionFee": 1000,                              # sun per Bandwidth unit
    "getCreateNewAccountFeeInSystemContract": 1_000_000,    # 1 TRX for activation
    "getCreateAccountFee": 100_000,                         # 0.1 TRX if Bandwidth was not enough for activation
    "getCreateNewAccountBandwidthRate": 1,
    "getEnergyFee": 100,                                    # sun per Energy unit
}

#: Fee cap 20% above the estimate: a small Energy overrun does not drop the transfer.
ENERGY_MARGIN_NUM = 12
ENERGY_MARGIN_DEN = 10


def fee_parameters(payload: object) -> dict[str, int]:
    """getchainparameters payload to the parameters we use."""
    found = dict(DEFAULTS)
    items = payload.get("chainParameter") if isinstance(payload, dict) else None
    if not isinstance(items, list):
        raise ChainError("getchainparameters: the response is not a list")
    for item in items:
        key = item.get("key")
        if key in found and "value" in item:
            found[key] = int(item["value"])
    return found


def remaining(resources: object, limit_key: str, used_key: str) -> int:
    """Remaining resource: limit minus used, floored at 0."""
    if not isinstance(resources, dict):
        raise ChainError("getaccountresource: the response is not an object")
    return max(0, int(resources.get(limit_key) or 0) - int(resources.get(used_key) or 0))


def transfer_fee(*, bandwidth: int, resources: object, recipient_activated: bool,
                 parameters: dict[str, int]) -> tuple[int, int]:
    """Sun burned for a TRX transfer, and the activation part of that. Free and staked Bandwidth do not add."""
    staked = remaining(resources, "NetLimit", "NetUsed")
    free = remaining(resources, "freeNetLimit", "freeNetUsed")
    if not recipient_activated:
        activation = parameters["getCreateNewAccountFeeInSystemContract"]
        need = bandwidth * parameters["getCreateNewAccountBandwidthRate"]
        burn = 0 if staked >= need else parameters["getCreateAccountFee"]
        return activation + burn, activation
    if staked >= bandwidth or free >= bandwidth:
        return 0, 0
    return bandwidth * parameters["getTransactionFee"], 0


def bandwidth_burn(points: int, resources: object, parameters: dict[str, int]) -> int:
    """Sun charged for Bandwidth. Zero if staked or free quota covers it."""
    staked = remaining(resources, "NetLimit", "NetUsed")
    free = remaining(resources, "freeNetLimit", "freeNetUsed")
    if staked >= points or free >= points:
        return 0
    return points * parameters["getTransactionFee"]


def energy_fee_limit(energy_used: int, parameters: dict[str, int]) -> int:
    """fee_limit: estimate plus 20%, at least 1."""
    bill = energy_used * parameters["getEnergyFee"]
    return max(bill * ENERGY_MARGIN_NUM // ENERGY_MARGIN_DEN, bill, 1)


@dataclass(frozen=True, slots=True)
class TokenFee:
    fee_limit: int      # part of the signature
    energy_burn: int
    bandwidth_burn: int

    @property
    def total(self) -> int:
        return self.energy_burn + self.bandwidth_burn


def token_fee(*, energy_used: int, points: int, resources: object,
              parameters: dict[str, int]) -> TokenFee:
    """TRC-20 fee. Energy burn is zero if frozen Energy covers the estimate."""
    limit = energy_fee_limit(energy_used, parameters)
    staked_energy = remaining(resources, "EnergyLimit", "EnergyUsed")
    energy = 0 if staked_energy >= energy_used else limit
    return TokenFee(limit, energy, bandwidth_burn(points, resources, parameters))
