"""ECDSA signature (r, s, recovery_id). Always low-s (BIP-146, EIP-2)."""

from dataclasses import dataclass

from ..exceptions import InvalidSignatureError


@dataclass(frozen=True, slots=True)
class EcdsaSignature:
    r: int
    s: int
    recovery_id: int = -1          # -1 if unknown (e.g. parsed from DER)

    # ------------------------------------------------------------------ compact encoding

    def to_compact(self) -> bytes:
        """r ‖ s, 64 bytes."""
        return self.r.to_bytes(32, "big") + self.s.to_bytes(32, "big")

    def to_recoverable(self) -> bytes:
        """r ‖ s ‖ recovery_id, 65 bytes (the coincurve and TRON format)."""
        if self.recovery_id not in (0, 1, 2, 3):
            raise InvalidSignatureError("recovery_id is unknown — a recoverable signature cannot be assembled")
        return self.to_compact() + bytes([self.recovery_id])

    @classmethod
    def from_recoverable(cls, data: bytes) -> "EcdsaSignature":
        if len(data) != 65:
            raise InvalidSignatureError(f"a recoverable signature is 65 bytes, not {len(data)}")
        return cls(int.from_bytes(data[:32], "big"), int.from_bytes(data[32:64], "big"), data[64])

    # ------------------------------------------------------------------ DER (Bitcoin)

    def to_der(self) -> bytes:
        """DER encoding. High-bit integers get a leading 0x00; length is 70–72 bytes."""
        def der_int(value: int) -> bytes:
            raw = value.to_bytes((value.bit_length() + 7) // 8 or 1, "big")
            if raw[0] & 0x80:
                raw = b"\x00" + raw
            return b"\x02" + bytes([len(raw)]) + raw

        body = der_int(self.r) + der_int(self.s)
        return b"\x30" + bytes([len(body)]) + body

    @classmethod
    def from_der(cls, der: bytes) -> "EcdsaSignature":
        """Parse DER. Strict: no extra bytes. recovery_id is unknown."""
        try:
            if der[0] != 0x30 or der[1] != len(der) - 2 or der[2] != 0x02:
                raise ValueError
            len_r = der[3]
            r = int.from_bytes(der[4:4 + len_r], "big")
            pos = 4 + len_r
            if der[pos] != 0x02:
                raise ValueError
            len_s = der[pos + 1]
            s = int.from_bytes(der[pos + 2:pos + 2 + len_s], "big")
            if pos + 2 + len_s != len(der):
                raise ValueError
        except (ValueError, IndexError):
            raise InvalidSignatureError("invalid DER format") from None
        return cls(r, s)
