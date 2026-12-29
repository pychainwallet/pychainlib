"""Library exceptions. All inherit from CryptoLibError."""


class CryptoLibError(Exception):
    """Base error of pychainlib."""


class InvalidMnemonicError(CryptoLibError, ValueError):
    """Unknown word, wrong word count, or the phrase checksum does not match."""


class InvalidKeyError(CryptoLibError, ValueError):
    """Key is outside the curve's range or has the wrong format."""


class InvalidPathError(CryptoLibError, ValueError):
    """Derivation path is malformed (for example, "m/44'/x")."""


class EncodingError(CryptoLibError, ValueError):
    """String cannot be decoded: bad alphabet, length, or checksum (Base58, bech32)."""


class UnknownNetworkError(CryptoLibError, LookupError):
    """No network is registered under this name."""


class TokenLookupError(CryptoLibError, LookupError):
    """Name is not in the token list, or the contract did not answer as an ERC-20."""


class InvalidSignatureError(CryptoLibError, ValueError):
    """Signature has the wrong format, or the digest to sign has the wrong length."""


class InsufficientFundsError(CryptoLibError, ValueError):
    """Not enough for the amount plus the fee. Detected before broadcast."""


class RecipientError(CryptoLibError, ValueError):
    """Recipient that would take the funds with no way back, such as the token contract itself."""


class ChainError(CryptoLibError):
    """Network failure: node unreachable, transaction rejected, wrong chain, and so on."""


class NoAnswerError(ChainError):
    """No server gave a real answer: disconnect, timeout, or rate limit. Send outcome is unknown."""


class BroadcastUncertainError(ChainError):
    """Transfer may already have been accepted. tx_id and url identify it.

    Do not rebuild until the status is known: TRON and Bitcoin would send a second payment.
    """

    def __init__(self, tx_id: str, url: str, reason: str) -> None:
        super().__init__(
            f"{reason}. The transfer may already have gone out: check {url} and do not build it again until you are sure")
        self.tx_id = tx_id
        self.url = url


class QuoteError(ChainError):
    """Price is unavailable: unknown ticker, or the price service did not answer."""


class RpcError(ChainError):
    """The node returned a JSON-RPC error ({"error": {...}}), for example 'nonce too low'."""


class SealError(CryptoLibError, ValueError):
    """The wallet file did not open: empty password, wrong secret, or not this format."""


class UnsupportedOperationError(CryptoLibError):
    """Operation does not apply to this network or curve."""
