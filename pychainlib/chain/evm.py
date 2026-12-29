"""Async EVM JSON-RPC client. Signing is local. InsufficientFundsError is raised before sign."""

import asyncio
import re
import time
from collections.abc import Sequence

from ..addresses.ethereum import EthereumAddressEncoder, to_checksum_address
from ..exceptions import (
    ChainError,
    EncodingError,
    BroadcastUncertainError,
    InsufficientFundsError,
    NoAnswerError,
    RecipientError,
    RpcError,
    TokenLookupError,
    UnknownNetworkError,
    UnsupportedOperationError,
)
from ..models import Account
from ..tx import abi
from ..tx.evm import NATIVE_TRANSFER_GAS, EvmTransaction, SignedEvmTransaction
from .base import answers_as_chain_errors, delta_for
from .config import EvmChain, Token
from .history import address_token_transactions, eth_transactions, token_transactions
from .models import EthTransaction, EvmReceipt, FeeSuggestion, TokenInfo, TokenTransfer, Transfer
from .transport import SEND_TIMEOUT, JsonRpcTransport

_EVM_ADDRESSES = EthereumAddressEncoder()

#: Same bytes already accepted.
_SAME_BYTES = re.compile(r"already known|known transaction|already imported", re.IGNORECASE)
#: Nonce taken; ask the network whether it was us.
_ALREADY_SENT = re.compile(r"nonce too low", re.IGNORECASE)

#: Unused gas is not charged.
TOKEN_GAS_MARGIN = 1.2


def _hex(value: int) -> str:
    """JSON-RPC QUANTITY hex."""
    return hex(value)


def _int(value: str) -> int:
    return int(value, 16)


@answers_as_chain_errors
class EvmClient:
    def __init__(self, chain: EvmChain, transport: JsonRpcTransport | None = None) -> None:
        self.chain = chain
        self._transport = transport or JsonRpcTransport(chain.rpc_urls)

    async def __aenter__(self) -> "EvmClient":
        return self

    async def __aexit__(self, *exc) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._transport.aclose()

    async def rpc(self, method: str, *params, timeout: float | None = None):
        """JSON-RPC call. timeout=None uses the transport default."""
        return await self._transport.call(method, params, timeout=timeout)

    # ================================================================== reading

    async def chain_id(self) -> int:
        return _int(await self.rpc("eth_chainId"))

    async def check_chain(self) -> None:
        """Raise if eth_chainId does not match this chain."""
        got = await self.chain_id()
        if got != self.chain.chain_id:
            raise ChainError(f"RPC answers chainId={got}, but the {self.chain.name} network is {self.chain.chain_id}")

    async def block_number(self) -> int:
        return _int(await self.rpc("eth_blockNumber"))

    async def get_balance(self, address: str, *, timeout: float | None = None) -> int:
        """Native balance in wei."""
        return _int(await self.rpc("eth_getBalance", address, "latest", timeout=timeout))

    async def get_nonce(self, address: str, *, timeout: float | None = None) -> int:
        """Next nonce, including pending mempool txs."""
        return _int(await self.rpc("eth_getTransactionCount", address, "pending", timeout=timeout))

    async def call(self, to: str, data: bytes, *, timeout: float | None = None) -> bytes:
        """eth_call simulation."""
        result = await self.rpc("eth_call", {"to": to, "data": "0x" + data.hex()}, "latest", timeout=timeout)
        return bytes.fromhex(result.removeprefix("0x"))

    async def get_fees(self, *, timeout: float | None = None) -> FeeSuggestion:
        """eth_feeHistory over 5 blocks. tip = max(median, min_priority_fee); maxFee = 2×baseFee + tip."""
        history = await self.rpc("eth_feeHistory", _hex(5), "latest", [50], timeout=timeout)
        base_fee = _int(history["baseFeePerGas"][-1])
        rewards = sorted(_int(block[0]) for block in history.get("reward") or [["0x0"]])
        tip = max(rewards[len(rewards) // 2], self.chain.min_priority_fee)
        return FeeSuggestion(base_fee, tip, 2 * base_fee + tip)

    async def estimate_gas(self, sender: str, to: str, value: int, data: bytes, *,
                           timeout: float | None = None) -> int:
        return _int(await self.rpc("eth_estimateGas", {
            "from": sender, "to": to, "value": _hex(value), "data": "0x" + data.hex(),
        }, timeout=timeout))

    # ------------------------------------------------------------------ tokens

    def _token_address(self, token: Token | str) -> str:
        if isinstance(token, Token):
            return token.address
        if _EVM_ADDRESSES.is_valid(token):
            return token
        return self.chain.token(token).address

    async def token_info(self, token: Token | str) -> TokenInfo:
        """symbol and decimals from the contract."""
        address = self._token_address(token)
        symbol, decimals = await asyncio.gather(self.call(address, abi.ERC20_SYMBOL),
                                                self.call(address, abi.ERC20_DECIMALS))
        return TokenInfo(to_checksum_address(address), abi.decode_string(symbol), abi.decode_uint256(decimals))

    async def find_token(self, query: str) -> Token:
        """Resolve a name or contract address. symbol and decimals come from the contract."""
        text = query.strip()
        if not text:
            raise TokenLookupError("enter a name or a contract address")
        if _EVM_ADDRESSES.is_valid(text):
            address = to_checksum_address(text)
        else:
            try:
                address = self.chain.token(text).address
            except UnknownNetworkError:
                raise TokenLookupError(
                    "no such name in the lookup table; enter the contract address"
                ) from None
        try:
            info = await self.token_info(address)
        except EncodingError:
            raise TokenLookupError("the contract did not answer like an ERC-20 token") from None
        symbol = info.symbol.strip()
        if not symbol or not (0 <= info.decimals <= 36):
            raise TokenLookupError("the contract did not answer like an ERC-20 token")
        return Token(symbol, info.address, info.decimals)

    async def get_transactions(self, address: str) -> list[EthTransaction]:
        """Native ETH transfers from an indexer, newest first."""
        return await eth_transactions(self._transport, self.chain, address)

    async def get_transfers(self, address: str) -> list[Transfer]:
        """Native ETH transfers as Transfer rows."""
        return [
            Transfer(
                tx_hash=tx.tx_hash,
                delta=delta_for(address, tx.sender, tx.recipient, tx.value_wei, case_insensitive=True),
                counterparty=tx.sender if (tx.recipient or "").lower() == address.lower() else tx.recipient,
                timestamp=tx.timestamp,
                block_number=tx.block_number,
                success=tx.success,
                source=tx.source,
            )
            for tx in await self.get_transactions(address)
        ]

    async def get_token_transactions(self, token: Token | str, address: str) -> list[EthTransaction]:
        """Indexer history of one token. Amounts are token units."""
        if isinstance(token, Token):
            spec = token
        elif _EVM_ADDRESSES.is_valid(token):
            spec = Token(token, to_checksum_address(token), 0)
        else:
            spec = self.chain.token(token)
        return await token_transactions(self._transport, self.chain, spec, address)

    async def get_address_token_transactions(self, address: str,
                                             tokens: Sequence[Token] | None = None):
        """All ERC-20 transfers of the address."""
        return await address_token_transactions(
            self._transport, self.chain, address, tokens,
        )

    async def token_balance(self, token: Token | str, owner: str, *,
                             timeout: float | None = None) -> int:
        """balanceOf, token units."""
        return abi.decode_uint256(await self.call(
            self._token_address(token), abi.erc20_balance_of(owner), timeout=timeout))

    async def token_transfers(self, token: Token | str, address: str, blocks: int = 5000) -> list[TokenTransfer]:
        """Transfer events over the last `blocks` blocks via eth_getLogs. Public RPCs cap the range."""
        contract = self._token_address(token)
        from_block = _hex(max(await self.block_number() - blocks, 0))
        topic0 = "0x" + abi.TRANSFER_TOPIC.hex()
        me = "0x" + abi.encode_address(address).hex()
        outgoing, incoming = await asyncio.gather(
            self.rpc("eth_getLogs", {"address": contract, "topics": [topic0, me], "fromBlock": from_block}),
            self.rpc("eth_getLogs", {"address": contract, "topics": [topic0, None, me], "fromBlock": from_block}),
        )
        transfers = [
            TokenTransfer(
                block_number=_int(log["blockNumber"]),
                tx_hash=log["transactionHash"],
                sender=to_checksum_address(abi.decode_address(bytes.fromhex(log["topics"][1][2:]))),
                recipient=to_checksum_address(abi.decode_address(bytes.fromhex(log["topics"][2][2:]))),
                amount=abi.decode_uint256(bytes.fromhex(log["data"][2:])),
            )
            for log in outgoing + incoming
        ]
        return sorted(transfers, key=lambda t: t.block_number)

    # ================================================================== building transactions

    @staticmethod
    def _check_recipient(to: str) -> None:
        if not _EVM_ADDRESSES.is_valid(to):
            raise EncodingError(f"invalid recipient address (a typo?): {to!r}")

    async def build_native_transfer(self, sender: str, to: str, amount: int, *,
                                    sweep: bool = False) -> EvmTransaction:
        """Native transfer. Gas 21000 unless the recipient is a contract. sweep sends balance minus fee cap."""
        self._check_recipient(to)
        nonce, fees, balance, code = await asyncio.gather(
            self.get_nonce(sender, timeout=SEND_TIMEOUT),
            self.get_fees(timeout=SEND_TIMEOUT),
            self.get_balance(sender, timeout=SEND_TIMEOUT),
            self.rpc("eth_getCode", to, "latest", timeout=SEND_TIMEOUT),
        )
        if sweep or code in ("0x", None):
            gas = NATIVE_TRANSFER_GAS if code in ("0x", None) else await self.estimate_gas(
                sender, to, 0, b"", timeout=SEND_TIMEOUT)
        else:
            gas = await self.estimate_gas(sender, to, amount, b"", timeout=SEND_TIMEOUT)
        if sweep:
            amount = balance - gas * fees.max_fee_per_gas
            if amount <= 0:
                raise InsufficientFundsError(
                    f"the fee needs up to {gas * fees.max_fee_per_gas} wei, the balance is {balance}")
        tx = EvmTransaction(self.chain.chain_id, nonce, fees.max_priority_fee_per_gas, fees.max_fee_per_gas,
                            gas, to_checksum_address(to), amount)
        if balance < tx.max_total_cost:
            raise InsufficientFundsError(
                f"need up to {tx.max_total_cost} wei (amount + the maximum fee), the balance is {balance}")
        return tx

    async def build_token_transfer(self, sender: str, token: Token | str, to: str, amount: int) -> EvmTransaction:
        """ERC-20 transfer: to is the contract, value 0. Checks token and native balances."""
        self._check_recipient(to)
        contract = to_checksum_address(self._token_address(token))
        if to.lower() == contract.lower():
            raise RecipientError(
                "the recipient is the token contract's own address: tokens sent there do not come back")
        data = abi.erc20_transfer(to, amount)
        nonce, fees, token_balance, native_balance = await asyncio.gather(
            self.get_nonce(sender, timeout=SEND_TIMEOUT),
            self.get_fees(timeout=SEND_TIMEOUT),
            self.token_balance(contract, sender, timeout=SEND_TIMEOUT),
            self.get_balance(sender, timeout=SEND_TIMEOUT),
        )
        if token_balance < amount:
            raise InsufficientFundsError(f"the token balance is {token_balance}, but the transfer is {amount}")
        gas = int(await self.estimate_gas(sender, contract, 0, data, timeout=SEND_TIMEOUT) * TOKEN_GAS_MARGIN)
        tx = EvmTransaction(self.chain.chain_id, nonce, fees.max_priority_fee_per_gas, fees.max_fee_per_gas,
                            gas, contract, 0, data)
        if native_balance < tx.max_fee:
            raise InsufficientFundsError(
                f"the fee needs up to {tx.max_fee} wei of {self.chain.symbol}, the balance is {native_balance}")
        return tx

    # ================================================================== sending and status

    async def broadcast(self, signed: SignedEvmTransaction) -> str:
        """eth_sendRawTransaction. Node hash must match keccak256(raw)."""
        if signed.transaction.chain_id != self.chain.chain_id:
            raise ChainError(f"the transaction is signed for chainId {signed.transaction.chain_id}, "
                             f"but the client is {self.chain.name} ({self.chain.chain_id})")
        try:
            tx_hash = await self.rpc("eth_sendRawTransaction", signed.raw_hex, timeout=SEND_TIMEOUT)
        except NoAnswerError as err:
            return await self._settle(signed.hash_hex, err)
        except RpcError as err:
            if _SAME_BYTES.search(str(err)):
                return signed.hash_hex
            if not _ALREADY_SENT.search(str(err)):
                raise
            return await self._settle(signed.hash_hex, err)
        if tx_hash.lower() != signed.hash_hex:
            raise ChainError(f"the node returned hash {tx_hash}, locally it is {signed.hash_hex}")
        return tx_hash

    async def _settle(self, tx_hash: str, err: Exception) -> str:
        """If the hash is known, success. Otherwise BroadcastUncertainError; do not rebuild."""
        if await self.is_known(tx_hash):
            return tx_hash
        raise BroadcastUncertainError(tx_hash, self.chain.tx_url(tx_hash), str(err)) from err

    async def is_known(self, tx_hash: str) -> bool:
        """True if the network knows this hash."""
        return await self.transfer_seen(tx_hash) is True

    async def transfer_seen(self, tx_hash: str) -> bool | None:
        """True if seen, False if the node said none, None if nobody answered. None is not 'missing'."""
        try:
            return await self.rpc("eth_getTransactionByHash", tx_hash) is not None
        except ChainError:
            return None

    async def get_receipt(self, tx_hash: str) -> EvmReceipt | None:
        """None if not yet mined."""
        r = await self.rpc("eth_getTransactionReceipt", tx_hash)
        if r is None:
            return None
        return EvmReceipt(
            tx_hash=r["transactionHash"],
            success=_int(r["status"]) == 1,
            block_number=_int(r["blockNumber"]),
            gas_used=_int(r["gasUsed"]),
            effective_gas_price=_int(r["effectiveGasPrice"]),
            sender=to_checksum_address(r["from"]),
            logs=r.get("logs", []),
        )

    async def wait_for_receipt(self, tx_hash: str, timeout: float = 300, poll_interval: float = 3) -> EvmReceipt:
        """Wait until mined or timeout. Network errors are retried."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                receipt = await self.get_receipt(tx_hash)
            except ChainError:
                receipt = None
            if receipt is not None:
                return receipt
            await asyncio.sleep(poll_interval)
        raise ChainError(f"the transaction did not land in a block within {timeout} s: {self.chain.tx_url(tx_hash)}")

    async def wait_for_confirmation(self, tx_hash: str, timeout: float = 300,
                                    poll_interval: float = 3) -> EvmReceipt:
        """Same as wait_for_receipt."""
        return await self.wait_for_receipt(tx_hash, timeout=timeout, poll_interval=poll_interval)

    # ================================================================== all of it in one line

    @staticmethod
    def _check_account(account: Account) -> None:
        if account.address_type != "evm":
            raise UnsupportedOperationError(f"account {account.network}/{account.address_type} is not EVM")

    async def send_native(self, account: Account, to: str, amount: int, *,
                          wait: bool = True) -> tuple[SignedEvmTransaction, EvmReceipt | None]:
        """Build, sign, send, optionally wait. Returns (signed, receipt)."""
        self._check_account(account)
        signed = (await self.build_native_transfer(account.address, to, amount)).sign(account.private_key)
        tx_hash = await self.broadcast(signed)
        return signed, (await self.wait_for_receipt(tx_hash) if wait else None)

    async def send_token(self, account: Account, token: Token | str, to: str, amount: int, *,
                         wait: bool = True) -> tuple[SignedEvmTransaction, EvmReceipt | None]:
        self._check_account(account)
        signed = (await self.build_token_transfer(account.address, token, to, amount)).sign(account.private_key)
        tx_hash = await self.broadcast(signed)
        return signed, (await self.wait_for_receipt(tx_hash) if wait else None)
