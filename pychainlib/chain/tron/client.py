"""Async TRON client. Bytes are built locally; the node supplies block, balance, and resources."""

import asyncio
import time

from ...addresses.tron import TronAddressEncoder
from ...exceptions import (
    BroadcastUncertainError,
    ChainError,
    EncodingError,
    InsufficientFundsError,
    NoAnswerError,
    RecipientError,
    TokenLookupError,
    UnknownNetworkError,
    UnsupportedOperationError,
)
from ...models import Account
from ...tx.abi import ERC20_DECIMALS, ERC20_SYMBOL, decode_string, decode_uint256, erc20_balance_of, erc20_transfer
from ...tx.units import AmountError
from ...tx.tron import (
    SignedTronTransaction,
    TronTransaction,
    address_base58,
    address_bytes,
    bandwidth_points,
    block_reference,
)
from ..base import answers_as_chain_errors, delta_for
from ..config import TRON, Token, TronChain
from ..history import tron_token_transfers, tron_transfers
from ..models import TokenInfo, Transfer, TronReceipt, TronTokenTransfer, TronTransfer
from ..transport import SEND_TIMEOUT, RestTransport
from . import fees as tron_fees

_TRON_ADDRESSES = TronAddressEncoder()


@answers_as_chain_errors
class TronClient:
    def __init__(self, chain: TronChain = TRON, transport: RestTransport | None = None) -> None:
        self.chain = chain
        self._transport = transport or RestTransport(chain.api_urls, timeout=chain.read_timeout)

    async def __aenter__(self) -> "TronClient":
        return self

    async def __aexit__(self, *exc) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._transport.aclose()

    # ================================================================== reading

    async def get_balance(self, address: str, *, timeout: float | None = None) -> int:
        """Balance in sun. Unknown address is 0."""
        account = await self._account(address, timeout=timeout)
        return int(account.get("balance") or 0)

    async def is_activated(self, address: str, *, timeout: float | None = None) -> bool:
        """True after the first incoming TRX. Until then getaccount is empty."""
        account = await self._account(address, timeout=timeout)
        return bool(account.get("create_time"))

    async def get_transactions(self, address: str) -> list[TronTransfer]:
        """Direct TRX transfers, newest first."""
        return await tron_transfers(self._transport, self.chain, address_base58(address))

    async def get_transfers(self, address: str) -> list[Transfer]:
        """TRX transfers as Transfer rows. delta is sun."""
        me = address_base58(address)
        return [
            Transfer(
                tx_hash=tx.tx_hash,
                delta=delta_for(me, tx.sender, tx.recipient, tx.value_sun, case_insensitive=False),
                counterparty=tx.sender if tx.recipient == me else tx.recipient,
                timestamp=tx.timestamp,
                block_number=tx.block_number,
                success=tx.success,
                source=tx.source,
            )
            for tx in await self.get_transactions(me)
        ]

    def _token_address(self, token: Token | str) -> str:
        if isinstance(token, Token):
            return address_base58(token.address)
        if _tron_address(token):
            return address_base58(token)
        return address_base58(self.chain.token(token).address)

    async def token_balance(self, token: Token | str, owner: str, *,
                             timeout: float | None = None) -> int:
        """TRC-20 balanceOf, token units."""
        raw, _energy = await self._constant(
            owner, self._token_address(token), erc20_balance_of(_abi_address(owner)), timeout=timeout,
        )
        return decode_uint256(raw)

    async def token_info(self, token: Token | str) -> TokenInfo:
        """symbol and decimals from the contract."""
        address = self._token_address(token)
        symbol, _energy = await self._constant(address, address, ERC20_SYMBOL, timeout=None)
        decimals, _energy = await self._constant(address, address, ERC20_DECIMALS, timeout=None)
        return TokenInfo(address, decode_string(symbol).strip(), decode_uint256(decimals))

    async def find_token(self, query: str) -> Token:
        """Resolve a name or T… contract. symbol and decimals come from the contract."""
        text = query.strip()
        if not text:
            raise TokenLookupError("enter a name or a contract address")
        if _tron_address(text):
            address = address_base58(text)
        else:
            try:
                address = self.chain.token(text).address
            except UnknownNetworkError:
                raise TokenLookupError(
                    "no such name in the lookup table; enter the contract address"
                ) from None
        try:
            info = await self.token_info(address)
        except (EncodingError, ChainError):
            raise TokenLookupError("the contract did not answer like a TRC-20 token") from None
        if not info.symbol or not (0 <= info.decimals <= 36):
            raise TokenLookupError("the contract did not answer like a TRC-20 token")
        return Token(info.symbol, info.address, info.decimals)

    async def get_token_transactions(self, token: Token | str, address: str) -> list[TronTokenTransfer]:
        """One TRC-20, newest first. Amounts are token units."""
        contract = self._token_address(token)
        found = await self.get_address_token_transactions(address)
        return [item for item in found if item.contract == contract]

    async def get_address_token_transactions(self, address: str) -> list[TronTokenTransfer]:
        """All TRC-20 transfers of the address."""
        return await tron_token_transfers(self._transport, self.chain, address_base58(address))

    async def get_receipt(self, txid: str) -> TronReceipt | None:
        """None if not yet mined."""
        info = await self._transport.post_json("/wallet/gettransactioninfobyid", {"value": txid})
        if not isinstance(info, dict) or "blockNumber" not in info:
            return None
        receipt = info.get("receipt") or {}
        result = info.get("result") or receipt.get("result")
        fee = int(info.get("fee") or receipt.get("net_fee") or 0)
        return TronReceipt(
            tx_hash=info.get("id") or txid,
            success=result in (None, "SUCCESS"),
            block_number=int(info["blockNumber"]),
            fee_sun=fee,
            bandwidth=int(receipt.get("net_usage") or 0),
        )

    # ================================================================== building and sending

    async def build_native_transfer(self, sender: str, to: str, amount: int, *,
                                    sweep: bool = False) -> TronTransaction:
        """TRX transfer. Expiration is block time + tx_lifetime_ms. Unactivated recipient adds 1 TRX. sweep sends balance minus fee."""
        owner = address_base58(sender)
        recipient = address_base58(to)
        if not sweep and amount <= 0:
            raise AmountError("the transfer amount must be greater than zero")
        sender_account, recipient_account, resources, parameters, block = await asyncio.gather(
            self._account(owner, timeout=SEND_TIMEOUT),
            self._account(recipient, timeout=SEND_TIMEOUT),
            self._transport.post_json(
                "/wallet/getaccountresource", {"address": owner, "visible": True}, timeout=SEND_TIMEOUT),
            self._transport.post_json("/wallet/getchainparameters", {}, timeout=SEND_TIMEOUT),
            self._reference_block(SEND_TIMEOUT),
        )
        if not sender_account.get("create_time"):
            raise InsufficientFundsError("the sender account is not activated yet: no TRX has arrived to it")
        balance = int(sender_account.get("balance") or 0)
        ref_bytes, ref_hash, timestamp = _block_parts(block)
        parameters = tron_fees.fee_parameters(parameters)
        recipient_ready = bool(recipient_account.get("create_time"))

        def quote(value: int) -> tuple[int, int, int]:
            """Bandwidth points and fee for this amount."""
            draft = TronTransaction(
                owner, recipient, value, ref_bytes, ref_hash, timestamp + self.chain.tx_lifetime_ms, timestamp,
            )
            points = bandwidth_points(draft.raw_data())
            fee, activation = tron_fees.transfer_fee(
                bandwidth=points, resources=resources,
                recipient_activated=recipient_ready, parameters=parameters,
            )
            return points, fee, activation

        points, fee, activation = quote(1 if sweep else amount)
        if sweep:
            # Amount length changes protobuf size and thus the fee.
            for _ in range(2):
                amount = balance - fee
                if amount <= 0:
                    raise InsufficientFundsError(
                        f"the fee needs {fee} sun, the balance is {balance} sun")
                points, fee, activation = quote(amount)
                if balance >= amount + fee:
                    break
        if balance < amount + fee:
            extra = f", of which {activation} sun is for activating a new address" if activation else ""
            raise InsufficientFundsError(
                f"not enough: the balance is {balance} sun, need {amount} sun + a fee of {fee} sun{extra}")
        return TronTransaction(
            owner, recipient, amount, ref_bytes, ref_hash, timestamp + self.chain.tx_lifetime_ms, timestamp,
            fee_sun=fee, bandwidth=points, activation_fee_sun=activation,
        )

    async def broadcast(self, signed: SignedTronTransaction) -> str:
        """POST /wallet/broadcasttransaction. TRON has no nonce; unclear outcome is BroadcastUncertainError."""
        if not signed.verify():
            raise ChainError("the signature failed the self-check — not sending")
        try:
            answer = await self._transport.post_json(
                "/wallet/broadcasttransaction", signed.payload(), timeout=SEND_TIMEOUT)
        except NoAnswerError as err:
            if await self.is_known(signed.txid):
                return signed.txid
            raise BroadcastUncertainError(signed.txid, self.chain.tx_url(signed.txid), str(err)) from err
        if not isinstance(answer, dict) or not answer.get("result"):
            text = _node_text(answer if isinstance(answer, dict) else {})
            if "DUP_TRANSACTION" in text:
                return signed.txid
            raise ChainError("the node rejected the transaction: " + text)
        returned = str(answer.get("txid") or answer.get("txID") or "").lower()
        if returned and returned != signed.txid:
            raise ChainError(f"the node returned txid {returned}, locally it is {signed.txid}")
        return signed.txid

    async def wait_for_confirmation(self, txid: str, timeout: float | None = None,
                                    poll_interval: float = 3) -> TronReceipt:
        """Wait for receipt. Default timeout is tx_lifetime plus 60 s."""
        if timeout is None:
            timeout = self.chain.tx_lifetime_ms / 1000 + 60
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                receipt = await self.get_receipt(txid)
            except ChainError:
                receipt = None
            if receipt is not None:
                return receipt
            await asyncio.sleep(poll_interval)
        raise ChainError(f"the transaction did not land in a block within {timeout} s: {self.chain.tx_url(txid)}")

    async def send_native(self, account: Account, to: str, amount: int, *,
                          wait: bool = True) -> tuple[SignedTronTransaction, TronReceipt | None]:
        """Build, sign, send, optionally wait."""
        if account.address_type != "tron":
            raise UnsupportedOperationError(f"account {account.network}/{account.address_type} is not TRON")
        signed = (await self.build_native_transfer(account.address, to, amount)).sign(account.private_key)
        txid = await self.broadcast(signed)
        return signed, (await self.wait_for_confirmation(txid) if wait else None)

    async def build_token_transfer(self, sender: str, token: Token | str, to: str, amount: int) -> TronTransaction:
        """TRC-20 transfer. Fee is TRX. fee_limit is 20% above the Energy estimate."""
        if amount <= 0:
            raise AmountError("the transfer amount must be greater than zero")
        owner = address_base58(sender)
        recipient = address_base58(to)
        contract = self._token_address(token)
        if recipient == contract:
            raise RecipientError(
                "the recipient is the token contract's own address: tokens sent there do not come back")
        data = erc20_transfer(_abi_address(recipient), amount)
        sender_account, resources, parameters, block = await asyncio.gather(
            self._account(owner, timeout=SEND_TIMEOUT),
            self._transport.post_json(
                "/wallet/getaccountresource", {"address": owner, "visible": True}, timeout=SEND_TIMEOUT),
            self._transport.post_json("/wallet/getchainparameters", {}, timeout=SEND_TIMEOUT),
            self._reference_block(SEND_TIMEOUT),
        )
        # Sequential reads: the batch above already hits TronGrid's rate limit.
        token_balance = await self.token_balance(contract, owner, timeout=SEND_TIMEOUT)
        if not sender_account.get("create_time"):
            raise InsufficientFundsError("the sender account is not activated yet: no TRX has arrived to it")
        if token_balance < amount:
            raise InsufficientFundsError(f"the token balance is {token_balance}, but the transfer is {amount}")
        energy_used = await self._energy(owner, contract, data, SEND_TIMEOUT)
        balance = int(sender_account.get("balance") or 0)
        parameters = tron_fees.fee_parameters(parameters)
        fee_limit = tron_fees.energy_fee_limit(energy_used, parameters)
        ref_bytes, ref_hash, timestamp = _block_parts(block)
        draft = TronTransaction(
            owner, contract, 0, ref_bytes, ref_hash, timestamp + self.chain.tx_lifetime_ms, timestamp,
            data=data, fee_limit=fee_limit,
        )
        points = bandwidth_points(draft.raw_data())
        fee = tron_fees.token_fee(
            energy_used=energy_used, points=points, resources=resources, parameters=parameters)
        if balance < fee.total:
            raise InsufficientFundsError(
                f"the fee needs {fee.total} sun of TRX"
                f" (Energy cap {fee.fee_limit} sun, Bandwidth {fee.bandwidth_burn} sun),"
                f" the balance is {balance} sun")
        return TronTransaction(
            owner, contract, 0, ref_bytes, ref_hash, timestamp + self.chain.tx_lifetime_ms, timestamp,
            fee_sun=fee.total, bandwidth=points, data=data, fee_limit=fee.fee_limit,
        )

    async def is_known(self, txid: str) -> bool:
        """True if the network knows this txid."""
        return await self.transfer_seen(txid) is True

    async def transfer_seen(self, txid: str) -> bool | None:
        """True if the network sees the transfer, False if the node answered that there is none, None if nobody answered."""
        try:
            found = await self._transport.post_json("/wallet/gettransactionbyid", {"value": txid})
        except ChainError:
            return None
        if not isinstance(found, dict):
            return None
        return bool(found.get("txID"))

    async def _energy(self, owner: str, contract: str, data: bytes, timeout: float) -> int:
        _raw, energy = await self._constant(owner, contract, data, timeout=timeout)
        return energy

    async def _constant(self, owner: str, contract: str, data: bytes, *,
                         timeout: float | None) -> tuple[bytes, int]:
        """triggerconstantcontract. The returned tx is not signed."""
        answer = await self._transport.post_json("/wallet/triggerconstantcontract", {
            "owner_address": address_base58(owner),
            "contract_address": address_base58(contract),
            "data": data.hex(),
            "visible": True,
        }, timeout=timeout)
        if not isinstance(answer, dict):
            raise ChainError("triggerconstantcontract: the response is not an object")
        result = answer.get("result") or {}
        if not isinstance(result, dict) or not result.get("result"):
            raise ChainError("the contract did not run: " + _node_text(result if isinstance(result, dict) else {}))
        if _reverted(answer):
            raise ChainError("the contract rejects this call: " + _node_text(result))
        words = answer.get("constant_result") or []
        raw = b""
        if words and isinstance(words[0], str) and words[0]:
            try:
                raw = bytes.fromhex(words[0])
            except ValueError as err:
                raise ChainError("triggerconstantcontract: constant_result is not hex") from err
        return raw, int(answer.get("energy_used") or 0)

    async def _account(self, address: str, *, timeout: float | None) -> dict:
        data = await self._transport.post_json(
            "/wallet/getaccount", {"address": address_base58(address), "visible": True}, timeout=timeout)
        if not isinstance(data, dict):
            raise ChainError("getaccount: the response is not an object")
        return data

    async def _reference_block(self, timeout: float) -> dict:
        """Prefer a solidified block. Infura has no /walletsolidity; fall back to the tip."""
        block = None
        # Infura /walletsolidity returns a JSON-RPC error and no blockID.
        if "infura.io" not in self._transport.current_url:
            try:
                block = await self._transport.post_json("/walletsolidity/getnowblock", {}, timeout=timeout)
            except ChainError:
                block = None
        if not isinstance(block, dict) or not block.get("blockID"):
            block = await self._transport.post_json("/wallet/getnowblock", {}, timeout=timeout)
        if not isinstance(block, dict):
            raise ChainError("the node did not send a block")
        return block


def _block_parts(block: dict) -> tuple[bytes, bytes, int]:
    header = (block.get("block_header") or {}).get("raw_data") or {}
    timestamp = int(header.get("timestamp") or 0)
    block_id = block.get("blockID") or ""
    if timestamp <= 0 or not block_id:
        raise ChainError("the node did not send a block reference")
    try:
        ref_bytes, ref_hash = block_reference(block_id)
    except EncodingError as err:
        raise ChainError(f"broken blockID: {err}") from err
    return ref_bytes, ref_hash, timestamp


def _reverted(answer: dict) -> bool:
    """True if transaction.ret is FAILED. The node still reports result=true."""
    transaction = answer.get("transaction")
    outcomes = transaction.get("ret") if isinstance(transaction, dict) else None
    if not isinstance(outcomes, list):
        return False
    return any(isinstance(item, dict) and item.get("ret") == "FAILED" for item in outcomes)


def _tron_address(text: str) -> bool:
    return _TRON_ADDRESSES.is_valid(text)


def _abi_address(address: str) -> str:
    """20 bytes without the 0x41 prefix, as token ABI expects."""
    return "0x" + address_bytes(address)[1:].hex()


def _node_text(answer: dict) -> str:
    code = str(answer.get("code") or "")
    message = answer.get("message") or ""
    if isinstance(message, str):
        try:
            text = bytes.fromhex(message).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            text = message
    else:
        text = str(message)
    parts = [part for part in (code, text) if part]
    return ": ".join(parts) or "a refusal with no text"
