# pychainlib

Mnemonic phrases, HD keys, addresses, and offline transaction signing for Ethereum, BSC, Bitcoin (mainnet and testnet), TRON, Solana, and Monero.

**Requirements:** Python 3.11, 3.12, or 3.13. Python 3.14 is not supported yet: `coincurve` has no ready-made build for it.

## Full documentation and more examples: [pychainlib wiki](https://github.com/pychainwallet/pychainlib/wiki).

## Install from PyPI

```bash
pip install pychainlib
```

## Install from GitHub

Download the wheel from [GitHub Releases](https://github.com/pychainwallet/pychainlib/releases), then install that file:

```bash
pip install pychainlib-0.0.1-py3-none-any.whl
```

## Examples

The snippets below use the public BIP-39 test phrase. Do not send real funds from it.

### Ethereum (ETH)

```python
import asyncio

from pychainlib import CryptoCore, InsufficientFundsError, RpcError
from pychainlib.chain import ETHEREUM, EvmClient

PHRASE = (
    "abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon abandon abandon about"
)


async def main() -> None:
    core = CryptoCore.from_mnemonic(PHRASE)

    sender = core.account("eth", 0)
    receiver = core.account("eth", 1)

    wei = 10**15  # 0.001 ETH
    print("from:", sender.address)
    print("to:", receiver.address)
    print("amount: 0.001 ETH =", wei, "wei")

    async with EvmClient(ETHEREUM) as client:
        await client.check_chain()
        print("sender balance:", await client.get_balance(sender.address), "wei")
        try:
            signed, receipt = await client.send_native(sender, receiver.address, wei)
            print("hash:", signed.hash_hex)
            print("receipt:", receipt)
        except (InsufficientFundsError, RpcError) as err:
            print("transfer not sent:", type(err).__name__ + ":", err)


asyncio.run(main())
```

### Monero (XMR)

```python
import asyncio

from pychainlib import InsufficientFundsError, MoneroCore
from pychainlib.chain import MONERO, MoneroClient

PHRASE = (
    "abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon abandon abandon about"
)
AMOUNT = 400_000_000  # 0.0004 XMR


async def main() -> None:
    wallet = MoneroCore.from_mnemonic(PHRASE)

    dest = wallet.subaddress(1, 1)
    print("from: account 0", wallet.account(0).address)
    print("to: subaddress (1, 1)", dest.address)
    print("amount: 0.0004 XMR =", AMOUNT)

    # Pass a previous MoneroScan snapshot as scan=... so the client
    # does not rescan the chain from the restore height. See the wiki.
    async with MoneroClient(wallet, MONERO) as client:
        height = int((await client.check_chain())["height"])
        await client.refresh(restore_height=height - 30)
        print("account 0 unlocked:", await client.get_balance(wallet.account(0).address))
        try:
            signed, confirmation = await client.send(dest.address, AMOUNT, account=0)
            print("tx:", signed.tx_hash)
            print("fee:", signed.fee)
            print("change:", signed.change)
            print("confirmation:", confirmation)
        except InsufficientFundsError as err:
            print("transfer not sent:", type(err).__name__ + ":", err)


asyncio.run(main())
```

## Support the project

If pychainlib is useful to you, you can support development with a donation:

| Network | Address |
| --- | --- |
| BTC | `bc1q8fwudalqs0fta434ukemwytkq3r7seskfxzh0e` |
| ETH | `0x26e655CA3B88d313aF3e2b1819F7d69443D4a917` |
| TRX or USDT | `TMghhAPd3CBrd5o2UaDLgHxxN8fWfosfuf` |
| XMR | `8AjoTA6RLHs2Lr8DoPLHxTRXhz4mF4AT54EDPEDDYLEPAb2s56kP5nWXhTAPUF9oMUMj3JVKuBeNERx38rqxnp2MMGHQ1bT` |

## License

MIT. See [LICENSE](LICENSE).
