"""Chain RPC, explorer, and token settings. USDT is 6 decimals on Ethereum and 18 on BSC."""

from dataclasses import dataclass, field, replace

from ..exceptions import UnknownNetworkError
from ..networks.bitcoin import Bitcoin, BitcoinTestnet
from .indexers import BlockscoutIndexer, Indexer, RoutescanIndexer, TronGridIndexer, TronscanIndexer
from .remote_nodes import REMOTE_NODES

# Infura keys from the MetaMask extension. URLs below are built from these.
INFURA_ETH_KEY = "b6bf7d3508c941499b10025c0776eaf8"
INFURA_BTC_KEY = "5b98a22672004ef1bf40a80123c5c48d"
INFURA_TRON_KEY = "5b98a22672004ef1bf40a80123c5c48d"

INFURA_ETH_RPC = f"https://mainnet.infura.io/v3/{INFURA_ETH_KEY}"
INFURA_BTC_API = f"https://bitcoin-mainnet.infura.io/v3/{INFURA_BTC_KEY}/esplora"
INFURA_TRON_API = f"https://tron-mainnet.infura.io/v3/{INFURA_TRON_KEY}"


@dataclass(frozen=True, slots=True)
class Token:
    symbol: str
    address: str
    decimals: int


@dataclass(frozen=True, slots=True)
class EvmChain:
    """EVM chain. min_priority_fee is the tip floor in wei; BSC rejects tips below ~0.05 gwei."""

    name: str
    chain_id: int
    symbol: str
    rpc_urls: tuple[str, ...]
    explorer: str
    min_priority_fee: int
    tokens: tuple[Token, ...] = field(default=())
    decimals: int = 18
    # Address-history indexers, in ask order. Empty means none (BSC).
    history: tuple[Indexer, ...] = ()

    def token(self, symbol: str) -> Token:
        for token in self.tokens:
            if token.symbol.lower() == symbol.lower():
                return token
        raise UnknownNetworkError(f"{self.name} has no token {symbol!r} in the lookup table; pass the contract address")

    def tx_url(self, tx_hash: str) -> str:
        return f"{self.explorer}/tx/{tx_hash}"

    def with_rpc(self, *urls: str) -> "EvmChain":
        """Copy with these RPC URLs."""
        return replace(self, rpc_urls=tuple(urls))


@dataclass(frozen=True, slots=True)
class BitcoinChain:
    name: str
    network: type[Bitcoin]
    api_urls: tuple[str, ...]
    explorer: str

    def tx_url(self, txid: str) -> str:
        return f"{self.explorer}/tx/{txid}"

    def with_api(self, *urls: str) -> "BitcoinChain":
        return replace(self, api_urls=tuple(urls))


@dataclass(frozen=True, slots=True)
class TronChain:
    """TRON mainnet. Node for balance and send; history indexers for transfers."""

    name: str
    symbol: str
    api_urls: tuple[str, ...]
    explorer: str
    history: tuple[Indexer, ...] = ()
    tokens: tuple[Token, ...] = field(default=())
    decimals: int = 6
    # Short node reads. TRON often stalls on a contract read; the next node answers quickly.
    read_timeout: float = 15.0
    # TRON has no nonce. Rebuilding while a tx is still alive is a second payment.
    tx_lifetime_ms: int = 5 * 60 * 1000

    def token(self, symbol: str) -> Token:
        for token in self.tokens:
            if token.symbol.lower() == symbol.lower():
                return token
        raise UnknownNetworkError(f"{self.name} has no token {symbol!r} in the lookup table; pass the contract address")

    def tx_url(self, txid: str) -> str:
        return f"{self.explorer}/#/transaction/{txid}"

    def with_api(self, *urls: str) -> "TronChain":
        return replace(self, api_urls=tuple(urls))


GWEI = 10**9

ETHEREUM = EvmChain(
    name="ethereum",
    chain_id=1,
    symbol="ETH",
    rpc_urls=(
        INFURA_ETH_RPC,
        "https://ethereum-rpc.publicnode.com",
        "https://eth.drpc.org",
        "https://rpc.mevblocker.io",
    ),
    explorer="https://etherscan.io",
    min_priority_fee=GWEI // 100,                # 0.01 gwei
    # Name lookup. Decimals are a hint; the client reads them from the contract.
    tokens=(
        Token("USDT", "0xdAC17F958D2ee523a2206206994597C13D831ec7", 6),
        Token("USDC", "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", 6),
        Token("DAI", "0x6B175474E89094C44Da98b954EedeAC495271d0F", 18),
        Token("WBTC", "0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599", 8),
        Token("WETH", "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2", 18),
        Token("UNI", "0x1f9840a85d5aF5bf1D1762F925BDADdC4201F984", 18),
        Token("LINK", "0x514910771AF9Ca656af840dff83E8264EcF986CA", 18),
        Token("AAVE", "0x7Fc66500c84A76Ad7e9c93437bFc5Ac33E2DDaE9", 18),
        Token("BNB", "0xB8c77482e45F1F44dE1745F52C74426C631bDD52", 18),
    ),
    # Routescan first: Blockscout may return headers and then stall on the body.
    history=(
        RoutescanIndexer("https://api.routescan.io/v2/network/mainnet/evm/1/etherscan/api"),
        BlockscoutIndexer("https://eth.blockscout.com/api/v2"),
    ),
)

BSC = EvmChain(
    name="bsc",
    chain_id=56,
    symbol="BNB",
    rpc_urls=(
        "https://bsc-rpc.publicnode.com",
        "https://bsc-dataseed.bnbchain.org",
    ),
    explorer="https://bscscan.com",
    min_priority_fee=GWEI // 20,                 # 0.05 gwei BSC floor
    tokens=(
        Token("USDT", "0x55d398326f99059fF775485246999027B3197955", 18),
        Token("USDC", "0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d", 18),
    ),
)

BITCOIN = BitcoinChain(
    name="bitcoin",
    network=Bitcoin,
    api_urls=(
        INFURA_BTC_API,
        "https://mempool.space/api",
        "https://blockstream.info/api",
    ),
    explorer="https://mempool.space",
)

TRON = TronChain(
    name="tron",
    symbol="TRX",
    api_urls=(
        INFURA_TRON_API,
        "https://api.trongrid.io",
        "https://tron-rpc.publicnode.com",
    ),
    explorer="https://tronscan.org",
    # USDD is the current contract. USDC is kept for name lookup; Circle no longer issues it on TRON.
    tokens=(
        Token("USDT", "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", 6),
        Token("USDD", "TXDk8mbtRbXeYuMNS83CfKPaYYT8XWv9Hz", 18),
        Token("USDC", "TEkxiTehnzSmSe2XqrBj4w32RUN966rdz8", 6),
        Token("TUSD", "TUpMhErZL2fhh4sVNULAbNKLokS4GjC1F4", 18),
        Token("WTRX", "TNUC9Qb1rRpS5CbWLmNMxXBjyFoydXjWFR", 6),
        Token("JST", "TCFLL5dx5ZJdKnWuesXxi1VPwjLVmWZZy9", 18),
        Token("SUN", "TSSMHYeV2uE9qYH95DqyoCuNCzEL1NvU3S", 18),
        Token("BTT", "TAFjULxiVgT4qWk6UZwjqwZXTSaGaqnVp4", 18),
        Token("WIN", "TLa2f6VPqDgRE67v1736s7bJ8Ray5wYjU7", 6),
        Token("NFT", "TFczxzPhnThNSqr5by8tvxsdCFRRz6cPNq", 6),
    ),
    # Infura TronGrid, then public TronGrid, then Tronscan.
    history=(
        TronGridIndexer(f"{INFURA_TRON_API}/v1"),
        TronGridIndexer("https://api.trongrid.io/v1"),
        TronscanIndexer("https://apilist.tronscanapi.com"),
    ),
)

BITCOIN_TESTNET = BitcoinChain(
    name="bitcoin-testnet",
    network=BitcoinTestnet,
    api_urls=("https://mempool.space/testnet4/api",),
    explorer="https://mempool.space/testnet4",
)


@dataclass(frozen=True, slots=True)
class MoneroChain:
    """Monero mainnet. Nodes return blocks, not a balance by address."""

    name: str
    symbol: str
    daemon_urls: tuple[str, ...]
    explorer: str
    decimals: int = 12

    def tx_url(self, tx_hash: str) -> str:
        return f"{self.explorer}/tx/{tx_hash}"

    def with_daemon(self, *urls: str) -> "MoneroChain":
        """Copy with these daemon URLs."""
        return replace(self, daemon_urls=tuple(urls))


# Named HTTPS restricted mainnet nodes, no API token.
NAMED_DAEMON_URLS = (
    "https://xmr.nodely.dev:18089",
    "https://xmr-node.cakewallet.com:18081",
    "https://node.monerodevs.org:18089",
)
# GUI Simple-mode IP:port HTTP snapshot, fallback if the named nodes drop.
GUI_DAEMON_URLS = tuple(f"http://{item}" for item in REMOTE_NODES)

# Client shuffles, keeps one live node, failovers on drop.
MONERO = MoneroChain(
    name="monero",
    symbol="XMR",
    daemon_urls=NAMED_DAEMON_URLS + GUI_DAEMON_URLS,
    explorer="https://xmrchain.net",
)
