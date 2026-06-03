from dotenv import load_dotenv
import os

load_dotenv()

BOT_TOKEN = os.getenv("BOT_TOKEN")
TELEGRAM_PROXY_URL = os.getenv("TELEGRAM_PROXY_URL")

ADMIN_IDS = list(map(int, os.getenv("ADMIN_IDS", "").split(","))) if os.getenv("ADMIN_IDS") else []

CONCURRENT_REQUESTS = int(os.getenv("CONCURRENT_REQUESTS", "4"))
REQUEST_TIMEOUT = int(os.getenv("REQUEST_TIMEOUT", "3"))

# Anti-ban: max unpaid orders per user across all tokens
MAX_UNPAID_ORDERS_PER_USER = int(os.getenv("MAX_UNPAID_ORDERS_PER_USER", "3"))
# Cooldown (seconds) between consecutive successful takes per user
SNIPE_COOLDOWN_SEC = float(os.getenv("SNIPE_COOLDOWN_SEC", "0"))

# Parallel WebSocket connections per token (CryptoBot delivers events
# with jitter across separate TCP streams — multiple WS catch it faster)
WS_CONNECTIONS_PER_TOKEN = int(os.getenv("WS_CONNECTIONS_PER_TOKEN", "5"))

CONNECTION_POOL_SIZE = int(os.getenv("CONNECTION_POOL_SIZE", "64"))
WARMUP_CONNECTIONS = int(os.getenv("WARMUP_CONNECTIONS", "16"))
WS_HEARTBEAT = float(os.getenv("WS_HEARTBEAT", "10"))
WS_RECONNECT_DELAY = float(os.getenv("WS_RECONNECT_DELAY", "0.05"))
TAKE_STAGGER_MS = float(os.getenv("TAKE_STAGGER_MS", "0"))
POLL_INTERVAL = float(os.getenv("POLL_INTERVAL", "0.15"))
KEEPALIVE_INTERVAL = float(os.getenv("KEEPALIVE_INTERVAL", "5"))
WS_ROTATE_SEC = float(os.getenv("WS_ROTATE_SEC", "8"))
TURBO_CONNECTIONS = int(os.getenv("TURBO_CONNECTIONS", "10"))
TURBO_FIRE_PER_ORDER = int(os.getenv("TURBO_FIRE_PER_ORDER", "3"))
TURBO_READ_TIMEOUT = float(os.getenv("TURBO_READ_TIMEOUT", "0.8"))
TURBO_SUCCESS_GRACE_MS = float(os.getenv("TURBO_SUCCESS_GRACE_MS", "30"))
# How often to proactively rebuild raw-SSL sockets (sec).
TURBO_RECONNECT_COOLDOWN = float(os.getenv("TURBO_RECONNECT_COOLDOWN", "60"))

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
]

DEBUG_MODE = os.getenv("DEBUG_MODE", "false").lower() == "true"

# Cloudflare Worker proxy: if set, HTTP/WS requests route through the Worker
# so they originate from Cloudflare IPs instead of the bot server IP.
CF_WORKER_URL = os.getenv("CF_WORKER_URL", "").rstrip("/") or None
CF_PROXY_SECRET = os.getenv("CF_PROXY_SECRET", "") or None

# 2026-05: CryptoBot migrated the mini-app API from app.cr.bot to app.send.tg.
# Both resolve to the same Cloudflare backend, but auth cookies are domain
# scoped to .send.tg now — hitting cr.bot returns 401.
TARGET_HOST = os.getenv("TARGET_HOST", "app.send.tg")

_BASE = f"https://{TARGET_HOST}"

# When CF_WORKER_URL is set, HTTP and WS URLs point to the Worker
if CF_WORKER_URL:
    _CF_BASE = CF_WORKER_URL
    _CF_WS_BASE = CF_WORKER_URL.replace("https://", "wss://").replace("http://", "ws://")
else:
    _CF_BASE = _BASE
    _CF_WS_BASE = f"wss://{TARGET_HOST}"

WS_URL = f"wss://{TARGET_HOST}/internal/v1/p2c-socket/?EIO=4&transport=websocket"
API_TAKE_URL = f"{_BASE}/internal/v1/p2c/payments/take"
PAYMENTS_URL = f"{_CF_BASE}/internal/v1/p2c/payments?size=20"
ACCOUNTS_URL = f"{_CF_BASE}/internal/v1/p2c/accounts"

# Direct URLs (bypass Worker) — used by TurboTaker raw SSL connections
DIRECT_WS_URL = f"wss://{TARGET_HOST}/internal/v1/p2c-socket/?EIO=4&transport=websocket"
DIRECT_API_TAKE_URL = f"{_BASE}/internal/v1/p2c/payments/take"
DIRECT_ACCOUNTS_URL = f"{_BASE}/internal/v1/p2c/accounts"

POST_CATCH_COOLDOWN_SEC = float(os.getenv("POST_CATCH_COOLDOWN_SEC", "120"))

# Dual-source IPs for TURBO connections (different CF edge paths)
_source_ips_raw = os.getenv("SOURCE_IPS", "")
SOURCE_IPS = [s.strip() for s in _source_ips_raw.split(",") if s.strip()]
