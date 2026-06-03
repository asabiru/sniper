import asyncio
import gc
import io
import random
import socket
import ssl
import time

import aiohttp
import orjson
import qrcode
from aiogram.types import BufferedInputFile, InlineKeyboardMarkup, InlineKeyboardButton
from loguru import logger

import config
from database import db

# --- Ultra-fast SSL context ---
ssl_ctx = ssl.create_default_context()
try:
    ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
except (AttributeError, ValueError):
    pass
try:
    ssl_ctx.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20")
except ssl.SSLError:
    pass

TARGET_ORIGIN = f"https://{config.TARGET_HOST}"
PAYMENT_DETAIL_URL = f"{TARGET_ORIGIN}/internal/v1/p2c/payments"
ACCOUNTS_URL = f"{TARGET_ORIGIN}/internal/v1/p2c/accounts"
WARMUP_URL = f"{TARGET_ORIGIN}/internal/v1/p2c/payments?size=1"

# Pre-resolved DNS cache
_dns_cache: dict[str, str] = {}
_all_ips: list[str] = []


async def _resolve_host(host: str) -> str:
    if host in _dns_cache:
        return _dns_cache[host]
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(
        host, 443, family=socket.AF_INET, type=socket.SOCK_STREAM
    )
    seen: set[str] = set()
    for info in infos:
        ip = info[4][0]
        if ip not in seen:
            seen.add(ip)
            _all_ips.append(ip)
            logger.info(f"DNS pre-resolved {host} -> {ip}")
    if seen:
        fastest = _all_ips[0]
        _dns_cache[host] = fastest
        return fastest
    return host

# ---------------------------------------------------------------------------
# Per-user snipe gating state (shared across all tokens of one user).
# ---------------------------------------------------------------------------
_user_state: dict[int, dict] = {}


def _get_user_state(user_id: int) -> dict:
    state = _user_state.get(user_id)
    if state is None:
        state = {
            "racing_orders": {},
            "held_orders": set(),
            "last_take": 0.0,
            "payment_to_order": {},
        }
        _user_state[user_id] = state
    return state


def _try_reserve_snipe_slot(user_id: int, order_id: str) -> tuple[bool, str]:
    state = _get_user_state(user_id)
    racing_orders = state["racing_orders"]
    held_orders = state["held_orders"]
    if order_id in held_orders:
        return False, "already taken"
    if order_id in racing_orders:
        racing_orders[order_id] += 1
        return True, ""
    now = time.monotonic()
    cooldown_remaining = config.SNIPE_COOLDOWN_SEC - (now - state["last_take"])
    if cooldown_remaining > 0:
        return False, f"cooldown {cooldown_remaining:.1f}s"
    active_orders = len(held_orders) + len(racing_orders)
    if active_orders >= config.MAX_UNPAID_ORDERS_PER_USER:
        return False, f"already {active_orders} unpaid"
    racing_orders[order_id] = 1
    return True, ""


def _release_snipe_slot(user_id: int, order_id: str) -> None:
    racing_orders = _get_user_state(user_id)["racing_orders"]
    count = racing_orders.get(order_id, 0)
    if count <= 1:
        racing_orders.pop(order_id, None)
    else:
        racing_orders[order_id] = count - 1


def _mark_take_success(user_id: int, order_id: str, payment_id) -> None:
    state = _get_user_state(user_id)
    state["last_take"] = time.monotonic()
    state["racing_orders"].pop(order_id, None)
    state["held_orders"].add(order_id)
    if payment_id is not None:
        state["payment_to_order"][str(payment_id)] = order_id


def release_pending_payment(user_id: int, payment_id) -> None:
    state = _get_user_state(user_id)
    order_id = state["payment_to_order"].pop(str(payment_id), None)
    if order_id is not None:
        state["held_orders"].discard(order_id)
        state["racing_orders"].pop(order_id, None)


# ---------------------------------------------------------------------------
# TCP socket optimizations
# ---------------------------------------------------------------------------
_TCP_QUICKACK = 12


_SO_BUSY_POLL = 46


def _source_ip_bindable(ip: str | None) -> bool:
    """Return True if ``ip`` can be used as a local bind address.

    A source IP listed in SOURCE_IPS only helps if it is actually assigned
    to a local interface. A floating IP from the wrong region (or one that
    was never attached) is not bindable — binding raises EADDRNOTAVAIL.
    Connections that try to bind to such an IP fail, silently wasting raw-SSL
    pool slots, so we filter them out up front.
    """
    if not ip:
        return False
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind((ip, 0))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def _apply_fast_sockopts(sock) -> None:
    if sock is None:
        return
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass
    try:
        sock.setsockopt(socket.IPPROTO_TCP, _TCP_QUICKACK, 1)
    except OSError:
        pass
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    except OSError:
        pass
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_PRIORITY, 6)
    except OSError:
        pass
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, 0x10)
    except OSError:
        pass
    try:
        sock.setsockopt(socket.SOL_SOCKET, _SO_BUSY_POLL, 50)
    except OSError:
        pass


class _TurboTaker:
    """Pre-opened SSL connections for raw HTTP TAKE requests.

    Bypasses aiohttp entirely — sends pre-composed HTTP request as a
    single write() call on an already-open SSL socket.  Saves ~0.3-1ms
    of library overhead per request.
    """

    def __init__(self, token: str, req_id: str, n_conns: int = 3,
                 proxy: str | None = None):
        self._token = token
        self._req_id = req_id
        self._n = n_conns
        self._proxy = proxy
        self._conns: list[tuple[asyncio.StreamReader, asyncio.StreamWriter]] = []
        self._reconnect_task: asyncio.Task | None = None
        self._reconnect_lock = asyncio.Lock()
        self._fire_lock = asyncio.Lock()
        self._last_reconnect_done: float = time.monotonic()
        self._reconnect_cooldown_sec: float = float(
            getattr(config, "TURBO_RECONNECT_COOLDOWN", 60.0)
        )
        self._body = orjson.dumps({"payment_method_id": req_id})
        self._host = config.TARGET_HOST
        ua = random.choice(config.USER_AGENTS)
        # Pre-encode as two byte slices around the order_id.
        # On fire: prefix + oid.encode() + suffix — no f-string, no format().
        self._req_prefix = b"POST /internal/v1/p2c/payments/take/"
        self._req_suffix = (
            f" HTTP/1.1\r\n"
            f"Host: {config.TARGET_HOST}\r\n"
            f"Cookie: access_token={token}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {len(self._body)}\r\n"
            f"Connection: keep-alive\r\n"
            f"Origin: https://{config.TARGET_HOST}\r\n"
            f"User-Agent: {ua}\r\n"
            f"Accept: application/json\r\n"
            f"\r\n"
        ).encode() + self._body

    async def _open_proxy_tunnel(self, ip: str) -> tuple:
        """Open a connection through HTTP CONNECT proxy, then upgrade to SSL."""
        from urllib.parse import urlparse
        import base64
        parsed = urlparse(self._proxy)
        proxy_host = parsed.hostname
        proxy_port = parsed.port or 3128
        proxy_user = parsed.username
        proxy_pass = parsed.password
        reader, writer = await asyncio.open_connection(proxy_host, proxy_port)
        connect_line = f"CONNECT {ip}:443 HTTP/1.1\r\nHost: {ip}:443\r\n"
        if proxy_user and proxy_pass:
            cred = base64.b64encode(f"{proxy_user}:{proxy_pass}".encode()).decode()
            connect_line += f"Proxy-Authorization: Basic {cred}\r\n"
        connect_line += "\r\n"
        writer.write(connect_line.encode())
        await writer.drain()
        resp = await asyncio.wait_for(reader.readline(), timeout=5)
        if b"200" not in resp:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            raise ConnectionError(f"Proxy CONNECT failed: {resp.decode().strip()}")
        while True:
            line = await asyncio.wait_for(reader.readline(), timeout=5)
            if line == b"\r\n" or line == b"\n" or not line:
                break
        loop = asyncio.get_event_loop()
        new_transport = await loop.start_tls(
            writer.transport,
            asyncio.StreamReaderProtocol(reader, loop=loop),
            ssl_ctx,
            server_side=False,
            server_hostname=self._host,
        )
        new_writer = asyncio.StreamWriter(
            new_transport,
            asyncio.StreamReaderProtocol(reader, loop=loop),
            reader,
            loop,
        )
        return reader, new_writer

    async def open(self):
        ips = _all_ips if _all_ips else [self._host]
        configured = [a.strip() for a in getattr(config, "SOURCE_IPS", []) if a.strip()]
        # Proxy tunnels egress through the proxy, so local bind is irrelevant.
        if self._proxy:
            local_addrs = [None]
        else:
            local_addrs = [ip for ip in configured if _source_ip_bindable(ip)]
            dropped = [ip for ip in configured if ip not in local_addrs]
            if dropped:
                logger.warning(
                    f"TurboTaker: source IP(s) not bindable on this host, "
                    f"skipping (check floating-IP assignment): {dropped}"
                )
            if not local_addrs:
                # No usable source IPs — fall back to the default route so the
                # pool still opens at full size instead of half-failing.
                local_addrs = [None]
        for i in range(self._n):
            ip = ips[i % len(ips)]
            local = local_addrs[i % len(local_addrs)]
            try:
                if self._proxy:
                    reader, writer = await self._open_proxy_tunnel(ip)
                else:
                    kw = dict(ssl=ssl_ctx, server_hostname=self._host)
                    if local:
                        kw["local_addr"] = (local, 0)
                    reader, writer = await asyncio.open_connection(
                        ip, 443, **kw,
                    )
                sock = writer.get_extra_info("socket")
                if sock:
                    _apply_fast_sockopts(sock)
                self._conns.append((reader, writer))
                src = f"src={local}" if local else ""
                via = f"via proxy {self._proxy}" if self._proxy else f"to {ip}"
                logger.info(f"TurboTaker: raw SSL conn #{i+1} {via} {src} open")
            except Exception as e:
                logger.warning(f"TurboTaker: conn #{i+1} to {ip} failed: {e}")

    @staticmethod
    async def _read_chunked_body(reader: asyncio.StreamReader) -> bytes:
        chunks: list[bytes] = []
        while True:
            line = await asyncio.wait_for(
                reader.readline(), timeout=config.TURBO_READ_TIMEOUT,
            )
            size_text = line.split(b";", 1)[0].strip()
            if not size_text:
                return b"".join(chunks)
            size = int(size_text, 16)
            if size == 0:
                await reader.readline()
                return b"".join(chunks)
            chunks.append(
                await asyncio.wait_for(
                    reader.readexactly(size), timeout=config.TURBO_READ_TIMEOUT,
                )
            )
            await reader.readexactly(2)

    async def fire(self, order_id: str, t_recv: float) -> tuple[int, float, str]:
        """Fire TAKE on ALL pre-opened connections simultaneously.

        Connections are reused between fires.  Before each shot, the
        reader buffer is cleared to discard any stale data left over
        from a previous response (chunked trailers, keep-alive probes).
        Broken connections are replaced lazily via schedule_reconnect.
        """
        if not self._conns:
            return 0, 0.0, ""
        if self._fire_lock.locked():
            return 0, 0.0, ""
        reconnect_task = self._reconnect_task
        if reconnect_task is not None and not reconnect_task.done():
            return 0, 0.0, ""

        async with self._fire_lock:
            return await self._fire_inner(order_id, t_recv)

    async def _fire_inner(self, order_id: str, t_recv: float) -> tuple[int, float, str]:
        conns = self._conns
        raw_req = self._req_prefix + order_id.encode("ascii") + self._req_suffix
        read_timeout = config.TURBO_READ_TIMEOUT

        async def _shot(idx: int) -> tuple[int, float, str, bool]:
            try:
                reader, writer = conns[idx]
                # Drain stale bytes left from previous response
                if reader._buffer:  # noqa: SLF001
                    reader._buffer.clear()
                if reader.at_eof():
                    return 0, 0.0, "", True
                t0 = time.perf_counter()
                writer.write(raw_req)
                header_bytes = await asyncio.wait_for(
                    reader.readuntil(b"\r\n\r\n"),
                    timeout=read_timeout,
                )
                t_headers = time.perf_counter()
                latency = (t_headers - t0) * 1000

                status = 0
                if len(header_bytes) >= 12 and header_bytes[:8] == b"HTTP/1.1":
                    try:
                        status = int(header_bytes[9:12])
                    except ValueError:
                        pass

                lc = header_bytes.lower()
                is_chunked = False
                te_pos = lc.find(b"transfer-encoding:")
                if te_pos != -1:
                    te_end = lc.find(b"\r\n", te_pos)
                    if te_end != -1 and b"chunked" in lc[te_pos:te_end]:
                        is_chunked = True

                content_length = -1
                if not is_chunked:
                    cl_pos = lc.find(b"content-length:")
                    if cl_pos != -1:
                        cl_end = lc.find(b"\r\n", cl_pos)
                        if cl_end != -1:
                            try:
                                content_length = int(
                                    header_bytes[cl_pos + 15:cl_end]
                                )
                            except ValueError:
                                pass

                body_bytes = b""
                if is_chunked:
                    body_bytes = await self._read_chunked_body(reader)
                elif content_length > 0:
                    body_bytes = await asyncio.wait_for(
                        reader.readexactly(content_length),
                        timeout=read_timeout,
                    )

                body = body_bytes.decode("utf-8", errors="replace")
                return status, latency, body, False
            except Exception as e:
                logger.warning(f"TurboTaker shot #{idx} error: {e}")
                return 0, 0.0, "", True

        n_conns = len(conns)
        tasks = [asyncio.create_task(_shot(i)) for i in range(n_conns)]
        pending = set(tasks)
        best_failure: tuple[int, float, str] | None = None
        first_done_at: float | None = None
        grace = max(config.TURBO_SUCCESS_GRACE_MS, 0.0) / 1000.0
        try:
            while pending:
                timeout = None
                if first_done_at is not None:
                    timeout = max(first_done_at + grace - time.perf_counter(), 0.0)
                    if timeout <= 0:
                        break
                done, pending = await asyncio.wait(
                    pending,
                    timeout=timeout,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                if not done:
                    break
                if first_done_at is None:
                    first_done_at = time.perf_counter()
                for task in done:
                    try:
                        status, latency, body, broken = task.result()
                    except Exception:
                        continue
                    if status == 200:
                        for p in pending:
                            p.cancel()
                        return status, latency, body
                    if status > 0 and (
                        best_failure is None or latency < best_failure[1]
                    ):
                        best_failure = (status, latency, body)
        finally:
            for p in pending:
                if not p.done():
                    p.cancel()
            # Wait for ALL tasks to finish (prevents race condition on
            # reader.readuntil across successive fire() calls)
            for t in tasks:
                if not t.done():
                    try:
                        await asyncio.wait_for(t, timeout=1.0)
                    except (asyncio.TimeoutError, asyncio.CancelledError, Exception):
                        pass
            # Replace broken connections
            broken_count = 0
            alive: list[tuple[asyncio.StreamReader, asyncio.StreamWriter]] = []
            for r, w in conns:
                if r.at_eof():
                    broken_count += 1
                    try:
                        w.close()
                    except Exception:
                        pass
                else:
                    alive.append((r, w))
            self._conns = alive
            if broken_count > 0:
                self.schedule_reconnect(force=True)
        if best_failure is not None:
            return best_failure
        return 0, 0.0, ""

    async def check_alive(self) -> int:
        """Check which connections are still alive; drop dead ones.

        Returns count of alive connections. If any died, triggers reconnect.
        """
        alive: list[tuple[asyncio.StreamReader, asyncio.StreamWriter]] = []
        dead = 0
        for reader, writer in self._conns:
            try:
                sock = writer.get_extra_info("socket")
                if sock is None or reader.at_eof():
                    dead += 1
                    try:
                        writer.close()
                    except Exception:
                        pass
                    continue
                alive.append((reader, writer))
            except Exception:
                dead += 1
        self._conns = alive
        if dead > 0:
            logger.info(
                f"TurboTaker keepalive: {dead} dead, "
                f"{len(alive)} alive — reconnecting"
            )
            self.schedule_reconnect(force=True)
        return len(alive)

    async def ping(self):
        """Send a lightweight GET on each TURBO conn to prevent idle timeout."""
        if not self._conns:
            return
        ping_req = (
            b"GET /internal/v1/p2c/payments?size=1 HTTP/1.1\r\n"
            b"Host: " + self._host.encode() + b"\r\n"
            b"Cookie: access_token=" + self._token.encode() + b"\r\n"
            b"Connection: keep-alive\r\n"
            b"\r\n"
        )
        alive = []
        for i, (reader, writer) in enumerate(self._conns):
            try:
                if reader.at_eof():
                    try:
                        writer.close()
                    except Exception:
                        pass
                    continue
                if reader._buffer:
                    reader._buffer.clear()
                writer.write(ping_req)
                hdr = await asyncio.wait_for(
                    reader.readuntil(b"\r\n\r\n"), timeout=3.0
                )
                # drain body
                lc = hdr.lower()
                cl_pos = lc.find(b"content-length:")
                if cl_pos != -1:
                    cl_end = lc.find(b"\r\n", cl_pos)
                    try:
                        cl = int(hdr[cl_pos+15:cl_end])
                        if cl > 0:
                            await asyncio.wait_for(reader.readexactly(cl), timeout=3.0)
                    except (ValueError, asyncio.TimeoutError):
                        pass
                elif b"chunked" in lc:
                    await asyncio.wait_for(self._read_chunked_body(reader), timeout=3.0)
                alive.append((reader, writer))
            except Exception:
                try:
                    writer.close()
                except Exception:
                    pass
        self._conns = alive
        if len(alive) < self._n:
            self.schedule_reconnect(force=True)


    async def close(self):
        for _, writer in self._conns:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
        self._conns.clear()

    async def reconnect(self):
        """Replace only dead/missing connections, keeping alive ones warm."""
        async with self._reconnect_lock:
            # Drop dead connections
            alive: list[tuple[asyncio.StreamReader, asyncio.StreamWriter]] = []
            for reader, writer in self._conns:
                try:
                    sock = writer.get_extra_info("socket")
                    if sock is not None and not reader.at_eof():
                        alive.append((reader, writer))
                        continue
                except Exception:
                    pass
                try:
                    writer.close()
                except Exception:
                    pass
            self._conns = alive
            # Open missing connections
            need = self._n - len(alive)
            if need <= 0:
                self._last_reconnect_done = time.monotonic()
                return
            ips = _all_ips if _all_ips else [self._host]
            local_addrs = getattr(config, "SOURCE_IPS", [])
            if not local_addrs:
                local_addrs = [None]
            else:
                local_addrs = [a.strip() for a in local_addrs if a.strip()] or [None]
            offset = len(alive)
            for i in range(need):
                ip = ips[(offset + i) % len(ips)]
                local = local_addrs[(offset + i) % len(local_addrs)]
                try:
                    if self._proxy:
                        reader, writer = await self._open_proxy_tunnel(ip)
                    else:
                        kw = dict(ssl=ssl_ctx, server_hostname=self._host)
                        if local:
                            kw["local_addr"] = (local, 0)
                        reader, writer = await asyncio.open_connection(
                            ip, 443, **kw,
                        )
                    sock = writer.get_extra_info("socket")
                    if sock:
                        _apply_fast_sockopts(sock)
                    self._conns.append((reader, writer))
                    via = f"via proxy {self._proxy}" if self._proxy else f"to {ip}"
                    logger.info(
                        f"TurboTaker: reconnected #{offset+i+1} {via}"
                    )
                except Exception as e:
                    logger.warning(
                        f"TurboTaker: reconnect #{offset+i+1} to {ip} failed: {e}"
                    )
            self._last_reconnect_done = time.monotonic()

    def schedule_reconnect(self, force: bool = False) -> None:
        """Schedule a refresh of the raw-SSL pool.

        Throttled by cooldown so calling after every snipe does NOT
        tear down the warm pool (which blocks 100-300ms).
        force=True bypasses throttle (used on broken sockets).
        """
        task = self._reconnect_task
        if task is not None and not task.done():
            return
        if not force:
            now = time.monotonic()
            if (now - self._last_reconnect_done) < self._reconnect_cooldown_sec:
                return
        self._reconnect_task = asyncio.create_task(self.reconnect())


class _FastTCPConnector(aiohttp.TCPConnector):
    """TCPConnector with TCP_NODELAY/TCP_QUICKACK on every socket.

    Compatible with aiohttp 3.9-3.11 (tuple return) and 3.13+ (ResponseHandler).
    """

    async def _create_connection(self, req, traces, timeout):
        result = await super()._create_connection(req, traces, timeout)
        try:
            if isinstance(result, tuple) and len(result) == 2:
                transport = result[0]
            else:
                transport = getattr(result, "transport", None)
            _apply_fast_sockopts(
                transport.get_extra_info("socket") if transport is not None else None
            )
        except Exception:
            pass
        return result


def _generate_qr(url: str) -> bytes:
    qr = qrcode.QRCode(version=1, box_size=8, border=2)
    qr.add_data(url)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


async def _generate_qr_async(url: str) -> bytes:
    """QR rendering takes ~5 ms (PIL.Image.save -> PNG). Off-load to the
    default thread pool so the event loop stays free for any racing TAKE.
    """
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, _generate_qr, url)


# ---------------------------------------------------------------------------
# Per-token quarantine on 403 / MerchantPenalized / repeated 429.
# We do NOT stop the SniperBot — that loses WS warmup. Instead we skip TAKE
# fire while quarantined, keep WS open, and resume automatically.
# ---------------------------------------------------------------------------
_QUARANTINE_403_SEC = 3600.0            # 1h on hard 403
_QUARANTINE_PENALIZED_SEC = 8 * 3600.0  # 8h on MerchantPenalized
_QUARANTINE_429_BURST_SEC = 15.0        # 15s after a 429 burst
_QUARANTINE_429_BURST_COUNT = 5         # consecutive 429s that trigger it


def _format_api_error(status: int, text: str) -> str:
    try:
        data = orjson.loads(text)
    except Exception:
        data = None

    message = None
    if isinstance(data, dict):
        message = data.get("message") or data.get("error") or data.get("detail")
        nested = data.get("data")
        if not message and isinstance(nested, dict):
            message = (
                nested.get("message")
                or nested.get("error")
                or nested.get("detail")
            )

    return f"Ошибка ({status}): {message}" if message else f"Ошибка ({status})"


class SniperBot:
    __slots__ = (
        "user_id", "token_id", "token", "req_id", "proxy",
        "min", "max", "bot", "running", "session", "poll_session",
        "known_orders", "sniped_orders", "bank_id", "_taking",
        "payload_bytes", "ua", "_headers", "_ws_headers",
        "_take_timeout", "_take_url_prefix",
        "_concurrent", "_loop", "_active_snipes", "_turbo",
        "_quarantined_until", "_quarantine_reason", "_429_burst",
        "sbp_bank",
    )

    def __init__(
        self,
        user_id: int,
        token_id: int | None,
        token: str,
        req_id: str,
        proxy: str | None,
        min_amt: float,
        max_amt: float,
        bot_instance,
        sbp_bank=None,
    ):
        self.user_id = user_id
        self.token_id = token_id
        self.token = token
        self.req_id = req_id
        self.proxy = proxy or None
        self.min = min_amt
        self.max = max_amt
        self.bot = bot_instance
        self.sbp_bank = sbp_bank

        self.running = False
        self.session: aiohttp.ClientSession | None = None
        self.poll_session: aiohttp.ClientSession | None = None
        self.known_orders: set[str] = set()
        self.sniped_orders: set[str] = set()
        self.bank_id: str | None = None
        self._taking: set[str] = set()
        self._active_snipes: set = set()

        self.payload_bytes = orjson.dumps({"payment_method_id": self.req_id})
        self.ua = random.choice(config.USER_AGENTS)

        self._take_url_prefix = f"{config.DIRECT_API_TAKE_URL}/"
        self._concurrent = max(config.CONCURRENT_REQUESTS, 1)
        self._turbo: _TurboTaker | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._quarantined_until: float = 0.0
        self._quarantine_reason: str = ""
        self._429_burst: int = 0
        self._take_timeout = aiohttp.ClientTimeout(
            total=config.REQUEST_TIMEOUT,
            connect=0.5,
            sock_connect=0.3,
            sock_read=max(config.REQUEST_TIMEOUT - 1, 1),
        )
        self._headers = {
            "User-Agent": self.ua,
            "Cookie": f"access_token={self.token}",
            "Origin": TARGET_ORIGIN,
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        self._ws_headers = {
            "User-Agent": self.ua,
            "Cookie": f"access_token={self.token}",
            "Origin": TARGET_ORIGIN,
        }

    def set_limits(self, min_amt: float, max_amt: float):
        self.min = min_amt
        self.max = max_amt
        logger.info(f"User {self.user_id} limits updated: {self.min} - {self.max}")

    def _is_quarantined(self, now: float | None = None) -> bool:
        if not self._quarantined_until:
            return False
        if now is None:
            now = time.monotonic()
        if now < self._quarantined_until:
            return True
        # Quarantine expired — auto-resume.
        logger.success(
            f"User {self.user_id} token {self.token_id} quarantine lifted "
            f"({self._quarantine_reason})"
        )
        self._quarantined_until = 0.0
        self._quarantine_reason = ""
        self._429_burst = 0
        return False

    def _quarantine(self, seconds: float, reason: str, notify: bool = True) -> None:
        deadline = time.monotonic() + seconds
        # If we're already quarantined for longer, keep the longer one.
        if deadline <= self._quarantined_until:
            return
        self._quarantined_until = deadline
        self._quarantine_reason = reason
        logger.warning(
            f"User {self.user_id} token {self.token_id} QUARANTINED "
            f"{seconds:.0f}s — {reason}"
        )
        if notify:
            try:
                msg = (
                    f"⚠️ Токен временно отключён на "
                    f"{int(seconds // 60)} мин — {reason}.\n"
                    f"WS остаётся открытым, бот возобновит TAKE автоматически."
                )
                asyncio.create_task(self.send_notification(msg))
            except Exception:
                pass

    def _classify_take_failure(self, status: int, body: str) -> None:
        """Inspect a TAKE response and quarantine the token if we should
        stop trying for a while. Called from the snipe completion path.
        """
        if status == 403:
            self._quarantine(_QUARANTINE_403_SEC, "403 Forbidden")
            return
        if status == 429:
            self._429_burst += 1
            if self._429_burst >= _QUARANTINE_429_BURST_COUNT:
                self._quarantine(
                    _QUARANTINE_429_BURST_SEC,
                    f"{self._429_burst}x 429 burst",
                    notify=False,
                )
            return
        # Reset 429 counter on any non-429 response so it doesn't accumulate
        # across long sessions of mixed 400/200 traffic.
        self._429_burst = 0
        if status in (400, 409) and body:
            low = body.lower()
            if "merchantpenalized" in low or "merchant_penalized" in low:
                self._quarantine(_QUARANTINE_PENALIZED_SEC, "MerchantPenalized")

    async def send_notification(self, message: str):
        try:
            await self.bot.send_message(self.user_id, message, parse_mode="HTML")
        except Exception as e:
            logger.error(f"Failed to send TG message to {self.user_id}: {e}")

    async def _send_photo(self, photo_bytes: bytes, caption: str, reply_markup=None):
        try:
            photo = BufferedInputFile(photo_bytes, filename="qr.png")
            await self.bot.send_photo(
                self.user_id,
                photo=photo,
                caption=caption,
                parse_mode="HTML",
                reply_markup=reply_markup,
            )
        except Exception as e:
            logger.error(f"Failed to send photo to {self.user_id}: {e}")

    async def stop(self, reason: str | None = None, silent: bool = False):
        self.running = False
        if self._active_snipes:
            pending = list(self._active_snipes)
            logger.info(
                f"Draining {len(pending)} in-flight snipe(s) for {self.user_id}..."
            )
            try:
                await asyncio.wait_for(
                    asyncio.gather(*pending, return_exceptions=True),
                    timeout=5.0,
                )
            except asyncio.TimeoutError:
                logger.warning(
                    f"Drain timed out for {self.user_id}; in-flight snipes "
                    "may be cancelled."
                )
        if self.session and not self.session.closed:
            await self.session.close()
        if self.poll_session and not self.poll_session.closed:
            await self.poll_session.close()

        gc.enable()
        gc.collect()

        if self.token_id is not None:
            await db.set_token_running_status(self.token_id, False)
            await db.sync_user_running_status(self.user_id)
        else:
            await db.set_running_status(self.user_id, False)

        if reason:
            logger.warning(f"Sniper stopped for {self.user_id}: {reason}")
            if not silent:
                await self.send_notification(
                    f"<b>Снайпер остановлен!</b>\nПричина: {reason}"
                )

    @staticmethod
    def _parse_amount(order_data: dict) -> float:
        fiat = order_data.get("amount_fiat")
        if fiat:
            try:
                return float(fiat)
            except (ValueError, TypeError):
                pass
        amt = order_data.get("in_amount") or order_data.get("amount")
        try:
            return float(amt) if amt else 0.0
        except (ValueError, TypeError):
            return 0.0

    async def _fetch_bank_id(self):
        try:
            async with self.session.get(
                ACCOUNTS_URL, proxy=self.proxy, timeout=5
            ) as r:
                if r.status == 200:
                    data = await r.json()
                    accounts = data.get("data", [])
                    for acc in accounts:
                        if acc.get("id") == self.req_id:
                            self.bank_id = acc.get("bank")
                            logger.info(
                                f"Bank ID for {self.user_id}: {self.bank_id}"
                            )
                            return
                    if accounts:
                        self.bank_id = accounts[0].get("bank")
                        logger.info(
                            f"Bank ID (fallback) for {self.user_id}: {self.bank_id}"
                        )
        except Exception as e:
            logger.warning(f"Could not fetch bank ID: {e}")

    async def _fetch_payment_details(self, response_text: str) -> dict | None:
        try:
            resp_data = orjson.loads(response_text)
            payment_id = None
            if isinstance(resp_data, dict):
                payment_id = resp_data.get("id") or resp_data.get("data", {}).get("id")
            if not payment_id:
                return resp_data if isinstance(resp_data, dict) else None
            fallback = resp_data if isinstance(resp_data, dict) else None

            async with self.session.get(
                f"{PAYMENT_DETAIL_URL}/{payment_id}",
                proxy=self.proxy,
                timeout=5,
            ) as r:
                if r.status == 200:
                    detail = await r.json()
                    return detail.get("data", detail)
            return fallback
        except Exception as e:
            logger.debug(f"Could not fetch payment details: {e}")
        return None

    async def confirm_payment(self, payment_id: int | str) -> tuple[bool, str]:
        if not self.session or self.session.closed:
            return False, "Сессия закрыта"

        method = self.req_id
        if not method:
            return False, "Не найден ID реквизита"

        try:
            async with self.session.post(
                f"{PAYMENT_DETAIL_URL}/{payment_id}/complete",
                json={"method": method},
                proxy=self.proxy,
                timeout=5,
            ) as r:
                if 200 <= r.status < 300:
                    return True, "Подтверждено"
                text = await r.text()
                logger.warning(
                    f"Confirm failed {payment_id} with method {method}: "
                    f"{r.status} {text[:200]}"
                )
                return False, _format_api_error(r.status, text)
        except Exception as e:
            return False, str(e)

    async def _monitor_payments(self):
        logger.info(f"Started payment monitor for {self.user_id}")
        while self.running:
            try:
                if not self.session or self.session.closed:
                    break

                # Don't poll while quarantined — let the back-off run out.
                if self._is_quarantined():
                    await asyncio.sleep(config.POLL_INTERVAL)
                    continue

                poll_sess = self.poll_session or self.session
                async with poll_sess.get(
                    config.PAYMENTS_URL, proxy=self.proxy, timeout=10
                ) as resp:

                    if resp.status == 401:
                        await self.stop("Токен истёк (401). Обновите токен!")
                        return
                    if resp.status == 403:
                        self._quarantine(_QUARANTINE_403_SEC, "polling 403")
                        await asyncio.sleep(config.POLL_INTERVAL)
                        continue
                    if resp.status == 429:
                        # Conservative: short cooldown when polling hits 429.
                        self._quarantine(
                            _QUARANTINE_429_BURST_SEC, "polling 429",
                            notify=False,
                        )
                        await asyncio.sleep(config.POLL_INTERVAL)
                        continue
                    if resp.status == 200:
                        raw = await resp.read()
                        t_poll_recv = time.perf_counter()
                        data = orjson.loads(raw)
                        orders = data.get("data", [])

                        for order in orders:
                            oid = str(order.get("id"))
                            status = order.get("status")
                            status_key = f"{oid}_{status}"

                            if status_key in self.known_orders:
                                continue
                            self.known_orders.add(status_key)

                            if status == "pending":
                                amt = self._parse_amount(order)
                                if not (self.min <= amt <= self.max):
                                    continue
                                if oid in self._taking or oid in self.sniped_orders:
                                    continue
                                reserved, reason = _try_reserve_snipe_slot(
                                    self.user_id, oid
                                )
                                if not reserved:
                                    continue
                                self._taking.add(oid)
                                loop = self._loop or asyncio.get_running_loop()
                                task = loop.create_task(
                                    self._snipe(
                                        self._take_url_prefix + oid,
                                        oid,
                                        amt,
                                        t_poll_recv,
                                        t_poll_recv,
                                    )
                                )
                                self._active_snipes.add(task)
                                task.add_done_callback(self._active_snipes.discard)

            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.warning(f"Monitor error for {self.user_id}: {e}")

            await asyncio.sleep(config.POLL_INTERVAL)

    async def _fire_take(
        self,
        url: str,
        t_recv: float = 0.0,
        delay: float = 0.0,
    ) -> tuple[int, float, str, float, float, float]:
        try:
            if delay > 0:
                await asyncio.sleep(delay)
            t_pre_post = time.perf_counter()
            async with self.session.post(
                url,
                data=self.payload_bytes,
                proxy=self.proxy,
                timeout=self._take_timeout,
            ) as response:
                t_post_done = time.perf_counter()
                latency = (t_post_done - t_pre_post) * 1000
                status = response.status
                try:
                    raw = await response.read()
                    t_body_done = time.perf_counter()
                    return (
                        status,
                        latency,
                        raw.decode("utf-8", errors="replace"),
                        t_pre_post,
                        t_post_done,
                        t_body_done,
                    )
                except Exception:
                    t_body_done = time.perf_counter()
                    return status, latency, "", t_pre_post, t_post_done, t_body_done
        except Exception:
            now = time.perf_counter()
            return 0, 0.0, "", now, now, now

    async def _send_success_notification(
        self, order_id: str, amount: float, latency: float,
        body: str, tag: str = "",
    ):
        """Off-hot-path: fetch payment details, build caption, send TG.

        Runs as a fire-and-forget task so it never blocks the next snipe.
        """
        try:
            details = await self._fetch_payment_details(body)
            payment_id = sbp_url = None
            brand = ""
            fiat_amt = f"{amount:.2f}"
            if details:
                payment_id = details.get("id")
                sbp_url = details.get("url")
                brand = details.get("brand_name", "")
                fiat_amt = details.get("in_amount") or fiat_amt
            if payment_id:
                _mark_take_success(self.user_id, str(order_id), payment_id)
            label = f" ({tag})" if tag else ""
            caption = (
                f"<b>Платёж перехвачен!{label}</b>\n\n"
                f"Сумма: {fiat_amt} RUB\n"
                f"Скорость: {latency:.2f}мс\n"
            )
            if brand:
                caption += f"Получатель: {brand}\n"
            if sbp_url:
                caption += f'\n<a href="{sbp_url}">Открыть СБП</a>\n'
            keyboard = None
            if payment_id:
                caption += f"\nID: <code>{payment_id}</code>"
                confirm_data = (
                    f"confirm:{self.token_id}:{payment_id}"
                    if self.token_id is not None
                    else f"confirm:{payment_id}"
                )
                cancel_data = (
                    f"cancel:{self.token_id}:{payment_id}"
                    if self.token_id is not None
                    else f"cancel:{payment_id}"
                )
                keyboard = InlineKeyboardMarkup(inline_keyboard=[
                    [InlineKeyboardButton(
                        text="Я оплатил",
                        callback_data=confirm_data,
                    )],
                    [InlineKeyboardButton(
                        text="Отменить",
                        callback_data=cancel_data,
                    )],
                ])
            if sbp_url:
                qr_bytes = await _generate_qr_async(sbp_url)
                await self._send_photo(qr_bytes, caption, keyboard)
            elif keyboard:
                await self.bot.send_message(
                    self.user_id,
                    caption,
                    parse_mode="HTML",
                    reply_markup=keyboard,
                )
            else:
                await self.send_notification(caption)
        except Exception as e:
            logger.error(f"Success notification failed: {e}")

    async def _handle_turbo_success(
        self, order_id: str, amount: float, latency: float,
        turbo_own: float, body: str, turbo: _TurboTaker,
    ):
        self.sniped_orders.add(str(order_id))
        _mark_take_success(self.user_id, str(order_id), None)
        logger.success(
            f"User {self.user_id} token {self.token_id} TURBO-TOOK: "
            f"{amount} RUB | wire={latency:.2f}ms own={turbo_own:.2f}ms"
        )
        # DB + TG notification off the hot path
        loop = self._loop or asyncio.get_running_loop()
        loop.create_task(db.log_order(
            order_id, self.user_id, amount, "sniped", self.token_id,
        ))
        loop.create_task(self._send_success_notification(
            order_id, amount, latency, body, tag="TURBO",
        ))

    async def _snipe(
        self,
        url: str,
        order_id: str,
        amount: float,
        t_recv: float = 0.0,
        t_parsed: float = 0.0,
    ):
        t_snipe_start = time.perf_counter()
        loop = self._loop or asyncio.get_running_loop()

        # Bail out early if this token is in cooldown after a hard ban
        # response. We still drop the reserved slot so other tokens of the
        # same user can race the order.
        if self._is_quarantined(t_snipe_start):
            self._taking.discard(order_id)
            _release_snipe_slot(self.user_id, str(order_id))
            return

        # --- Fire TURBO + aiohttp SIMULTANEOUSLY ---
        turbo = self._turbo
        turbo_task = None
        if turbo and turbo._conns:
            async def _turbo_wrapper():
                t0 = time.perf_counter()
                status, latency, body = await turbo.fire(order_id, t_recv)
                own = (t0 - t_recv) * 1000 if t_recv else 0
                return ("turbo", status, latency, body, own, t0, time.perf_counter())
            turbo_task = loop.create_task(_turbo_wrapper())

        count = self._concurrent
        stagger = max(config.TAKE_STAGGER_MS, 0.0) / 1000.0
        first = loop.create_task(self._fire_take(url, t_recv, 0))
        aio_tasks = [first] + [
            loop.create_task(self._fire_take(url, t_recv, i * stagger))
            for i in range(1, count)
        ]
        tasks = aio_tasks[:]
        if turbo_task:
            tasks.append(turbo_task)
        t_tasks_scheduled = time.perf_counter()
        if t_recv:
            logger.info(
                f"TAKE: {order_id} | {amount:.2f} RUB | "
                f"parse={(t_parsed - t_recv) * 1000:.2f}ms "
                f"sched={(t_tasks_scheduled - t_parsed) * 1000:.2f}ms "
                f"pre_post={(t_tasks_scheduled - t_recv) * 1000:.2f}ms"
            )
        else:
            logger.info(f"TAKE: {order_id} | {amount:.2f} RUB")
        best_failure: tuple[int, float, str, float, float, float] | None = None
        took_slot_held = False

        try:
            for completed in asyncio.as_completed(tasks):
                try:
                    result = await completed
                except Exception:
                    continue

                # Handle turbo result (different shape)
                if isinstance(result, tuple) and len(result) == 7 and result[0] == "turbo":
                    _, t_status, t_latency, t_body, t_own, t0, t1 = result
                    if t_status == 200:
                        took_slot_held = True
                        for task in tasks:
                            if not task.done():
                                task.cancel()
                        await self._handle_turbo_success(
                            order_id, amount, t_latency, t_own, t_body, turbo,
                        )
                        self._taking.discard(order_id)
                        return
                    # Quarantine on hard-ban responses from TURBO socket too.
                    if t_status > 0:
                        self._classify_take_failure(t_status, t_body or "")
                    if t_status == 400:
                        logger.info(
                            f"TURBO miss {order_id} {amount}₽ "
                            f"wire={t_latency:.2f}ms own={t_own:.2f}ms"
                        )
                    elif t_status == 429:
                        logger.warning(f"TURBO 429 on {order_id}")
                    elif t_status == 0:
                        logger.warning(
                            f"TURBO skip {order_id} — conns dead or reconnecting"
                        )
                    # Don't reconnect on normal 400 — connections are fine
                    continue

                (
                    status,
                    latency,
                    response_text,
                    t_pre_post,
                    t_post_done,
                    t_body_done,
                ) = result

                if status == 200:
                    took_slot_held = True
                    self.sniped_orders.add(str(order_id))
                    _mark_take_success(self.user_id, str(order_id), None)
                    if t_recv:
                        e2e = (t_post_done - t_recv) * 1000
                        wire = (t_post_done - t_pre_post) * 1000
                        own = (t_pre_post - t_recv) * 1000
                        logger.success(
                            f"User {self.user_id} token {self.token_id} TOOK: "
                            f"{amount} RUB | wire={wire:.2f}ms "
                            f"own={own:.2f}ms e2e={e2e:.2f}ms"
                        )
                    else:
                        logger.success(
                            f"User {self.user_id} token {self.token_id} TOOK: "
                            f"{amount} RUB | {latency:.2f}ms"
                        )

                    for task in tasks:
                        if not task.done():
                            task.cancel()

                    # DB + TG notification off the hot path
                    loop.create_task(db.log_order(
                        order_id, self.user_id, amount,
                        "sniped", self.token_id,
                    ))
                    loop.create_task(self._send_success_notification(
                        order_id, amount, latency, response_text,
                    ))
                    return

                if status == 401:
                    for task in tasks:
                        if not task.done():
                            task.cancel()
                    await self.stop("Токен истёк во время перехвата!")
                    return

                if status != 0:
                    if best_failure is None or latency < best_failure[1]:
                        best_failure = (
                            status,
                            latency,
                            response_text,
                            t_pre_post,
                            t_post_done,
                            t_body_done,
                        )
        finally:
            self._taking.discard(order_id)
            for task in tasks:
                if not task.done():
                    task.cancel()
            if turbo_task is not None and turbo and not turbo_task.done():
                turbo.schedule_reconnect()
            if not took_slot_held:
                _release_snipe_slot(self.user_id, str(order_id))

        if best_failure is not None:
            (
                status,
                latency,
                response_text,
                t_pre_post,
                t_post_done,
                _t_body_done,
            ) = best_failure
            # Auto-quarantine on hard ban responses (403 / MerchantPenalized
            # / sustained 429s). Cheap, runs only on missed orders.
            self._classify_take_failure(status, response_text or "")
            res_str = response_text[:80] if response_text else "Empty"
            if t_recv:
                e2e = (t_post_done - t_recv) * 1000
                wire = (t_post_done - t_pre_post) * 1000
                own = (t_pre_post - t_recv) * 1000
                logger.warning(
                    f"User {self.user_id} MISSED: {amount} RUB | {status} | "
                    f"wire={wire:.2f}ms own={own:.2f}ms e2e={e2e:.2f}ms | "
                    f"{res_str}"
                )
            else:
                logger.warning(
                    f"User {self.user_id} MISSED: {amount} RUB | {status} | "
                    f"{latency:.2f}ms | {res_str}"
                )

    async def _process_ws_message(self, payload: str, ws, t_recv: float = 0.0):
        if not (payload.startswith("42") and '"op":"add"' in payload):
            if payload.startswith("0"):
                await ws.send_str("40")
            elif payload == "2":
                await ws.send_str("3")
            elif payload.startswith("40"):
                await ws.send_str('42["list:initialize"]')
            return

        if not t_recv:
            t_recv = time.perf_counter()
        try:
            idx = payload.index("[")
            data = orjson.loads(payload[idx:])
            if len(data) <= 1:
                return
            items = data[1]
            if self._is_quarantined(t_recv):
                return
            min_amt = self.min
            max_amt = self.max
            taking = self._taking
            sniped = self.sniped_orders
            url_prefix = self._take_url_prefix
            uid = self.user_id
            loop = self._loop or asyncio.get_running_loop()
            t_parsed = time.perf_counter()
            for item in items:
                if item.get("op") != "add":
                    continue
                d = item.get("data") or {}
                oid = d.get("id")
                if not oid:
                    continue
                oid_str = str(oid)
                if oid_str in taking or oid_str in sniped:
                    continue
                amt = self._parse_amount(d)
                if not (min_amt <= amt <= max_amt):
                    continue
                reserved, reason = _try_reserve_snipe_slot(uid, oid_str)
                if not reserved:
                    continue
                taking.add(oid_str)
                task = loop.create_task(
                    self._snipe(url_prefix + oid_str, oid_str, amt, t_recv, t_parsed)
                )
                self._active_snipes.add(task)
                task.add_done_callback(self._active_snipes.discard)
        except Exception as e:
            logger.error(f"Error parsing WS order: {e}")

    async def _warmup_connections(self):
        n = max(config.WARMUP_CONNECTIONS, 1)

        async def one() -> int | None:
            try:
                async with self.session.head(
                    WARMUP_URL, proxy=self.proxy, timeout=3,
                ) as r:
                    return r.status
            except Exception:
                try:
                    async with self.session.get(
                        WARMUP_URL, proxy=self.proxy, timeout=3,
                    ) as r:
                        await r.read()
                        return r.status
                except Exception:
                    return None

        results = await asyncio.gather(
            *[one() for _ in range(n)], return_exceptions=True
        )
        ok = sum(1 for r in results if isinstance(r, int))
        logger.info(
            f"Connection warmup for {self.user_id}: {ok}/{n} established"
        )

    async def _keep_alive_connections(self):
        while self.running:
            try:
                await asyncio.sleep(config.KEEPALIVE_INTERVAL)
                if (
                    not self.running
                    or not self.session
                    or self.session.closed
                ):
                    break
                async with self.session.head(
                    WARMUP_URL, proxy=self.proxy, timeout=3,
                ):
                    pass
                # Ping turbo SSL connections to keep them alive
                if self._turbo:
                    async with self._turbo._fire_lock:
                        await self._turbo.ping()
            except asyncio.CancelledError:
                break
            except Exception:
                pass

    async def _run_ws_loop(self, session: aiohttp.ClientSession, idx: int):
        """Single WebSocket connection (one of WS_CONNECTIONS_PER_TOKEN).

        Each WS uses a different User-Agent to avoid CryptoBot dropping
        duplicate clients.  Rotates every WS_ROTATE_SEC seconds to get
        a fresh position in CryptoBot's broadcast list.
        """
        ua = config.USER_AGENTS[idx % len(config.USER_AGENTS)]
        ws_headers = {
            "User-Agent": ua,
            "Cookie": f"access_token={self.token}",
            "Origin": TARGET_ORIGIN,
        }
        rotate = config.WS_ROTATE_SEC
        rotate_offset = (rotate / max(config.WS_CONNECTIONS_PER_TOKEN, 1)) * idx if rotate > 0 else 0
        if idx > 0:
            await asyncio.sleep(0.15 * idx)
        while self.running:
            try:
                async with session.ws_connect(
                    config.WS_URL,
                    headers=ws_headers,
                    heartbeat=config.WS_HEARTBEAT,
                    timeout=5,
                    compress=0,
                    max_msg_size=0,
                ) as ws:
                    logger.info(
                        f"WebSocket #{idx + 1} connected for {self.user_id}"
                    )
                    t_connected = time.monotonic()
                    async for msg in ws:
                        if not self.running:
                            break
                        if msg.type == aiohttp.WSMsgType.TEXT:
                            await self._process_ws_message(
                                msg.data,
                                ws,
                                time.perf_counter(),
                            )
                        elapsed = time.monotonic() - t_connected
                        if rotate > 0 and elapsed >= (rotate + rotate_offset):
                            rotate_offset = 0
                            break
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(
                    f"WebSocket #{idx + 1} died for {self.user_id}: {e}"
                )
                if self.running:
                    await asyncio.sleep(config.WS_RECONNECT_DELAY)

    async def start(self):
        self.running = True
        self._loop = asyncio.get_running_loop()
        gc.disable()

        await _resolve_host(config.TARGET_HOST)

        poll_conn = _FastTCPConnector(
            ssl=ssl_ctx,
            limit=0,
            limit_per_host=8,
            ttl_dns_cache=600,
            keepalive_timeout=300,
            family=socket.AF_INET,
            enable_cleanup_closed=True,
            force_close=False,
        )
        poll_timeout = aiohttp.ClientTimeout(
            total=10, connect=2, sock_connect=1, sock_read=8,
        )
        poll_session = aiohttp.ClientSession(
            headers=self._headers,
            connector=poll_conn,
            timeout=poll_timeout,
            skip_auto_headers={"Accept-Encoding"},
        )
        self.poll_session = poll_session

        conn = _FastTCPConnector(
            ssl=ssl_ctx,
            limit=0,
            limit_per_host=config.CONNECTION_POOL_SIZE,
            ttl_dns_cache=600,
            keepalive_timeout=300,
            family=socket.AF_INET,
            enable_cleanup_closed=True,
            force_close=False,
        )

        timeout = aiohttp.ClientTimeout(
            total=30, connect=1, sock_connect=0.5, sock_read=25,
        )

        session = aiohttp.ClientSession(
            headers=self._headers,
            connector=conn,
            timeout=timeout,
            json_serialize=lambda x: orjson.dumps(x).decode(),
            skip_auto_headers={"Accept-Encoding"},
            read_bufsize=2 ** 16,
        )
        self.session = session

        try:
            await self._fetch_bank_id()
            await self._warmup_connections()

            # --- Initialize TurboTaker raw SSL connections ---
            turbo = _TurboTaker(
                self.token,
                self.req_id,
                n_conns=max(config.TURBO_CONNECTIONS, 0),
                proxy=self.proxy,
            )
            await turbo.open()
            self._turbo = turbo

            try:
                gc.freeze()
            except Exception:
                pass

            monitor_task = asyncio.create_task(self._monitor_payments())
            keepalive_task = asyncio.create_task(self._keep_alive_connections())

            # WebSocket connects DIRECTLY (no proxy) for fastest
            # event delivery.  TAKE requests still go through proxy.
            ws_conn = _FastTCPConnector(
                ssl=ssl_ctx,
                limit=0,
                limit_per_host=8,
                ttl_dns_cache=600,
                keepalive_timeout=300,
                family=socket.AF_INET,
                enable_cleanup_closed=True,
                force_close=False,
            )
            ws_session = aiohttp.ClientSession(
                headers=self._ws_headers,
                connector=ws_conn,
                timeout=aiohttp.ClientTimeout(total=30),
                skip_auto_headers={"Accept-Encoding"},
            )

            n_ws = max(config.WS_CONNECTIONS_PER_TOKEN, 1)
            ws_tasks = [
                asyncio.create_task(
                    self._run_ws_loop(ws_session, i)
                )
                for i in range(n_ws)
            ]

            try:
                await asyncio.gather(*ws_tasks, return_exceptions=True)
            finally:
                monitor_task.cancel()
                keepalive_task.cancel()
                for t in ws_tasks:
                    if not t.done():
                        t.cancel()
                # Wait for background tasks to finish before closing sessions
                for t in (monitor_task, keepalive_task):
                    if not t.done():
                        try:
                            await asyncio.wait_for(t, timeout=5)
                        except (asyncio.TimeoutError, asyncio.CancelledError):
                            pass
                await ws_session.close()
        except Exception as e:
            logger.critical(f"Critical sniper error {self.user_id}: {e}")
        finally:
            if self._turbo:
                await self._turbo.close()
            if self.poll_session and not self.poll_session.closed:
                await self.poll_session.close()
            if self.session and not self.session.closed:
                await self.session.close()
            gc.enable()
