#!/usr/bin/env python3
"""Latency probe for the P2C sniper.

Measures, for every (source IP x Cloudflare edge IP) pair, the latency of the
critical TAKE path components:

  * connect  - TCP handshake time (cold connection)
  * tls      - TLS handshake time (cold connection)
  * cold_rtt - first request-response on a fresh connection (TTFB)
  * warm_rtt - request-response on an already-open keep-alive connection (TTFB)

``warm_rtt`` is the number that matters for sniping: real TAKEs fire on
pre-warmed sockets, so the wire cost of a shot is one warm round-trip to the
chosen Cloudflare edge. Use this tool to decide which ``SOURCE_IPS`` to keep
and which server location wins, instead of guessing.

The probe replays the exact TLS context and socket options used by the live
``_TurboTaker`` so the numbers reflect production behaviour. It sends a benign
``GET /internal/v1/p2c/payments?size=1`` (the same request the keep-alive ping
uses). Without a token the endpoint answers 401, which still round-trips
through Cloudflare to the origin and measures true wire latency; pass --token
to get authenticated 200s.

Usage examples:
    python bench/latency_probe.py --samples 20 --warm-samples 30
    python bench/latency_probe.py --source-ips 1.2.3.4,5.6.7.8
    python bench/latency_probe.py --token "$ACCESS_TOKEN" --json results.json
"""
from __future__ import annotations

import argparse
import asyncio
import json
import socket
import ssl
import statistics
import sys
import time
from dataclasses import dataclass, field

try:
    import config  # type: ignore
    _DEFAULT_HOST = config.TARGET_HOST
    _DEFAULT_SOURCE_IPS = list(getattr(config, "SOURCE_IPS", []))
    _DEFAULT_PATH = "/internal/v1/p2c/payments?size=1"
except Exception:  # pragma: no cover - allow running outside the repo
    _DEFAULT_HOST = "app.send.tg"
    _DEFAULT_SOURCE_IPS = []
    _DEFAULT_PATH = "/internal/v1/p2c/payments?size=1"

# Socket-option constants (mirror sniper.py so probe behaves like production).
_TCP_QUICKACK = 12
_SO_BUSY_POLL = 46


def _build_ssl_ctx() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    except (AttributeError, ValueError):
        pass
    try:
        ctx.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20")
    except ssl.SSLError:
        pass
    return ctx


def _apply_fast_sockopts(sock: socket.socket | None) -> None:
    if sock is None:
        return
    for level, opt, val in (
        (socket.IPPROTO_TCP, socket.TCP_NODELAY, 1),
        (socket.IPPROTO_TCP, _TCP_QUICKACK, 1),
        (socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1),
        (socket.SOL_SOCKET, socket.SO_PRIORITY, 6),
        (socket.IPPROTO_IP, socket.IP_TOS, 0x10),
        (socket.SOL_SOCKET, _SO_BUSY_POLL, 50),
    ):
        try:
            sock.setsockopt(level, opt, val)
        except OSError:
            pass


@dataclass
class PairStats:
    src: str
    ip: str
    connect_ms: list[float] = field(default_factory=list)
    tls_ms: list[float] = field(default_factory=list)
    cold_rtt_ms: list[float] = field(default_factory=list)
    warm_rtt_ms: list[float] = field(default_factory=list)
    errors: int = 0
    last_status: int = 0

    def summary(self) -> dict[str, object]:
        def stat(values: list[float]) -> dict[str, float | None]:
            if not values:
                return {"min": None, "median": None, "p95": None, "n": 0}
            ordered = sorted(values)
            p95_idx = max(0, min(len(ordered) - 1, int(round(0.95 * (len(ordered) - 1)))))
            return {
                "min": round(ordered[0], 3),
                "median": round(statistics.median(ordered), 3),
                "p95": round(ordered[p95_idx], 3),
                "n": len(ordered),
            }

        return {
            "src": self.src,
            "ip": self.ip,
            "status": self.last_status,
            "errors": self.errors,
            "connect": stat(self.connect_ms),
            "tls": stat(self.tls_ms),
            "cold_rtt": stat(self.cold_rtt_ms),
            "warm_rtt": stat(self.warm_rtt_ms),
        }


def _build_request(host: str, path: str, token: str | None) -> bytes:
    lines = [
        f"GET {path} HTTP/1.1",
        f"Host: {host}",
    ]
    if token:
        lines.append(f"Cookie: access_token={token}")
    lines += [
        "User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
        "Accept: application/json",
        "Connection: keep-alive",
        "",
        "",
    ]
    return "\r\n".join(lines).encode()


async def _drain_response(reader: asyncio.StreamReader, timeout: float) -> int:
    """Read one HTTP response, return status code, leave socket clean."""
    header = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=timeout)
    status = 0
    if header[:5] == b"HTTP/" and len(header) >= 12:
        try:
            status = int(header[9:12])
        except ValueError:
            status = 0
    lc = header.lower()
    if b"transfer-encoding:" in lc and b"chunked" in lc:
        while True:
            size_line = await asyncio.wait_for(reader.readline(), timeout=timeout)
            size_txt = size_line.split(b";", 1)[0].strip()
            if not size_txt:
                break
            size = int(size_txt, 16)
            if size == 0:
                await asyncio.wait_for(reader.readline(), timeout=timeout)
                break
            await asyncio.wait_for(reader.readexactly(size + 2), timeout=timeout)
    else:
        cl = 0
        pos = lc.find(b"content-length:")
        if pos != -1:
            end = lc.find(b"\r\n", pos)
            try:
                cl = int(header[pos + 15:end])
            except ValueError:
                cl = 0
        if cl > 0:
            await asyncio.wait_for(reader.readexactly(cl), timeout=timeout)
    return status


async def _measure_pair(
    src: str | None,
    ip: str,
    host: str,
    request: bytes,
    ctx: ssl.SSLContext,
    samples: int,
    warm_samples: int,
    timeout: float,
) -> PairStats:
    stats = PairStats(src=src or "default", ip=ip)

    # --- cold samples ---
    # We separate TCP-connect from TLS-handshake by timing a plain TCP open
    # first, then a full TLS open. tls_ms is the TLS portion of the second
    # open (total_setup - tcp_connect). The TLS connection is then reused for
    # the first request to capture cold_rtt (first byte on a fresh socket).
    for _ in range(samples):
        # (1) plain TCP connect timing
        try:
            kw: dict[str, object] = {"ssl": False}
            if src:
                kw["local_addr"] = (src, 0)
            t0 = time.perf_counter()
            _r, plain_writer = await asyncio.wait_for(
                asyncio.open_connection(ip, 443, **kw), timeout=timeout
            )
            stats.connect_ms.append((time.perf_counter() - t0) * 1000)
            plain_writer.close()
            try:
                await asyncio.wait_for(plain_writer.wait_closed(), timeout=1.0)
            except Exception:
                pass
        except Exception:
            stats.errors += 1
            continue

        # (2) full TLS connect + first request
        try:
            kw = {"ssl": ctx, "server_hostname": host}
            if src:
                kw["local_addr"] = (src, 0)
            t1 = time.perf_counter()
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, 443, **kw), timeout=timeout
            )
            t_tls = time.perf_counter()
            _apply_fast_sockopts(writer.get_extra_info("socket"))
            # TLS portion = total TLS setup minus the median TCP connect cost.
            tcp_cost = stats.connect_ms[-1] / 1000
            stats.tls_ms.append(max((t_tls - t1) - tcp_cost, 0.0) * 1000)
            writer.write(request)
            await writer.drain()
            status = await _drain_response(reader, timeout)
            stats.cold_rtt_ms.append((time.perf_counter() - t_tls) * 1000)
            stats.last_status = status
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
            except Exception:
                pass
        except Exception:
            stats.errors += 1

    # --- warm samples: one persistent connection, repeated requests ---
    if warm_samples > 0:
        try:
            kw = {"ssl": ctx, "server_hostname": host}
            if src:
                kw["local_addr"] = (src, 0)
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, 443, **kw), timeout=timeout
            )
            _apply_fast_sockopts(writer.get_extra_info("socket"))
            for _ in range(warm_samples):
                try:
                    t0 = time.perf_counter()
                    writer.write(request)
                    await writer.drain()
                    status = await _drain_response(reader, timeout)
                    stats.warm_rtt_ms.append((time.perf_counter() - t0) * 1000)
                    stats.last_status = status
                except Exception:
                    stats.errors += 1
                    break
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
            except Exception:
                pass
        except Exception:
            stats.errors += 1

    return stats


def _fmt(stat: dict[str, object]) -> str:
    median = stat.get("median")
    p95 = stat.get("p95")
    if median is None:
        return "  --   "
    return f"{median:6.2f}/{p95:<6.2f}"


async def _run(args: argparse.Namespace) -> int:
    host = args.host
    ctx = _build_ssl_ctx()

    infos = socket.getaddrinfo(host, 443, family=socket.AF_INET, type=socket.SOCK_STREAM)
    cf_ips: list[str] = []
    for info in infos:
        ip = info[4][0]
        if ip not in cf_ips:
            cf_ips.append(ip)
    if not cf_ips:
        print(f"ERROR: could not resolve {host}", file=sys.stderr)
        return 1

    src_ips: list[str | None] = [None]
    for s in args.source_ips:
        if s and s not in src_ips:
            src_ips.append(s)

    request = _build_request(host, args.path, args.token)

    print(f"host={host}  cf_ips={cf_ips}")
    print(f"source_ips={[s or 'default' for s in src_ips]}")
    print(f"samples(cold)={args.samples}  warm_samples={args.warm_samples}  "
          f"token={'yes' if args.token else 'no'}\n")

    results: list[PairStats] = []
    for src in src_ips:
        for ip in cf_ips:
            stats = await _measure_pair(
                src, ip, host, request, ctx,
                args.samples, args.warm_samples, args.timeout,
            )
            results.append(stats)
            summ = stats.summary()
            print(
                f"src={summ['src']:<15} cf={summ['ip']:<15} "
                f"connect={_fmt(summ['connect'])} tls={_fmt(summ['tls'])} "
                f"cold={_fmt(summ['cold_rtt'])} warm={_fmt(summ['warm_rtt'])} "
                f"status={summ['status']} err={summ['errors']}"
            )

    summaries = [s.summary() for s in results]

    def warm_median(s: dict[str, object]) -> float:
        m = s["warm_rtt"]["median"]  # type: ignore[index]
        return float(m) if m is not None else float("inf")

    ranked = sorted(summaries, key=warm_median)
    print("\n=== ranking by warm_rtt median (lower = faster TAKE) ===")
    print(f"{'rank':<5}{'src':<16}{'cf_ip':<16}{'warm_median_ms':<16}{'warm_p95_ms':<12}")
    for i, s in enumerate(ranked, 1):
        wm = s["warm_rtt"]["median"]  # type: ignore[index]
        wp = s["warm_rtt"]["p95"]  # type: ignore[index]
        if wm is None:
            continue
        print(f"{i:<5}{str(s['src']):<16}{str(s['ip']):<16}"
              f"{wm:<16}{wp:<12}")

    best_src: dict[str, list[float]] = {}
    for s in summaries:
        wm = s["warm_rtt"]["median"]  # type: ignore[index]
        if wm is not None:
            best_src.setdefault(str(s["src"]), []).append(float(wm))
    if best_src:
        print("\n=== per source-IP (median of warm_rtt medians across CF IPs) ===")
        for src, vals in sorted(best_src.items(), key=lambda kv: statistics.median(kv[1])):
            print(f"  {src:<16} {statistics.median(vals):.2f} ms  (cf_ips={len(vals)})")

    if args.json:
        with open(args.json, "w") as f:
            json.dump(summaries, f, indent=2)
        print(f"\nwrote {args.json}")
    return 0


def _parse_args(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--host", default=_DEFAULT_HOST, help="target host")
    p.add_argument("--path", default=_DEFAULT_PATH, help="probe request path")
    p.add_argument("--token", default=None, help="access_token cookie (optional)")
    p.add_argument("--samples", type=int, default=15, help="cold connections to sample")
    p.add_argument("--warm-samples", type=int, default=25,
                   help="warm requests on a persistent connection")
    p.add_argument("--timeout", type=float, default=5.0, help="per-op timeout (s)")
    p.add_argument("--source-ips", default=",".join(_DEFAULT_SOURCE_IPS),
                   help="comma-separated source IPs to bind (default: from config)")
    p.add_argument("--json", default=None, help="write raw results to this JSON file")
    args = p.parse_args(argv)
    args.source_ips = [s.strip() for s in args.source_ips.split(",") if s.strip()]
    return args


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv if argv is not None else sys.argv[1:])
    try:
        return asyncio.run(_run(args))
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
