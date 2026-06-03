# Latency probe

`latency_probe.py` measures the wire latency of the critical TAKE path for
every `(source IP × Cloudflare edge IP)` pair, so source-IP and server-location
decisions are driven by data instead of guesses.

It replays the exact TLS context and socket options used by the live
`_TurboTaker`, so the numbers reflect production behaviour.

## Metrics

- **connect** — TCP handshake time (cold connection).
- **tls** — TLS handshake time (cold connection).
- **cold_rtt** — first request/response (TTFB) on a fresh connection.
- **warm_rtt** — request/response (TTFB) on an already-open keep-alive
  connection. **This is the number that matters for sniping** — real TAKEs fire
  on pre-warmed sockets, so the wire cost of a shot is one warm round-trip.

The probe sends a benign `GET /internal/v1/p2c/payments?size=1` (same request
the keep-alive ping uses). Without `--token` the endpoint answers `401`, which
still round-trips through Cloudflare to the origin and measures true wire
latency. Pass `--token` to get authenticated `200`s.

## Usage

Run it on the bot server so the source IPs and network position are real:

```bash
cd /root/p2c-sniper-bot
venv/bin/python latency_probe.py --samples 10 --warm-samples 30
# source IPs are read from SOURCE_IPS in .env; override with --source-ips
venv/bin/python latency_probe.py --source-ips 1.2.3.4,5.6.7.8 --json out.json
```

To compare server locations (e.g. evaluating a second server), run the same
command on each host and compare the `warm_rtt` medians.

## Interpreting results

- A source IP that shows `err=N` for every CF IP with `--` metrics is **not
  bindable on that host** — it is misconfigured (e.g. a floating IP from the
  wrong region or never attached). Such IPs waste raw-SSL pool slots; either
  attach them to the interface or remove them from `SOURCE_IPS`.
- If all CF edge IPs show similar `warm_rtt`, there is no single "fast edge" to
  prefer — keep firing all of them (the bot already does).
- A meaningfully lower `warm_rtt` from another location justifies running an
  instance there.
