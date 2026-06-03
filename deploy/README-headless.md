# Second instance (headless sniper)

A second, independent sniper on another host (e.g. NL VPS) that races TAKE from
a different network path. It runs the same `SniperBot` engine via
`headless_runner.py` — no aiogram, no Telegram polling.

## Why headless

`main.py` long-polls Telegram (`dp.start_polling`). Two pollers on the same
`BOT_TOKEN` collide (HTTP 409). `headless_runner.py` only drives the engine and
sends notifications to a local-logging stub, so the two instances never fight
over `getUpdates` and don't double-notify.

## Decoupling

Each host keeps its **own** `bot_users.db`. Never point both instances at the
same DB file — each writes its own running-status / order log. Seed the second
host's DB with the tokens to snipe (copy `bot_users.db` from the primary at
deploy time, or re-enter the tokens). Tokens expire — re-sync when the primary's
tokens are refreshed.

## Deploy (per host)

```bash
git clone <repo> /root/p2c-sniper-bot && cd /root/p2c-sniper-bot
python3 -m venv venv && venv/bin/pip install -r requirements.txt
cp /path/to/.env .env          # set SOURCE_IPS to THIS host's bindable IP(s)
scp primary:/root/p2c-sniper-bot/bot_users.db ./bot_users.db   # seed tokens

cp deploy/sniper-headless.service /etc/systemd/system/
systemctl daemon-reload
# Start ONLY when you intend to go live (fires real TAKEs):
systemctl start sniper-headless
journalctl -u sniper-headless -f
```

`SOURCE_IPS` must list IPs actually bindable on this host (the runner/TurboTaker
now skips non-bindable ones with a warning).

## Ban-risk / rate limits

Both instances fire TAKE on the same order from the same `access_token`, so the
origin sees ~2x request rate per token. Mitigations:

- The origin dedupes by order: only one TAKE wins; the loser gets `400
  InvalidStatus` (not a ban trigger). Watch for `429` instead.
- `SniperBot` already quarantines a token on a `429` burst, but the counter is
  **per-instance** — the two hosts don't share it. Keep `TURBO_CONNECTIONS`
  modest on the second host and watch `429` rates in its log.
- Consider raising `POLL_INTERVAL` on the second host so polling load isn't
  doubled (WS shots are what matter for the race).
