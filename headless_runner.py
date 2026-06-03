"""Headless sniper runner (no Telegram management).

Runs the production ``SniperBot`` engine without the aiogram bot/dispatcher,
so a second, independent instance can race TAKE from a different network path
(e.g. a second VPS) for redundancy and extra shots.

Why this is separate from ``main.py``:
- ``main.py`` runs the aiogram bot with long-polling (``getUpdates``). Running
  two pollers on the same ``BOT_TOKEN`` makes Telegram drop one with a 409
  conflict. The headless runner never polls — it only drives the sniper engine.
- Notifications are sent to a local-logging stub instead of Telegram, so the
  two instances don't double-notify the user. (Swap in a real aiogram ``Bot``
  for *sending only* — never call ``start_polling`` — if you want TG alerts.)

Decoupling / DB:
- This process uses the same ``database`` singleton, which points at the local
  SQLite file (``DB_NAME``) *on this host*. It must NOT share a DB file with the
  primary instance — each instance keeps its own running-status / order log.
  Seed this host's DB with the tokens to snipe (e.g. copy ``bot_users.db`` from
  the primary at deploy time, or re-enter tokens).

Safety:
- Starting this runner fires real TAKEs. It is intended to run as a systemd
  unit that is started explicitly, never enabled to auto-start, until the
  operator decides to go live.
"""

import asyncio
import signal

from loguru import logger

import config
from database import db
from sniper import SniperBot


class _NotifyStub:
    """Stand-in for the aiogram ``Bot`` used only by ``SniperBot`` for
    notifications. Logs locally instead of sending to Telegram so the headless
    instance never touches ``getUpdates`` and never double-notifies the user.
    """

    async def send_message(self, user_id, text, **kwargs):
        logger.info(f"[notify uid={user_id}] {text}")

    async def send_photo(self, user_id, photo=None, caption=None, **kwargs):
        logger.info(f"[notify-photo uid={user_id}] {caption or ''}")


async def _load_runners():
    """Every enabled token for an allowed user with a usable token/req_id.

    Unlike the primary's ``get_active_runners`` (which gates on ``is_running``),
    the headless runner is started explicitly and snipes all enabled tokens.
    """
    async with db.conn.execute(
        """
        SELECT
            t.id          AS token_id,
            t.user_id     AS user_id,
            t.access_token AS access_token,
            t.req_id      AS req_id,
            t.proxy       AS proxy,
            u.min_amount  AS min_amount,
            u.max_amount  AS max_amount,
            u.sbp_bank    AS sbp_bank
        FROM access_tokens t
        JOIN users u ON u.user_id = t.user_id
        WHERE t.is_enabled = 1
          AND u.is_allowed = 1
          AND COALESCE(t.access_token, '') != ''
          AND COALESCE(t.req_id, '') != ''
        """
    ) as cursor:
        return await cursor.fetchall()


async def run() -> None:
    await db.connect()
    notify = _NotifyStub()

    runners = await _load_runners()
    logger.info(f"[headless] starting {len(runners)} sniper(s)")
    if not runners:
        logger.warning(
            "[headless] no enabled tokens found in local DB "
            f"({getattr(config, 'DB_NAME', 'bot_users.db')}); nothing to do"
        )
        return

    snipers: list[SniperBot] = []
    for r in runners:
        snipers.append(
            SniperBot(
                r["user_id"],
                r["token_id"],
                r["access_token"],
                r["req_id"],
                r["proxy"],
                r["min_amount"],
                r["max_amount"],
                notify,
                sbp_bank=r["sbp_bank"],
            )
        )

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    tasks = [asyncio.create_task(s.start()) for s in snipers]
    logger.info(f"[headless] {len(tasks)} sniper task(s) live")

    await stop_event.wait()
    logger.warning("[headless] shutdown signal received, stopping snipers...")

    for s in snipers:
        try:
            await s.stop(reason="headless shutdown", silent=True)
        except Exception as e:
            logger.error(f"[headless] error stopping sniper: {e}")
    for t in tasks:
        t.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)
    await db.close()
    logger.info("[headless] stopped")


def main() -> None:
    try:
        import uvloop  # type: ignore

        uvloop.install()
        logger.info("[headless] uvloop enabled")
    except Exception:
        logger.info("[headless] uvloop not available, using default loop")
    asyncio.run(run())


if __name__ == "__main__":
    main()
