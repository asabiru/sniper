import logging

import aiosqlite

DB_NAME = "bot_users.db"


class Database:
    def __init__(self):
        self.conn: aiosqlite.Connection | None = None

    async def connect(self):
        if not self.conn:
            self.conn = await aiosqlite.connect(DB_NAME, check_same_thread=False)
            self.conn.row_factory = aiosqlite.Row
            await self.conn.execute("PRAGMA journal_mode=WAL;")
            await self.conn.execute("PRAGMA synchronous=NORMAL;")
            await self.conn.execute("PRAGMA foreign_keys=ON;")
            await self._create_tables()
            logging.info("Database connected (WAL mode)")

    async def close(self):
        if self.conn:
            await self.conn.close()
            self.conn = None
            logging.info("Database connection closed")

    async def _create_tables(self):
        await self.conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                user_id INTEGER PRIMARY KEY,
                username TEXT,
                access_token TEXT,
                req_id TEXT,
                proxy TEXT,
                min_amount REAL DEFAULT 1,
                max_amount REAL DEFAULT 100000,
                is_running INTEGER DEFAULT 0,
                is_allowed INTEGER DEFAULT 0,
                allowed_by INTEGER,
                allowed_at TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                last_seen_at TEXT
            )
        """)
        await self._ensure_column("users", "is_allowed", "INTEGER DEFAULT 0")
        await self._ensure_column("users", "allowed_by", "INTEGER")
        await self._ensure_column("users", "allowed_at", "TEXT")
        await self._ensure_column("users", "created_at", "TEXT")
        await self._ensure_column("users", "last_seen_at", "TEXT")
        await self._ensure_column("users", "sbp_bank", "TEXT")

        await self.conn.execute("""
            CREATE TABLE IF NOT EXISTS access_tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                access_token TEXT NOT NULL,
                req_id TEXT NOT NULL,
                proxy TEXT,
                account_title TEXT,
                is_enabled INTEGER DEFAULT 1,
                is_running INTEGER DEFAULT 0,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
                last_error TEXT,
                FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE,
                UNIQUE(user_id, req_id)
            )
        """)

        await self.conn.execute("""
            CREATE TABLE IF NOT EXISTS orders (
                order_id TEXT PRIMARY KEY,
                user_id INTEGER,
                token_id INTEGER,
                amount REAL,
                status TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE SET NULL,
                FOREIGN KEY (token_id) REFERENCES access_tokens(id) ON DELETE SET NULL
            )
        """)
        await self._ensure_column("orders", "token_id", "INTEGER")

        await self.conn.execute("""
            CREATE TABLE IF NOT EXISTS user_stats (
                user_id INTEGER PRIMARY KEY,
                total_orders INTEGER DEFAULT 0,
                total_volume REAL DEFAULT 0,
                last_order_at TEXT,
                FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
            )
        """)
        await self.conn.execute("""
            CREATE TABLE IF NOT EXISTS token_stats (
                token_id INTEGER PRIMARY KEY,
                total_orders INTEGER DEFAULT 0,
                total_volume REAL DEFAULT 0,
                last_order_at TEXT,
                FOREIGN KEY (token_id) REFERENCES access_tokens(id) ON DELETE CASCADE
            )
        """)

        await self._migrate_legacy_user_tokens()
        await self._backfill_stats()
        await self.conn.commit()

    async def _ensure_column(self, table: str, column: str, definition: str):
        async with self.conn.execute(f"PRAGMA table_info({table})") as cursor:
            columns = [row["name"] for row in await cursor.fetchall()]
        if column not in columns:
            await self.conn.execute(
                f"ALTER TABLE {table} ADD COLUMN {column} {definition}"
            )

    async def _migrate_legacy_user_tokens(self):
        await self.conn.execute("""
            UPDATE users
            SET created_at = COALESCE(created_at, CURRENT_TIMESTAMP),
                is_allowed = CASE
                    WHEN COALESCE(access_token, '') != '' THEN 1
                    ELSE COALESCE(is_allowed, 0)
                END
        """)
        await self.conn.execute("""
            INSERT OR IGNORE INTO access_tokens (
                user_id, access_token, req_id, proxy, account_title, is_enabled, is_running
            )
            SELECT
                user_id,
                access_token,
                req_id,
                proxy,
                'Основной реквизит',
                1,
                COALESCE(is_running, 0)
            FROM users
            WHERE COALESCE(access_token, '') != ''
              AND COALESCE(req_id, '') != ''
        """)

    async def _backfill_stats(self):
        await self.conn.execute("""
            INSERT OR IGNORE INTO user_stats (user_id, total_orders, total_volume, last_order_at)
            SELECT
                user_id,
                COUNT(*),
                COALESCE(SUM(amount), 0),
                MAX(created_at)
            FROM orders
            WHERE status = 'sniped'
              AND user_id IS NOT NULL
            GROUP BY user_id
        """)
        await self.conn.execute("""
            INSERT OR IGNORE INTO token_stats (token_id, total_orders, total_volume, last_order_at)
            SELECT
                token_id,
                COUNT(*),
                COALESCE(SUM(amount), 0),
                MAX(created_at)
            FROM orders
            WHERE status = 'sniped'
              AND token_id IS NOT NULL
            GROUP BY token_id
        """)

    async def add_user(
        self,
        user_id: int,
        username: str | None,
        *,
        is_allowed: bool | None = None,
        allowed_by: int | None = None,
    ):
        allowed_value = None if is_allowed is None else 1 if is_allowed else 0
        await self.conn.execute(
            """
            INSERT INTO users (
                user_id, username, is_allowed, allowed_by, allowed_at, created_at, last_seen_at
            )
            VALUES (?, ?, COALESCE(?, 0), ?, CASE WHEN ? = 1 THEN CURRENT_TIMESTAMP END,
                    CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
            ON CONFLICT(user_id) DO UPDATE SET
                username = COALESCE(excluded.username, users.username),
                last_seen_at = CURRENT_TIMESTAMP,
                is_allowed = CASE
                    WHEN ? IS NULL THEN users.is_allowed
                    ELSE ?
                END,
                allowed_by = CASE
                    WHEN ? IS NULL THEN users.allowed_by
                    ELSE ?
                END,
                allowed_at = CASE
                    WHEN ? = 1 AND users.is_allowed != 1 THEN CURRENT_TIMESTAMP
                    ELSE users.allowed_at
                END
            """,
            (
                user_id,
                username,
                allowed_value,
                allowed_by,
                allowed_value,
                allowed_value,
                allowed_value,
                allowed_by,
                allowed_by,
                allowed_value,
            ),
        )
        await self.conn.commit()

    async def allow_user(
        self, user_id: int, allowed_by: int, username: str | None = None
    ):
        await self.add_user(
            user_id,
            username,
            is_allowed=True,
            allowed_by=allowed_by,
        )

    async def revoke_user(self, user_id: int):
        await self.conn.execute(
            """
            UPDATE users
            SET is_allowed = 0,
                is_running = 0
            WHERE user_id = ?
            """,
            (user_id,),
        )
        await self.conn.execute(
            "UPDATE access_tokens SET is_running = 0 WHERE user_id = ?",
            (user_id,),
        )
        await self.conn.commit()

    async def ensure_admins(self, admin_ids: list[int]):
        for admin_id in admin_ids:
            await self.allow_user(admin_id, admin_id)

    async def add_access_token(
        self,
        user_id: int,
        token: str,
        req_id: str,
        proxy: str | None,
        account_title: str | None,
    ):
        await self.add_user(user_id, None)
        await self.conn.execute(
            """
            INSERT INTO access_tokens (
                user_id, access_token, req_id, proxy, account_title, is_enabled, updated_at
            )
            VALUES (?, ?, ?, ?, ?, 1, CURRENT_TIMESTAMP)
            ON CONFLICT(user_id, req_id) DO UPDATE SET
                access_token = excluded.access_token,
                proxy = excluded.proxy,
                account_title = excluded.account_title,
                is_enabled = 1,
                updated_at = CURRENT_TIMESTAMP,
                last_error = NULL
            """,
            (user_id, token, req_id, proxy, account_title),
        )
        await self.conn.commit()
        return await self.get_token_by_req_id(user_id, req_id)

    async def get_token_by_req_id(self, user_id: int, req_id: str):
        async with self.conn.execute(
            """
            SELECT *
            FROM access_tokens
            WHERE user_id = ? AND req_id = ?
            """,
            (user_id, req_id),
        ) as cursor:
            return await cursor.fetchone()

    async def get_token(self, token_id: int):
        async with self.conn.execute(
            "SELECT * FROM access_tokens WHERE id = ?", (token_id,)
        ) as cursor:
            return await cursor.fetchone()

    async def delete_access_token(self, token_id: int, user_id: int):
        await self.conn.execute(
            "DELETE FROM access_tokens WHERE id = ? AND user_id = ?",
            (token_id, user_id),
        )
        await self.conn.commit()

    async def get_user_tokens(self, user_id: int, enabled_only: bool = False):
        where_enabled = "AND t.is_enabled = 1" if enabled_only else ""
        async with self.conn.execute(
            f"""
            SELECT
                t.*,
                COALESCE(s.total_orders, 0) AS total_orders,
                COALESCE(s.total_volume, 0) AS total_volume,
                s.last_order_at
            FROM access_tokens t
            LEFT JOIN token_stats s ON s.token_id = t.id
            WHERE t.user_id = ?
              {where_enabled}
            ORDER BY t.created_at ASC, t.id ASC
            """,
            (user_id,),
        ) as cursor:
            return await cursor.fetchall()

    async def update_token_error(self, token_id: int, error: str | None):
        await self.conn.execute(
            """
            UPDATE access_tokens
            SET last_error = ?, updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (error, token_id),
        )
        await self.conn.commit()

    async def update_limits(self, user_id: int, min_amount: float, max_amount: float):
        await self.conn.execute(
            "UPDATE users SET min_amount = ?, max_amount = ? WHERE user_id = ?",
            (min_amount, max_amount, user_id),
        )
        await self.conn.commit()

    async def set_sbp_bank(self, user_id: int, bank_id: str | None):
        await self.conn.execute(
            "UPDATE users SET sbp_bank = ? WHERE user_id = ?",
            (bank_id, user_id),
        )
        await self.conn.commit()

    async def get_user(self, user_id: int):
        async with self.conn.execute(
            """
            SELECT
                u.*,
                COALESCE(s.total_orders, 0) AS total_orders,
                COALESCE(s.total_volume, 0) AS total_volume,
                s.last_order_at
            FROM users u
            LEFT JOIN user_stats s ON s.user_id = u.user_id
            WHERE u.user_id = ?
            """,
            (user_id,),
        ) as cursor:
            return await cursor.fetchone()

    async def get_all_users(self):
        async with self.conn.execute("SELECT * FROM users") as cursor:
            return await cursor.fetchall()

    async def get_users_overview(self):
        async with self.conn.execute("""
            SELECT
                u.user_id,
                u.username,
                u.is_allowed,
                u.is_running,
                u.created_at,
                u.last_seen_at,
                COALESCE(s.total_orders, 0) AS total_orders,
                COALESCE(s.total_volume, 0) AS total_volume,
                COUNT(t.id) AS token_count,
                COALESCE(SUM(CASE WHEN t.is_running = 1 THEN 1 ELSE 0 END), 0)
                    AS running_tokens
            FROM users u
            LEFT JOIN user_stats s ON s.user_id = u.user_id
            LEFT JOIN access_tokens t ON t.user_id = u.user_id AND t.is_enabled = 1
            GROUP BY u.user_id
            ORDER BY u.created_at DESC, u.user_id DESC
        """) as cursor:
            return await cursor.fetchall()

    async def get_active_runners(self):
        async with self.conn.execute("""
            SELECT
                t.id AS token_id,
                t.user_id,
                t.access_token,
                t.req_id,
                t.proxy,
                t.account_title,
                u.min_amount,
                u.max_amount
            FROM access_tokens t
            JOIN users u ON u.user_id = t.user_id
            WHERE t.is_running = 1
              AND t.is_enabled = 1
              AND u.is_allowed = 1
        """) as cursor:
            return await cursor.fetchall()

    async def set_running_status(self, user_id: int, status: bool):
        await self.conn.execute(
            "UPDATE users SET is_running = ? WHERE user_id = ?",
            (1 if status else 0, user_id),
        )
        await self.conn.commit()

    async def set_token_running_status(self, token_id: int, status: bool):
        await self.conn.execute(
            """
            UPDATE access_tokens
            SET is_running = ?, updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (1 if status else 0, token_id),
        )
        await self.conn.commit()

    async def sync_user_running_status(self, user_id: int):
        async with self.conn.execute(
            """
            SELECT COUNT(*)
            FROM access_tokens
            WHERE user_id = ? AND is_running = 1 AND is_enabled = 1
            """,
            (user_id,),
        ) as cursor:
            row = await cursor.fetchone()
        await self.set_running_status(user_id, bool(row and row[0]))

    async def log_order(
        self,
        order_id: str,
        user_id: int,
        amount: float,
        status: str,
        token_id: int | None = None,
    ):
        async with self.conn.execute(
            "SELECT status FROM orders WHERE order_id = ?", (order_id,)
        ) as cursor:
            existing = await cursor.fetchone()

        await self.conn.execute(
            """
            INSERT INTO orders (order_id, user_id, token_id, amount, status)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(order_id) DO UPDATE SET
                user_id = excluded.user_id,
                token_id = COALESCE(excluded.token_id, orders.token_id),
                amount = excluded.amount,
                status = excluded.status
            """,
            (order_id, user_id, token_id, amount, status),
        )

        should_count = status == "sniped" and (
            existing is None or existing["status"] != "sniped"
        )
        if should_count:
            await self.conn.execute(
                """
                INSERT INTO user_stats (
                    user_id, total_orders, total_volume, last_order_at
                )
                VALUES (?, 1, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(user_id) DO UPDATE SET
                    total_orders = total_orders + 1,
                    total_volume = total_volume + excluded.total_volume,
                    last_order_at = CURRENT_TIMESTAMP
                """,
                (user_id, amount),
            )
            if token_id is not None:
                await self.conn.execute(
                    """
                    INSERT INTO token_stats (
                        token_id, total_orders, total_volume, last_order_at
                    )
                    VALUES (?, 1, ?, CURRENT_TIMESTAMP)
                    ON CONFLICT(token_id) DO UPDATE SET
                        total_orders = total_orders + 1,
                        total_volume = total_volume + excluded.total_volume,
                        last_order_at = CURRENT_TIMESTAMP
                    """,
                    (token_id, amount),
                )
        await self.conn.commit()

    async def get_total_caught_volume(self, user_id: int) -> float:
        query = "SELECT total_volume FROM user_stats WHERE user_id = ?"
        async with self.conn.execute(query, (user_id,)) as cursor:
            result = await cursor.fetchone()
            return float(result[0]) if result and result[0] else 0.0

    async def get_daily_volume(self, user_id: int) -> float:
        query = """
            SELECT SUM(amount)
            FROM orders
            WHERE user_id = ?
              AND status = 'sniped'
              AND created_at >= datetime('now', '-1 day')
        """
        async with self.conn.execute(query, (user_id,)) as cursor:
            result = await cursor.fetchone()
            return float(result[0]) if result and result[0] else 0.0


db = Database()
