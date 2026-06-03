import asyncio
import gc
import ssl

import aiohttp
from aiogram import Bot, Dispatcher, F, types
from aiogram.client.session.aiohttp import AiohttpSession
from aiogram.filters import Command, CommandObject
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.types import (
    CallbackQuery,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    KeyboardButton,
    ReplyKeyboardMarkup,
)
from apscheduler.schedulers.asyncio import AsyncIOScheduler
from loguru import logger

import config
from database import db
from sniper import SniperBot, release_pending_payment

try:
    import uvloop

    asyncio.set_event_loop_policy(uvloop.EventLoopPolicy())
    logger.success("UVLoop enabled (High Performance Mode)")
except ImportError:
    logger.warning("UVLoop not found. Install: pip install uvloop")

logger.add("logs/sniper.log", rotation="10 MB", compression="zip", enqueue=True)

bot_session = (
    AiohttpSession(proxy=config.TELEGRAM_PROXY_URL)
    if config.TELEGRAM_PROXY_URL
    else None
)
bot = Bot(token=config.BOT_TOKEN, session=bot_session)
dp = Dispatcher()

active_snipers: dict[int, dict] = {}


class Form(StatesGroup):
    waiting_for_token = State()
    waiting_for_proxy = State()
    waiting_for_min = State()
    waiting_for_max = State()
    waiting_for_access_user_id = State()


def _is_admin(user_id: int) -> bool:
    return user_id in config.ADMIN_IDS


def _main_keyboard(user_id: int) -> ReplyKeyboardMarkup:
    buttons = [
        [KeyboardButton(text="Запустить снайпер"), KeyboardButton(text="Остановить снайпер")],
        [KeyboardButton(text="Обновить токен"), KeyboardButton(text="Мои токены")],
        [KeyboardButton(text="Настроить лимиты"), KeyboardButton(text="Мой аккаунт")],
        [KeyboardButton(text="Объём за сутки")],
    ]
    if _is_admin(user_id):
        buttons.append([KeyboardButton(text="Админ-панель"), KeyboardButton(text="Выдать доступ")])
    return ReplyKeyboardMarkup(keyboard=buttons, resize_keyboard=True)


def _tokens_list_keyboard(rows) -> InlineKeyboardMarkup:
    buttons = []
    for row in rows:
        title = row["account_title"] or row["req_id"]
        status = "RUN" if row["is_running"] else "STOP"
        buttons.append(
            [
                InlineKeyboardButton(
                    text=f"{status} | {title}",
                    callback_data=f"token:view:{row['id']}",
                )
            ]
        )
    buttons.append(
        [InlineKeyboardButton(text="Обновить список", callback_data="tokens:refresh")]
    )
    return InlineKeyboardMarkup(inline_keyboard=buttons)


def _token_actions_keyboard(token_id: int, is_running: bool) -> InlineKeyboardMarkup:
    controls = []
    if is_running:
        controls.append(
            InlineKeyboardButton(
                text="Остановить токен",
                callback_data=f"token:stop:{token_id}",
            )
        )
    else:
        controls.append(
            InlineKeyboardButton(
                text="Запустить токен",
                callback_data=f"token:start:{token_id}",
            )
        )
    controls.append(
        InlineKeyboardButton(
            text="Удалить токен",
            callback_data=f"token:delete:{token_id}",
        )
    )
    return InlineKeyboardMarkup(
        inline_keyboard=[
            controls,
            [InlineKeyboardButton(text="Назад к токенам", callback_data="tokens:refresh")],
        ]
    )


def _admin_panel_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [InlineKeyboardButton(text="Пользователи", callback_data="admin:users")],
            [InlineKeyboardButton(text="Добавить пользователя", callback_data="admin:user:add")],
        ]
    )


def _users_list_keyboard(rows) -> InlineKeyboardMarkup:
    buttons = []
    for row in rows[:25]:
        username = row["username"] or str(row["user_id"])
        access = "ON" if row["is_allowed"] else "OFF"
        buttons.append(
            [
                InlineKeyboardButton(
                    text=f"{access} | {username}",
                    callback_data=f"admin:user:view:{row['user_id']}",
                )
            ]
        )
    buttons.append(
        [InlineKeyboardButton(text="Обновить список", callback_data="admin:users")]
    )
    buttons.append(
        [InlineKeyboardButton(text="В админ-панель", callback_data="admin:panel")]
    )
    return InlineKeyboardMarkup(inline_keyboard=buttons)


def _admin_user_actions_keyboard(user_id: int, is_allowed: bool) -> InlineKeyboardMarkup:
    toggle_button = InlineKeyboardButton(
        text="Забрать доступ" if is_allowed else "Выдать доступ",
        callback_data=f"admin:user:revoke:{user_id}"
        if is_allowed
        else f"admin:user:allow:{user_id}",
    )
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [toggle_button],
            [InlineKeyboardButton(text="Назад к людям", callback_data="admin:users")],
        ]
    )


def _skip_keyboard() -> ReplyKeyboardMarkup:
    return ReplyKeyboardMarkup(
        keyboard=[[KeyboardButton(text="Без прокси")]],
        resize_keyboard=True,
    )


def _clean_token(raw_text: str) -> str:
    text = raw_text.strip().strip('"').strip("'")
    if "access_token=" in text:
        text = text.split("access_token=")[1]
    if ";" in text:
        text = text.split(";")[0]
    return text.strip()


def _user_token_ids(user_id: int) -> list[int]:
    return [
        token_id
        for token_id, data in active_snipers.items()
        if data["user_id"] == user_id
    ]


def _user_has_running(user_id: int) -> bool:
    return bool(_user_token_ids(user_id))


async def _ensure_user(message: types.Message):
    await db.add_user(message.from_user.id, message.from_user.username)


async def _ensure_callback_user(callback: CallbackQuery):
    await db.add_user(callback.from_user.id, callback.from_user.username)


async def _check_access(user_id: int) -> bool:
    if _is_admin(user_id):
        return True
    user = await db.get_user(user_id)
    return bool(user and user["is_allowed"])


async def _deny_access_message(message: types.Message):
    await message.answer(
        "У вас нет доступа к боту.\n"
        "Админ должен выдать доступ по вашему Telegram ID.",
        reply_markup=_main_keyboard(message.from_user.id),
    )


async def _deny_access_callback(callback: CallbackQuery):
    await callback.answer(
        "Доступ не выдан. Админ должен добавить ваш Telegram ID.",
        show_alert=True,
    )


async def _get_first_active_account(token: str, proxy: str | None = None):
    headers = {
        "Cookie": f"access_token={token}",
        "User-Agent": config.USER_AGENTS[0],
    }
    ssl_ctx = ssl.create_default_context()

    try:
        async with aiohttp.ClientSession(headers=headers) as session:
            async with session.get(
                config.ACCOUNTS_URL, ssl=ssl_ctx, proxy=proxy, timeout=10
            ) as resp:
                if resp.status != 200:
                    return None, f"Ошибка доступа (код: {resp.status})."

                try:
                    data = await resp.json()
                except Exception:
                    return None, "Ошибка разбора ответа сервера."

                accounts = data.get("data", [])
                if not accounts and isinstance(data, list):
                    accounts = data
                if not accounts:
                    return None, "Токен рабочий, но реквизиты не найдены!"

                first = accounts[0]
                acc_id = first.get("id")
                title = first.get("title") or first.get("bank_code", "Карта")
                currency = first.get("currency", "RUB")
                return acc_id, f"{title} ({currency})"
    except Exception as e:
        return None, f"Ошибка соединения: {e}"


async def _start_sniper_process(user_row, token_row):
    token_id = token_row["id"] if "id" in token_row.keys() else token_row["token_id"]
    if token_id in active_snipers:
        existing = active_snipers[token_id]
        if not existing["task"].done():
            return False, "Уже запущен"
        active_snipers.pop(token_id, None)

    token = token_row["access_token"]
    req_id = token_row["req_id"]
    proxy = token_row["proxy"]
    min_amt = user_row["min_amount"]
    max_amt = user_row["max_amount"]

    if not token:
        return False, "Нет токена"

    sbp_bank = user_row["sbp_bank"] if "sbp_bank" in user_row.keys() else None
    sniper = SniperBot(
        user_row["user_id"],
        token_id,
        token,
        req_id,
        proxy,
        min_amt,
        max_amt,
        bot,
        sbp_bank=sbp_bank,
    )
    task = asyncio.create_task(sniper.start())

    def _cleanup(t):
        if token_id in active_snipers and active_snipers[token_id]["task"] is t:
            active_snipers.pop(token_id, None)
            asyncio.create_task(db.set_token_running_status(token_id, False))
            asyncio.create_task(db.sync_user_running_status(user_row["user_id"]))

    task.add_done_callback(_cleanup)
    active_snipers[token_id] = {
        "task": task,
        "bot_obj": sniper,
        "user_id": user_row["user_id"],
    }
    await db.set_token_running_status(token_id, True)
    await db.sync_user_running_status(user_row["user_id"])
    await db.update_token_error(token_id, None)
    return True, "Запущен"


async def _start_all_user_snipers(user_id: int):
    user_row = await db.get_user(user_id)
    if not user_row:
        return 0, 0, "Пользователь не найден"

    tokens = await db.get_user_tokens(user_id, enabled_only=True)
    if not tokens:
        return 0, 0, "Нет привязанных токенов"

    started = 0
    skipped = 0
    for token_row in tokens:
        success, _ = await _start_sniper_process(user_row, token_row)
        if success:
            started += 1
        else:
            skipped += 1
    return started, skipped, None


async def _stop_user_snipers(user_id: int, reason: str):
    token_ids = list(_user_token_ids(user_id))
    bot_obj = None
    for token_id in token_ids:
        data = active_snipers.pop(token_id, None)
        if data:
            if bot_obj is None:
                bot_obj = data["bot_obj"]
            await data["bot_obj"].stop(reason=reason, silent=True)
    await db.sync_user_running_status(user_id)
    if token_ids and bot_obj and reason:
        await bot_obj.send_notification(
            f"<b>Снайпер остановлен!</b>\nПричина: {reason}"
        )
    return len(token_ids)


async def _stop_single_token(token_id: int, reason: str):
    data = active_snipers.pop(token_id, None)
    if not data:
        token_row = await db.get_token(token_id)
        if token_row:
            await db.set_token_running_status(token_id, False)
            await db.sync_user_running_status(token_row["user_id"])
        return False

    await data["bot_obj"].stop(reason=reason)
    return True


def _parse_callback_payload(prefix: str, data: str) -> tuple[int | None, str] | None:
    if not data.startswith(prefix):
        return None
    parts = data.split(":")
    if len(parts) == 3:
        try:
            return int(parts[1]), parts[2]
        except ValueError:
            return None
    if len(parts) == 2:
        return None, parts[1]
    return None


def _resolve_callback_sniper(user_id: int, token_id: int | None):
    if token_id is not None:
        data = active_snipers.get(token_id)
        if data and data["user_id"] == user_id:
            return data["bot_obj"]
        return None

    token_ids = _user_token_ids(user_id)
    if len(token_ids) == 1:
        return active_snipers[token_ids[0]]["bot_obj"]
    return None


def _format_tokens(rows) -> str:
    if not rows:
        return "Токены не привязаны."

    lines = []
    for row in rows:
        status = "работает" if row["is_running"] else "стоит"
        proxy = "proxy" if row["proxy"] else "direct"
        title = row["account_title"] or row["req_id"]
        lines.append(
            f"ID <code>{row['id']}</code> | {title} | {status} | "
            f"{row['total_volume']:.2f} RUB | {proxy}"
        )
    return "\n".join(lines)


def _format_user_row(row) -> str:
    username = row["username"] or "-"
    access = "Да" if row["is_allowed"] else "Нет"
    running = row["running_tokens"] if "running_tokens" in row.keys() else 0
    token_count = row["token_count"] if "token_count" in row.keys() else 0
    total_volume = row["total_volume"] if row["total_volume"] is not None else 0
    total_orders = row["total_orders"] if row["total_orders"] is not None else 0
    return (
        f"<b>Пользователь</b>\n\n"
        f"ID: <code>{row['user_id']}</code>\n"
        f"Username: {username}\n"
        f"Доступ: {access}\n"
        f"Токенов: <b>{token_count}</b>\n"
        f"Запущено: <b>{running}</b>\n"
        f"Ордеров: <b>{total_orders}</b>\n"
        f"Объём: <b>{total_volume:,.2f} RUB</b>"
    )


async def _render_tokens_message(message: types.Message, user_id: int):
    rows = await db.get_user_tokens(user_id)
    await message.edit_text(
        "<b>Мои токены</b>\n\n" + _format_tokens(rows),
        parse_mode="HTML",
        reply_markup=_tokens_list_keyboard(rows) if rows else None,
    )


async def _render_token_view_message(message: types.Message, user_id: int, token_id: int):
    row = await db.get_token(token_id)
    if not row or row["user_id"] != user_id:
        return False

    running = token_id in active_snipers
    stats_rows = await db.get_user_tokens(user_id)
    token_row = next((item for item in stats_rows if item["id"] == token_id), None)
    title = row["account_title"] or row["req_id"]
    text = (
        f"<b>Токен</b>\n\n"
        f"ID: <code>{token_id}</code>\n"
        f"Реквизит: {title}\n"
        f"Req ID: <code>{row['req_id']}</code>\n"
        f"Прокси: {'Да' if row['proxy'] else 'Нет'}\n"
        f"Статус: {'Работает' if running else 'Остановлен'}\n"
        f"Ордеров: <b>{token_row['total_orders'] if token_row else 0}</b>\n"
        f"Объём: <b>{(token_row['total_volume'] if token_row else 0):,.2f} RUB</b>"
    )
    await message.edit_text(
        text,
        parse_mode="HTML",
        reply_markup=_token_actions_keyboard(token_id, running),
    )
    return True


async def _render_admin_panel_message(message: types.Message):
    users = await db.get_users_overview()
    await message.edit_text(
        "<b>Админ-панель</b>\n"
        f"Пользователей: {len(users)}\n"
        f"Активных токенов: {len(active_snipers)}\n\n"
        "Все действия ниже доступны кнопками.",
        parse_mode="HTML",
        reply_markup=_admin_panel_keyboard(),
    )


async def _render_admin_users_message(message: types.Message):
    rows = await db.get_users_overview()
    await message.edit_text(
        "<b>Пользователи</b>\n\nВыберите пользователя для редактирования.",
        parse_mode="HTML",
        reply_markup=_users_list_keyboard(rows),
    )


async def _render_admin_user_message(message: types.Message, user_id: int):
    rows = await db.get_users_overview()
    row = next((item for item in rows if item["user_id"] == user_id), None)
    if not row:
        return False
    await message.edit_text(
        _format_user_row(row),
        parse_mode="HTML",
        reply_markup=_admin_user_actions_keyboard(user_id, bool(row["is_allowed"])),
    )
    return True


async def _send_daily_reports():
    logger.info("Формирование ежедневного отчёта...")
    users = await db.get_users_overview()
    admin_report = "<b>Ежедневный отчёт администратора (00:00 МСК)</b>\n\n"
    total_system_volume = 0.0

    for user in users:
        user_id = user["user_id"]
        username = user["username"] or "unknown"
        daily_vol = await db.get_daily_volume(user_id)

        if daily_vol > 0:
            total_system_volume += daily_vol
            try:
                await bot.send_message(
                    user_id,
                    f"<b>Ежедневный отчёт</b>\n\n"
                    f"Поймано за сутки: <b>{daily_vol:,.2f} RUB</b>\n"
                    f"Продолжаем работу!",
                    parse_mode="HTML",
                )
            except Exception:
                pass
            admin_report += (
                f"{username} (ID: <code>{user_id}</code>): "
                f"{daily_vol:,.0f} RUB\n"
            )

    admin_report += f"\n<b>Итого по системе: {total_system_volume:,.0f} RUB</b>"
    for admin_id in config.ADMIN_IDS:
        try:
            await bot.send_message(admin_id, admin_report, parse_mode="HTML")
        except Exception:
            pass


@dp.message(Command("start"))
async def cmd_start(message: types.Message):
    await _ensure_user(message)

    if not await _check_access(message.from_user.id):
        await message.answer(
            "<b>P2C Crypto Sniper Bot</b>\n\n"
            "Ваш Telegram ID записан, но доступ ещё не выдан.\n"
            "Передайте админу ваш TG ID и дождитесь разрешения.",
            reply_markup=_main_keyboard(message.from_user.id),
            parse_mode="HTML",
        )
        return

    await message.answer(
        "<b>P2C Crypto Sniper Bot</b>\n\n"
        "<b>Как получить токен:</b>\n"
        '1. Откройте <a href="https://app.send.tg/p2c">CryptoBot P2C</a> на ПК (или web.telegram.org → @CryptoBot → P2C).\n'
        "2. Нажмите <b>F12</b>.\n"
        "3. Откройте вкладку <b>Network</b>.\n"
        "4. Обновите страницу.\n"
        "5. Кликните на любой запрос.\n"
        "6. В <b>Headers</b> найдите <code>Cookie</code>.\n"
        "7. Скопируйте значение после <code>access_token=</code>.\n\n"
        "<b>Теперь можно:</b>\n"
        "- привязать несколько токенов\n"
        "- запускать все токены сразу\n"
        "- смотреть статистику по пользователю",
        reply_markup=_main_keyboard(message.from_user.id),
        parse_mode="HTML",
    )


@dp.message(F.text == "Обновить токен")
async def cmd_update_token(message: types.Message, state: FSMContext):
    await _ensure_user(message)
    if not await _check_access(message.from_user.id):
        await _deny_access_message(message)
        return

    await message.answer(
        "<b>Отправьте ваш Access Token:</b>\n\n"
        "Можно отправить целиком строку с <code>access_token=</code> — "
        "бот сам извлечёт нужную часть.",
        parse_mode="HTML",
    )
    await state.set_state(Form.waiting_for_token)


@dp.message(Form.waiting_for_token)
async def process_token(message: types.Message, state: FSMContext):
    if not await _check_access(message.from_user.id):
        await state.clear()
        await _deny_access_message(message)
        return

    clean = _clean_token(message.text)
    await state.update_data(token=clean)
    await message.answer(
        "<b>Нужен прокси?</b>\n"
        "Формат: <code>http://логин:пароль@ip:порт</code>\n\n"
        "Если прокси не нужен — нажмите кнопку ниже.",
        reply_markup=_skip_keyboard(),
        parse_mode="HTML",
    )
    await state.set_state(Form.waiting_for_proxy)


@dp.message(Form.waiting_for_proxy)
async def process_proxy(message: types.Message, state: FSMContext):
    if not await _check_access(message.from_user.id):
        await state.clear()
        await _deny_access_message(message)
        return

    data = await state.get_data()
    token = data["token"]
    proxy = None
    if message.text != "Без прокси":
        proxy = message.text.strip()
        if not proxy.startswith("http"):
            proxy = f"http://{proxy}"

    await message.answer("<b>Проверяю токен...</b>", parse_mode="HTML")
    acc_id, acc_info = await _get_first_active_account(token, proxy)

    if not acc_id:
        await message.answer(
            f"<b>Ошибка:</b>\n{acc_info}",
            reply_markup=_main_keyboard(message.from_user.id),
            parse_mode="HTML",
        )
        await state.clear()
        return

    token_row = await db.add_access_token(
        message.from_user.id,
        token,
        acc_id,
        proxy,
        acc_info,
    )
    all_tokens = await db.get_user_tokens(message.from_user.id)
    await message.answer(
        f"<b>Токен привязан!</b>\n"
        f"Реквизит: {acc_info}\n"
        f"ID токена: <code>{token_row['id']}</code>\n"
        f"Всего токенов: <b>{len(all_tokens)}</b>",
        reply_markup=_main_keyboard(message.from_user.id),
        parse_mode="HTML",
    )
    await state.clear()


@dp.message(F.text == "Мои токены")
async def cmd_my_tokens(message: types.Message):
    await _ensure_user(message)
    if not await _check_access(message.from_user.id):
        await _deny_access_message(message)
        return

    rows = await db.get_user_tokens(message.from_user.id)
    await message.answer(
        "<b>Мои токены</b>\n\n" + _format_tokens(rows),
        parse_mode="HTML",
        reply_markup=_tokens_list_keyboard(rows) if rows else None,
    )


@dp.message(F.text == "Настроить лимиты")
async def cmd_set_limits(message: types.Message, state: FSMContext):
    await _ensure_user(message)
    if not await _check_access(message.from_user.id):
        await _deny_access_message(message)
        return

    await message.answer(
        "Введите <b>минимальную</b> сумму перехвата (в рублях):",
        parse_mode="HTML",
    )
    await state.set_state(Form.waiting_for_min)


@dp.message(Form.waiting_for_min)
async def process_min_limit(message: types.Message, state: FSMContext):
    try:
        min_amt = float(message.text.strip())
        if min_amt < 1:
            await message.answer("Введите число больше 0.")
            return
        await state.update_data(min_amt=min_amt)
        await message.answer(
            f"Минимум: {min_amt} RUB\n\n"
            "Теперь введите <b>максимальную</b> сумму:",
            parse_mode="HTML",
        )
        await state.set_state(Form.waiting_for_max)
    except ValueError:
        await message.answer("Пожалуйста, введите число.")


@dp.message(Form.waiting_for_max)
async def process_max_limit(message: types.Message, state: FSMContext):
    try:
        max_amt = float(message.text.strip())
        data = await state.get_data()
        min_amt = data.get("min_amt", 0)

        if max_amt <= min_amt:
            await message.answer(
                f"Максимум должен быть больше минимума ({min_amt})."
            )
            return

        uid = message.from_user.id
        await db.update_limits(uid, min_amt, max_amt)

        running_token_ids = _user_token_ids(uid)
        for token_id in running_token_ids:
            active_snipers[token_id]["bot_obj"].set_limits(min_amt, max_amt)

        extra = ""
        if running_token_ids:
            extra = (
                f"\nНастройки применены к запущенным токенам: "
                f"<b>{len(running_token_ids)}</b>"
            )

        await message.answer(
            f"<b>Лимиты обновлены!</b>\n"
            f"Диапазон: {min_amt} — {max_amt} RUB{extra}",
            reply_markup=_main_keyboard(uid),
            parse_mode="HTML",
        )
        await state.clear()
    except ValueError:
        await message.answer("Пожалуйста, введите число.")


@dp.message(F.text == "Запустить снайпер")
async def cmd_start_sniper(message: types.Message):
    await _ensure_user(message)
    if not await _check_access(message.from_user.id):
        await _deny_access_message(message)
        return

    started, skipped, error = await _start_all_user_snipers(message.from_user.id)
    if error:
        await message.answer(error)
        return

    user_row = await db.get_user(message.from_user.id)
    await message.answer(
        f"<b>Снайпер запущен!</b>\n"
        f"Новых запусков: <b>{started}</b>\n"
        f"Уже работали: <b>{skipped}</b>\n"
        f"Диапазон: {user_row['min_amount']} — {user_row['max_amount']} RUB",
        parse_mode="HTML",
    )


@dp.message(F.text == "Остановить снайпер")
async def cmd_stop_sniper(message: types.Message):
    await _ensure_user(message)
    if not await _check_access(message.from_user.id):
        await _deny_access_message(message)
        return

    stopped = await _stop_user_snipers(
        message.from_user.id,
        reason="Остановлен пользователем",
    )
    if not stopped:
        await message.answer("Снайпер не запущен.")
        return
    await message.answer(f"Снайпер остановлен. Остановлено токенов: {stopped}.")


@dp.message(F.text == "Мой аккаунт")
async def cmd_my_account(message: types.Message):
    await _ensure_user(message)
    if not await _check_access(message.from_user.id):
        await _deny_access_message(message)
        return

    user_data = await db.get_user(message.from_user.id)
    if not user_data:
        await message.answer("Нет данных. Нажмите /start для начала.")
        return

    tokens = await db.get_user_tokens(message.from_user.id)
    status = "Работает" if _user_has_running(message.from_user.id) else "Остановлен"
    await message.answer(
        f"<b>Мой аккаунт</b>\n\n"
        f"Статус снайпера: <b>{status}</b>\n"
        f"Доступ: {'Да' if user_data['is_allowed'] else 'Нет'}\n"
        f"Токенов: <b>{len(tokens)}</b>\n"
        f"Запущено токенов: <b>{len(_user_token_ids(message.from_user.id))}</b>\n"
        f"Мин. сумма: {user_data['min_amount']} RUB\n"
        f"Макс. сумма: {user_data['max_amount']} RUB\n"
        f"Всего ордеров: <b>{user_data['total_orders']}</b>\n"
        f"Всего поймано: <b>{user_data['total_volume']:,.2f} RUB</b>",
        parse_mode="HTML",
    )


@dp.message(F.text == "Объём за сутки")
async def cmd_daily_volume(message: types.Message):
    await _ensure_user(message)
    if not await _check_access(message.from_user.id):
        await _deny_access_message(message)
        return

    vol = await db.get_daily_volume(message.from_user.id)
    await message.answer(
        f"<b>Объём за последние 24 часа:</b>\n{vol:,.2f} RUB",
        parse_mode="HTML",
    )


SBP_BANKS = {
    "wildberries": ("100000000259", "Wildberries Bank"),
    "sber": ("100000000111", "Сбербанк"),
    "tinkoff": ("100000000004", "Тинькофф"),
    "alfa": ("100000000008", "Альфа-Банк"),
    "vtb": ("100000000005", "ВТБ"),
    "gazprom": ("100000000001", "Газпромбанк"),
    "raiffeisen": ("100000000007", "Райффайзенбанк"),
    "sovcom": ("100000000013", "Совкомбанк"),
    "psb": ("100000000010", "Промсвязьбанк"),
    "ozon": ("100000000273", "Озон Банк"),
}
SBP_BANK_BY_ID = {v[0]: (k, v[1]) for k, v in SBP_BANKS.items()}


@dp.message(Command("setbank"))
async def cmd_set_bank(message: types.Message, command: CommandObject):
    await _ensure_user(message)
    if not await _check_access(message.from_user.id):
        await _deny_access_message(message)
        return

    args = (command.args or "").strip().lower()
    if not args:
        user_row = await db.get_user(message.from_user.id)
        current = user_row["sbp_bank"] if user_row and "sbp_bank" in user_row.keys() else None
        current_name = SBP_BANK_BY_ID.get(current, (None, "не задан"))[1] if current else "не задан"
        bank_list = "\n".join(
            f"<code>{key}</code> — {name}" for key, (_, name) in SBP_BANKS.items()
        )
        await message.answer(
            f"<b>Текущий банк для СБП:</b> {current_name}\n\n"
            f"<b>Выберите банк:</b>\n{bank_list}\n\n"
            f"Пример: <code>/setbank wildberries</code>\n"
            f"Сброс: <code>/setbank off</code>",
            parse_mode="HTML",
        )
        return

    if args == "off":
        await db.set_sbp_bank(message.from_user.id, None)
        await message.answer("СБП банк сброшен — ссылка будет как от CryptoBot.")
        return

    if args not in SBP_BANKS:
        await message.answer(
            f"Банк <code>{args}</code> не найден.\n"
            f"Доступные: {', '.join(SBP_BANKS.keys())}",
            parse_mode="HTML",
        )
        return

    bank_id, bank_name = SBP_BANKS[args]
    await db.set_sbp_bank(message.from_user.id, bank_id)
    await message.answer(
        f"СБП банк установлен: <b>{bank_name}</b>\n"
        f"Теперь ссылки на оплату будут открывать {bank_name}.",
        parse_mode="HTML",
    )


@dp.message(F.text == "Админ-панель")
async def cmd_admin_panel(message: types.Message):
    await _ensure_user(message)
    if not _is_admin(message.from_user.id):
        return

    users = await db.get_users_overview()
    msg = (
        "<b>Админ-панель</b>\n"
        f"Пользователей: {len(users)}\n"
        f"Активных токенов: {len(active_snipers)}\n\n"
        "Все действия ниже доступны кнопками."
    )
    await message.answer(
        msg,
        parse_mode="HTML",
        reply_markup=_admin_panel_keyboard(),
    )


@dp.message(F.text == "Выдать доступ")
async def cmd_prompt_allow_user(message: types.Message, state: FSMContext):
    await _ensure_user(message)
    if not _is_admin(message.from_user.id):
        return

    await message.answer(
        "Введите Telegram ID пользователя, которому нужно выдать доступ."
    )
    await state.set_state(Form.waiting_for_access_user_id)


@dp.message(Form.waiting_for_access_user_id)
async def process_access_user_id(message: types.Message, state: FSMContext):
    if not _is_admin(message.from_user.id):
        await state.clear()
        return

    try:
        target_user_id = int(message.text.strip())
    except ValueError:
        await message.answer("Нужен числовой Telegram ID.")
        return

    await db.allow_user(target_user_id, message.from_user.id)
    await message.answer(
        f"Доступ выдан пользователю <code>{target_user_id}</code>.",
        parse_mode="HTML",
    )
    await state.clear()


@dp.message(Command("allow"))
async def cmd_allow(message: types.Message, command: CommandObject):
    await _ensure_user(message)
    if not _is_admin(message.from_user.id):
        return

    args = (command.args or "").strip()
    if not args:
        await message.answer("Использование: <code>/allow TG_ID</code>", parse_mode="HTML")
        return

    try:
        target_user_id = int(args)
    except ValueError:
        await message.answer("TG ID должен быть числом.")
        return

    await db.allow_user(target_user_id, message.from_user.id)
    await message.answer(
        f"Доступ выдан пользователю <code>{target_user_id}</code>.",
        parse_mode="HTML",
    )


@dp.message(Command("revoke"))
async def cmd_revoke(message: types.Message, command: CommandObject):
    await _ensure_user(message)
    if not _is_admin(message.from_user.id):
        return

    args = (command.args or "").strip()
    if not args:
        await message.answer(
            "Использование: <code>/revoke TG_ID</code>",
            parse_mode="HTML",
        )
        return

    try:
        target_user_id = int(args)
    except ValueError:
        await message.answer("TG ID должен быть числом.")
        return

    await _stop_user_snipers(target_user_id, reason="Доступ отозван админом")
    await db.revoke_user(target_user_id)
    await message.answer(
        f"Доступ снят у пользователя <code>{target_user_id}</code>.",
        parse_mode="HTML",
    )


@dp.callback_query(F.data == "tokens:refresh")
async def on_tokens_refresh(callback: CallbackQuery):
    await _ensure_callback_user(callback)
    if not await _check_access(callback.from_user.id):
        await _deny_access_callback(callback)
        return

    await _render_tokens_message(callback.message, callback.from_user.id)
    await callback.answer()


@dp.callback_query(F.data.startswith("token:view:"))
async def on_token_view(callback: CallbackQuery):
    await _ensure_callback_user(callback)
    if not await _check_access(callback.from_user.id):
        await _deny_access_callback(callback)
        return

    try:
        token_id = int(callback.data.rsplit(":", 1)[1])
    except ValueError:
        await callback.answer("Некорректный token id.", show_alert=True)
        return

    rendered = await _render_token_view_message(
        callback.message,
        callback.from_user.id,
        token_id,
    )
    if not rendered:
        await callback.answer("Токен не найден.", show_alert=True)
        return
    await callback.answer()


@dp.callback_query(F.data.startswith("token:start:"))
async def on_token_start(callback: CallbackQuery):
    await _ensure_callback_user(callback)
    if not await _check_access(callback.from_user.id):
        await _deny_access_callback(callback)
        return

    try:
        token_id = int(callback.data.rsplit(":", 1)[1])
    except ValueError:
        await callback.answer("Некорректный token id.", show_alert=True)
        return

    token_row = await db.get_token(token_id)
    user_row = await db.get_user(callback.from_user.id)
    if not token_row or token_row["user_id"] != callback.from_user.id or not user_row:
        await callback.answer("Токен не найден.", show_alert=True)
        return

    success, msg = await _start_sniper_process(user_row, token_row)
    await callback.answer(msg, show_alert=not success)
    await _render_token_view_message(callback.message, callback.from_user.id, token_id)


@dp.callback_query(F.data.startswith("token:stop:"))
async def on_token_stop(callback: CallbackQuery):
    await _ensure_callback_user(callback)
    if not await _check_access(callback.from_user.id):
        await _deny_access_callback(callback)
        return

    try:
        token_id = int(callback.data.rsplit(":", 1)[1])
    except ValueError:
        await callback.answer("Некорректный token id.", show_alert=True)
        return

    token_row = await db.get_token(token_id)
    if not token_row or token_row["user_id"] != callback.from_user.id:
        await callback.answer("Токен не найден.", show_alert=True)
        return

    await _stop_single_token(token_id, "Остановлен пользователем")
    await callback.answer("Токен остановлен.")
    await _render_token_view_message(callback.message, callback.from_user.id, token_id)


@dp.callback_query(F.data.startswith("token:delete:"))
async def on_token_delete(callback: CallbackQuery):
    await _ensure_callback_user(callback)
    if not await _check_access(callback.from_user.id):
        await _deny_access_callback(callback)
        return

    try:
        token_id = int(callback.data.rsplit(":", 1)[1])
    except ValueError:
        await callback.answer("Некорректный token id.", show_alert=True)
        return

    token_row = await db.get_token(token_id)
    if not token_row or token_row["user_id"] != callback.from_user.id:
        await callback.answer("Токен не найден.", show_alert=True)
        return

    await _stop_single_token(token_id, "Токен удалён")
    await db.delete_access_token(token_id, callback.from_user.id)
    await callback.answer("Токен удалён.")
    await _render_tokens_message(callback.message, callback.from_user.id)


@dp.callback_query(F.data == "admin:panel")
async def on_admin_panel(callback: CallbackQuery):
    await _ensure_callback_user(callback)
    if not _is_admin(callback.from_user.id):
        await callback.answer("Нет доступа.", show_alert=True)
        return

    await _render_admin_panel_message(callback.message)
    await callback.answer()


@dp.callback_query(F.data == "admin:users")
async def on_admin_users(callback: CallbackQuery):
    await _ensure_callback_user(callback)
    if not _is_admin(callback.from_user.id):
        await callback.answer("Нет доступа.", show_alert=True)
        return

    await _render_admin_users_message(callback.message)
    await callback.answer()


@dp.callback_query(F.data == "admin:user:add")
async def on_admin_user_add(callback: CallbackQuery, state: FSMContext):
    await _ensure_callback_user(callback)
    if not _is_admin(callback.from_user.id):
        await callback.answer("Нет доступа.", show_alert=True)
        return

    await state.set_state(Form.waiting_for_access_user_id)
    await callback.message.answer(
        "Введите Telegram ID пользователя, которому нужно выдать доступ."
    )
    await callback.answer()


@dp.callback_query(F.data.startswith("admin:user:view:"))
async def on_admin_user_view(callback: CallbackQuery):
    await _ensure_callback_user(callback)
    if not _is_admin(callback.from_user.id):
        await callback.answer("Нет доступа.", show_alert=True)
        return

    try:
        user_id = int(callback.data.rsplit(":", 1)[1])
    except ValueError:
        await callback.answer("Некорректный TG ID.", show_alert=True)
        return

    rendered = await _render_admin_user_message(callback.message, user_id)
    if not rendered:
        await callback.answer("Пользователь не найден.", show_alert=True)
        return
    await callback.answer()


@dp.callback_query(F.data.startswith("admin:user:allow:"))
async def on_admin_user_allow(callback: CallbackQuery):
    await _ensure_callback_user(callback)
    if not _is_admin(callback.from_user.id):
        await callback.answer("Нет доступа.", show_alert=True)
        return

    try:
        user_id = int(callback.data.rsplit(":", 1)[1])
    except ValueError:
        await callback.answer("Некорректный TG ID.", show_alert=True)
        return

    await db.allow_user(user_id, callback.from_user.id)
    await callback.answer("Доступ выдан.")
    await _render_admin_user_message(callback.message, user_id)


@dp.callback_query(F.data.startswith("admin:user:revoke:"))
async def on_admin_user_revoke(callback: CallbackQuery):
    await _ensure_callback_user(callback)
    if not _is_admin(callback.from_user.id):
        await callback.answer("Нет доступа.", show_alert=True)
        return

    try:
        user_id = int(callback.data.rsplit(":", 1)[1])
    except ValueError:
        await callback.answer("Некорректный TG ID.", show_alert=True)
        return

    await _stop_user_snipers(user_id, "Доступ отозван админом")
    await db.revoke_user(user_id)
    await callback.answer("Доступ снят.")
    await _render_admin_user_message(callback.message, user_id)


@dp.callback_query(F.data.startswith("confirm:"))
async def on_confirm_payment(callback: CallbackQuery):
    await _ensure_callback_user(callback)
    if not await _check_access(callback.from_user.id):
        await _deny_access_callback(callback)
        return

    parsed = _parse_callback_payload("confirm:", callback.data)
    if not parsed:
        await callback.answer("Некорректные данные подтверждения.", show_alert=True)
        return

    token_id, payment_id = parsed
    sniper = _resolve_callback_sniper(callback.from_user.id, token_id)
    if not sniper:
        await callback.answer(
            "Снайпер для этого токена не активен.",
            show_alert=True,
        )
        return

    await callback.answer("Отправляю подтверждение...")
    success, msg = await sniper.confirm_payment(payment_id)
    if success:
        release_pending_payment(callback.from_user.id, payment_id)
        await callback.message.edit_caption(
            caption=callback.message.caption + "\n\n<b>Оплата подтверждена!</b>",
            parse_mode="HTML",
        )
    else:
        await callback.message.reply(
            f"<b>Ошибка подтверждения:</b> {msg}\n"
            "Попробуйте подтвердить вручную в CryptoBot.",
            parse_mode="HTML",
        )


@dp.callback_query(F.data.startswith("cancel:"))
async def on_cancel_payment(callback: CallbackQuery):
    await _ensure_callback_user(callback)
    if not await _check_access(callback.from_user.id):
        await _deny_access_callback(callback)
        return

    parsed = _parse_callback_payload("cancel:", callback.data)
    if not parsed:
        await callback.answer("Некорректные данные отмены.", show_alert=True)
        return

    token_id, payment_id = parsed
    sniper = _resolve_callback_sniper(callback.from_user.id, token_id)
    if not sniper:
        await callback.answer("Снайпер для этого токена не активен.", show_alert=True)
        return

    try:
        async with sniper.session.post(
            f"https://{config.TARGET_HOST}/internal/v1/p2c/payments/{payment_id}/cancel",
            json={"reason": "bank"},
            proxy=sniper.proxy,
            timeout=5,
        ) as r:
            if r.status == 200:
                release_pending_payment(callback.from_user.id, payment_id)
                await callback.answer("Платёж отменён.")
                await callback.message.edit_caption(
                    caption=callback.message.caption + "\n\n<b>Платёж отменён.</b>",
                    parse_mode="HTML",
                )
            else:
                await callback.answer(
                    f"Ошибка отмены ({r.status})",
                    show_alert=True,
                )
    except Exception as e:
        await callback.answer(f"Ошибка: {e}", show_alert=True)


async def on_startup():
    await db.connect()
    await db.ensure_admins(config.ADMIN_IDS)
    runners = await db.get_active_runners()
    logger.info(f"Восстанавливаем {len(runners)} снайперов...")
    for runner in runners:
        user_row = await db.get_user(runner["user_id"])
        if user_row:
            asyncio.create_task(_start_sniper_process(user_row, runner))


async def on_shutdown():
    active_items = list(active_snipers.items())
    active_snipers.clear()
    bot_obj = None
    for _, data in active_items:
        if bot_obj is None:
            bot_obj = data["bot_obj"]
        await data["bot_obj"].stop(reason="Перезагрузка/Остановка", silent=True)
    if bot_obj and active_items:
        await bot_obj.send_notification(
            "<b>Снайпер остановлен!</b>\nПричина: Перезагрузка/Остановка"
        )
    await db.close()


def _freeze_startup_heap() -> None:
    """Move every object alive at startup to GC's permanent generation.
    Subsequent gc.collect() cycles will only walk the (small) hot heap,
    cutting GC pause p99 from ~1.5 ms to <0.1 ms on a sniper-shaped heap.
    """
    try:
        gc.collect()
        gc.freeze()
        # Bump gen0 threshold so we collect less often during hot bursts.
        g0, g1, g2 = gc.get_threshold()
        gc.set_threshold(max(g0 * 4, 4000), g1, g2)
        logger.info(f"GC frozen ({len(gc.get_objects())} objects perm-gen)")
    except Exception as e:
        logger.warning(f"gc.freeze() failed: {e}")


async def main():
    scheduler = AsyncIOScheduler(timezone="Europe/Moscow")
    scheduler.add_job(_send_daily_reports, "cron", hour=0, minute=0)
    scheduler.start()

    dp.startup.register(on_startup)
    dp.shutdown.register(on_shutdown)
    _freeze_startup_heap()
    await dp.start_polling(bot)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except (KeyboardInterrupt, SystemExit):
        logger.info("Бот остановлен.")
