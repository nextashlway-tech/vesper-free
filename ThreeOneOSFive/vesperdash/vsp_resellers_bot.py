#!/usr/bin/env python3
"""VSP RESELLERS — invite-only Telegram reseller bot (rewritten from scratch).

The admin (the Telegram ID in RESELLER_ADMIN_ID) controls everything:
  * adds resellers by their numeric Telegram ID — only those IDs can buy;
  * tops up reseller credit balance;
  * uploads key stock by plan, one key per line, or a whole .txt file
    (up to 100000 keys per upload);
  * sets prices per pack. Two packs ship by default:
      pack1: 1-day 0.10 | 7-day 0.40 | 15-day 0.60 | monthly 0.90
      pack2: pack1 + 0.25 on every plan (0.35 / 0.65 / 0.85 / 1.15)
    The admin picks which pack a reseller is assigned to, and can edit
    any price at any time. Purchases always use the current price.

Resellers buy with their credit balance. On purchase the bot atomically
deducts the price, marks one key sold, delivers it privately, and
notifies the admin (without the key). Keys are Fernet-encrypted at rest.
There is no username/password login: the Telegram ID IS the identity.

Environment (same names as the previous bot, so the VPS env file keeps
working — only the bot token needs to be the new bot's token):
  RESELLER_BOT_TOKEN   token from @BotFather for the VSP RESELLERS bot
  RESELLER_ADMIN_ID    numeric Telegram ID of the admin (you)
  RESELLER_BOT_DB      sqlite path (default .../vsp_resellers.sqlite3)
  RESELLER_BOT_KEYFILE fernet key path (default <db dir>/vsp_resellers.fernet)

The default database is intentionally a NEW file, separate from the old
bot's reseller.sqlite3: the old schema reuses the table names keys/resellers
with different columns, so sharing one file would corrupt both bots.

Run:  python3 vsp_resellers_bot.py   (see vsp-resellers-bot.service)
"""
from __future__ import annotations

import logging
import os
import re
import sqlite3
import threading
import time
from pathlib import Path

from cryptography.fernet import Fernet
try:
    from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update
    from telegram.constants import ParseMode
    from telegram.ext import (
        Application,
        CallbackQueryHandler,
        CommandHandler,
        ContextTypes,
        MessageHandler,
        filters,
    )
    _TELEGRAM_AVAILABLE = True
except ImportError:  # data layer + tests must run without the library
    InlineKeyboardButton = InlineKeyboardMarkup = Update = ParseMode = None  # type: ignore
    Application = CallbackQueryHandler = CommandHandler = ContextTypes = None  # type: ignore
    MessageHandler = filters = None  # type: ignore
    _TELEGRAM_AVAILABLE = False

log = logging.getLogger("vsp-resellers")

BOT_NAME = "VSP RESELLERS"
MAX_KEYS_PER_UPLOAD = 100000
KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9\-_]{3,127}$")

# plan_id -> (label, default days shown to resellers)
PLANS = {
    "d1": "1 day",
    "d7": "7 days",
    "d15": "15 days",
    "d31": "Monthly (30 days)",
}
# pack_id -> label. pack2 defaults to pack1 + 0.25 (editable in admin).
PACKS = {
    "pack1": "Pack 1",
    "pack2": "Pack 2 (+0.25)",
}
DEFAULT_PRICES = {
    "pack1": {"d1": 10, "d7": 40, "d15": 60, "d31": 90},          # cents
    "pack2": {"d1": 35, "d7": 65, "d15": 85, "d31": 115},          # cents
}

ADMIN_ID = 0  # set in main()
DB_PATH = Path(os.environ.get("RESELLER_BOT_DB", "/var/lib/vesperdash-reseller-bot/vsp_resellers.sqlite3"))
KEY_PATH = Path(os.environ.get("RESELLER_BOT_KEYFILE", str(DB_PATH.parent / "vsp_resellers.fernet")))

_lock = threading.Lock()
_fernet = None


def money(cents: int) -> str:
    return f"{cents / 100:.2f}"


def fernet() -> Fernet:
    global _fernet
    if _fernet is None:
        KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
        if KEY_PATH.exists():
            key = KEY_PATH.read_bytes().strip()
        else:
            key = Fernet.generate_key()
            KEY_PATH.write_bytes(key)
            os.chmod(KEY_PATH, 0o600)
        _fernet = Fernet(key)
    return _fernet


def db() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db() -> None:
    conn = db()
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS resellers (
                telegram_id INTEGER PRIMARY KEY,
                username TEXT DEFAULT '',
                balance_cents INTEGER NOT NULL DEFAULT 0,
                pack_id TEXT NOT NULL DEFAULT 'pack1',
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS prices (
                pack_id TEXT NOT NULL,
                plan_id TEXT NOT NULL,
                price_cents INTEGER NOT NULL,
                PRIMARY KEY(pack_id, plan_id)
            );
            CREATE TABLE IF NOT EXISTS keys (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                plan_id TEXT NOT NULL,
                cipher TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'available',
                sold_to INTEGER,
                created_at INTEGER NOT NULL,
                sold_at INTEGER
            );
            CREATE TABLE IF NOT EXISTS purchases (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                telegram_id INTEGER NOT NULL,
                plan_id TEXT NOT NULL,
                pack_id TEXT NOT NULL,
                price_cents INTEGER NOT NULL,
                key_id INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_keys_available ON keys(plan_id, status);
            """
        )
        now = int(time.time())
        for pack_id, plans in DEFAULT_PRICES.items():
            for plan_id, cents in plans.items():
                conn.execute(
                    "INSERT OR IGNORE INTO prices(pack_id, plan_id, price_cents) VALUES(?,?,?)",
                    (pack_id, plan_id, cents),
                )
        conn.commit()
    finally:
        conn.close()


# --------------------------------------------------------------------------
# Data layer (all money is integer cents — no float rounding surprises)
# --------------------------------------------------------------------------

def get_reseller(tid: int):
    conn = db()
    try:
        return conn.execute("SELECT * FROM resellers WHERE telegram_id=?", (tid,)).fetchone()
    finally:
        conn.close()


def upsert_reseller(tid: int, username: str = ""):
    conn = db()
    try:
        conn.execute(
            "INSERT INTO resellers(telegram_id, username, created_at) VALUES(?,?,?) "
            "ON CONFLICT(telegram_id) DO UPDATE SET username=excluded.username",
            (tid, username or "", int(time.time())),
        )
        conn.commit()
    finally:
        conn.close()


def add_balance(tid: int, cents: int) -> int:
    with _lock:
        conn = db()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT balance_cents FROM resellers WHERE telegram_id=?", (tid,)).fetchone()
            if row is None:
                conn.rollback()
                return -1
            new_balance = row["balance_cents"] + cents
            conn.execute("UPDATE resellers SET balance_cents=? WHERE telegram_id=?", (new_balance, tid))
            conn.commit()
            return new_balance
        finally:
            conn.close()


def deduct_balance(tid: int, cents: int):
    """Deduct credit. Returns (status, new_balance).

    status: ok | no_reseller | insufficient (balance never goes below 0,
    and nothing is changed when the amount exceeds the balance).
    """
    if cents <= 0:
        raise ValueError("cents must be positive")
    with _lock:
        conn = db()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT balance_cents FROM resellers WHERE telegram_id=?", (tid,)).fetchone()
            if row is None:
                conn.rollback()
                return ("no_reseller", -1)
            if row["balance_cents"] < cents:
                conn.rollback()
                return ("insufficient", row["balance_cents"])
            new_balance = row["balance_cents"] - cents
            conn.execute("UPDATE resellers SET balance_cents=? WHERE telegram_id=?", (new_balance, tid))
            conn.commit()
            return ("ok", new_balance)
        finally:
            conn.close()


def set_pack(tid: int, pack_id: str) -> bool:
    if pack_id not in PACKS:
        return False
    conn = db()
    try:
        cur = conn.execute("UPDATE resellers SET pack_id=? WHERE telegram_id=?", (pack_id, tid))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def set_enabled(tid: int, enabled: bool) -> bool:
    conn = db()
    try:
        cur = conn.execute("UPDATE resellers SET enabled=? WHERE telegram_id=?", (1 if enabled else 0, tid))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def get_price(pack_id: str, plan_id: str) -> int:
    conn = db()
    try:
        row = conn.execute(
            "SELECT price_cents FROM prices WHERE pack_id=? AND plan_id=?", (pack_id, plan_id)
        ).fetchone()
        return row["price_cents"] if row else DEFAULT_PRICES.get(pack_id, {}).get(plan_id, 0)
    finally:
        conn.close()


def set_price(pack_id: str, plan_id: str, cents: int) -> None:
    conn = db()
    try:
        conn.execute(
            "INSERT INTO prices(pack_id, plan_id, price_cents) VALUES(?,?,?) "
            "ON CONFLICT(pack_id, plan_id) DO UPDATE SET price_cents=excluded.price_cents",
            (pack_id, plan_id, cents),
        )
        conn.commit()
    finally:
        conn.close()


def stock_count(plan_id: str) -> int:
    conn = db()
    try:
        row = conn.execute(
            "SELECT COUNT(*) AS n FROM keys WHERE plan_id=? AND status='available'", (plan_id,)
        ).fetchone()
        return row["n"]
    finally:
        conn.close()


def add_keys(plan_id: str, keys):
    """Insert keys for a plan. Returns (added, skipped_duplicates_or_invalid)."""
    import hashlib

    added = 0
    skipped = 0
    now = int(time.time())
    with _lock:
        conn = db()
        try:
            conn.execute("BEGIN IMMEDIATE")
            # Stored cipher is "<sha256 fingerprint>:<fernet ciphertext>".
            # Fernet ciphertext is randomized per encryption, so duplicates
            # are detected on the fingerprint prefix — both against the
            # existing stock and within this batch.
            existing_fps = {
                r["cipher"].split(":", 1)[0]
                for r in conn.execute("SELECT cipher FROM keys WHERE plan_id=?", (plan_id,))
            }
            for key in keys:
                fp = hashlib.sha256(key.encode()).hexdigest()
                if fp in existing_fps:
                    skipped += 1
                    continue
                existing_fps.add(fp)
                conn.execute(
                    "INSERT INTO keys(plan_id, cipher, created_at) VALUES(?,?,?)",
                    (plan_id, _seal(key, fp), now),
                )
                added += 1
            conn.commit()
        finally:
            conn.close()
    return added, skipped


def _seal(plaintext: str, fingerprint: str) -> str:
    # Store "fingerprint:ciphertext" so duplicates can be detected without
    # decrypting the whole stock, while the key itself stays encrypted.
    return fingerprint + ":" + fernet().encrypt(plaintext.encode()).decode()


def buy_key(tid: int, plan_id: str):
    """Atomically buy one key. Returns (status, key_or_none, price_cents, balance_after).

    status: ok | no_reseller | disabled | no_stock | insufficient
    """
    with _lock:
        conn = db()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM resellers WHERE telegram_id=?", (tid,)).fetchone()
            if row is None:
                conn.rollback()
                return ("no_reseller", None, 0, 0)
            if not row["enabled"]:
                conn.rollback()
                return ("disabled", None, 0, row["balance_cents"])
            pack_id = row["pack_id"]
            prow = conn.execute(
                "SELECT price_cents FROM prices WHERE pack_id=? AND plan_id=?", (pack_id, plan_id)
            ).fetchone()
            price = prow["price_cents"] if prow else DEFAULT_PRICES.get(pack_id, {}).get(plan_id, 0)
            krow = conn.execute(
                "SELECT id, cipher FROM keys WHERE plan_id=? AND status='available' ORDER BY id LIMIT 1",
                (plan_id,),
            ).fetchone()
            if krow is None:
                conn.rollback()
                return ("no_stock", None, price, row["balance_cents"])
            if row["balance_cents"] < price:
                conn.rollback()
                return ("insufficient", None, price, row["balance_cents"])
            now = int(time.time())
            new_balance = row["balance_cents"] - price
            conn.execute("UPDATE resellers SET balance_cents=? WHERE telegram_id=?", (new_balance, tid))
            conn.execute(
                "UPDATE keys SET status='sold', sold_to=?, sold_at=? WHERE id=?",
                (tid, now, krow["id"]),
            )
            conn.execute(
                "INSERT INTO purchases(telegram_id, plan_id, pack_id, price_cents, key_id, created_at) "
                "VALUES(?,?,?,?,?,?)",
                (tid, plan_id, pack_id, price, krow["id"], now),
            )
            conn.commit()
            stored = krow["cipher"]
            cipher = stored.split(":", 1)[1] if ":" in stored else stored
            plaintext = fernet().decrypt(cipher.encode()).decode()
            return ("ok", plaintext, price, new_balance)
        finally:
            conn.close()


def buy_keys(tid: int, plan_id: str, qty: int):
    """Atomically buy `qty` keys of one plan.

    Returns (status, keys_list, unit_price_cents, total_cents, balance_after, stock_available).
    status: ok | no_reseller | disabled | no_stock | insufficient
    On any failure nothing is charged and no key is marked sold.
    """
    if qty <= 0:
        raise ValueError("qty must be positive")
    with _lock:
        conn = db()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM resellers WHERE telegram_id=?", (tid,)).fetchone()
            if row is None:
                conn.rollback()
                return ("no_reseller", [], 0, 0, 0, 0)
            if not row["enabled"]:
                conn.rollback()
                return ("disabled", [], 0, 0, row["balance_cents"], 0)
            pack_id = row["pack_id"]
            prow = conn.execute(
                "SELECT price_cents FROM prices WHERE pack_id=? AND plan_id=?", (pack_id, plan_id)
            ).fetchone()
            price = prow["price_cents"] if prow else DEFAULT_PRICES.get(pack_id, {}).get(plan_id, 0)
            total = price * qty
            krows = conn.execute(
                "SELECT id, cipher FROM keys WHERE plan_id=? AND status='available' ORDER BY id LIMIT ?",
                (plan_id, qty),
            ).fetchall()
            if len(krows) < qty:
                available = conn.execute(
                    "SELECT COUNT(*) AS n FROM keys WHERE plan_id=? AND status='available'", (plan_id,)
                ).fetchone()["n"]
                conn.rollback()
                return ("no_stock", [], price, total, row["balance_cents"], available)
            if row["balance_cents"] < total:
                conn.rollback()
                return ("insufficient", [], price, total, row["balance_cents"], len(krows))
            now = int(time.time())
            new_balance = row["balance_cents"] - total
            conn.execute("UPDATE resellers SET balance_cents=? WHERE telegram_id=?", (new_balance, tid))
            for krow in krows:
                conn.execute(
                    "UPDATE keys SET status='sold', sold_to=?, sold_at=? WHERE id=?",
                    (tid, now, krow["id"]),
                )
                conn.execute(
                    "INSERT INTO purchases(telegram_id, plan_id, pack_id, price_cents, key_id, created_at) "
                    "VALUES(?,?,?,?,?,?)",
                    (tid, plan_id, pack_id, price, krow["id"], now),
                )
            conn.commit()
            plaintexts = []
            for krow in krows:
                stored = krow["cipher"]
                cipher = stored.split(":", 1)[1] if ":" in stored else stored
                plaintexts.append(fernet().decrypt(cipher.encode()).decode())
            return ("ok", plaintexts, price, total, new_balance, len(krows))
        finally:
            conn.close()


def list_resellers():
    conn = db()
    try:
        return conn.execute(
            "SELECT * FROM resellers ORDER BY enabled DESC, telegram_id"
        ).fetchall()
    finally:
        conn.close()


def recent_purchases(limit: int = 10):
    conn = db()
    try:
        return conn.execute(
            "SELECT * FROM purchases ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    finally:
        conn.close()


# --------------------------------------------------------------------------
# Keyboards / formatting
# --------------------------------------------------------------------------

def is_admin(uid) -> bool:
    return uid == ADMIN_ID


def plan_keyboard(pack_id: str):
    rows = []
    for plan_id, label in PLANS.items():
        price = get_price(pack_id, plan_id)
        rows.append([InlineKeyboardButton(f"{label} — {money(price)}", callback_data=f"buy:{plan_id}")])
    rows.append([InlineKeyboardButton("📦 Buy quantity…", callback_data="bulk:menu")])
    return InlineKeyboardMarkup(rows)


def admin_keyboard():
    rows = [
        [InlineKeyboardButton("➕ Add reseller", callback_data="adm:add_reseller"),
         InlineKeyboardButton("💰 Add balance", callback_data="adm:add_balance")],
        [InlineKeyboardButton("➖ Deduct balance", callback_data="adm:deduct_balance")],
        [InlineKeyboardButton("🎁 Assign pack", callback_data="adm:set_pack")],
        [InlineKeyboardButton("🔑 Add keys (text)", callback_data="adm:add_keys_text")],
        [InlineKeyboardButton("📄 Add keys (.txt file)", callback_data="adm:add_keys_file")],
        [InlineKeyboardButton("🏷 Prices", callback_data="adm:prices"),
         InlineKeyboardButton("📦 Stock", callback_data="adm:stock")],
        [InlineKeyboardButton("👥 Resellers", callback_data="adm:list"),
         InlineKeyboardButton("🧾 Last sales", callback_data="adm:sales")],
    ]
    return InlineKeyboardMarkup(rows)


def prices_keyboard():
    rows = []
    for pack_id, pack_label in PACKS.items():
        for plan_id, label in PLANS.items():
            rows.append([InlineKeyboardButton(
                f"{pack_label} · {label}: {money(get_price(pack_id, plan_id))}",
                callback_data=f"adm:price:{pack_id}:{plan_id}",
            )])
    rows.append([InlineKeyboardButton("⬅ Back", callback_data="adm:home")])
    return InlineKeyboardMarkup(rows)


def stock_text() -> str:
    lines = ["📦 <b>Stock</b>"]
    for plan_id, label in PLANS.items():
        lines.append(f"• {label}: {stock_count(plan_id)} available")
    return "\n".join(lines)


def resellers_text() -> str:
    rows = list_resellers()
    if not rows:
        return "No resellers yet. Tap <b>➕ Add reseller</b> and send a Telegram ID."
    lines = ["👥 <b>Resellers</b>"]
    for r in rows:
        name = ("@" + r["username"]) if r["username"] else ""
        state = "✅" if r["enabled"] else "🚫"
        lines.append(
            f"{state} <code>{r['telegram_id']}</code> {name} — {money(r['balance_cents'])} · {PACKS.get(r['pack_id'], r['pack_id'])}"
        )
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Conversation state (admin multi-step flows, kept in memory per admin chat)
# --------------------------------------------------------------------------

_pending = {}  # admin_id -> {"step": str, "pack": str, "plan": str}


def set_pending(uid, **kw):
    _pending[uid] = kw


def clear_pending(uid):
    _pending.pop(uid, None)


# --------------------------------------------------------------------------
# Handlers
# --------------------------------------------------------------------------

async def start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user = update.effective_user
    if user is None:
        return
    if is_admin(user.id):
        await update.message.reply_text(
            f"👑 <b>{BOT_NAME}</b> — admin panel\n\n"
            "Everything is controlled from here:\n"
            "• Add resellers by Telegram ID (only they can buy)\n"
            "• Top up their balance\n"
            "• Upload key stock by text or .txt file (max 100000 per upload)\n"
            "• Edit pack prices and assign packs\n"
            "• Watch stock and last sales\n\n"
            "Tip: set the bot photo and description in @BotFather "
            "(<code>/setuserpic</code>, <code>/setdescription</code>).",
            parse_mode=ParseMode.HTML,
            reply_markup=admin_keyboard(),
        )
        return
    reseller = get_reseller(user.id)
    if reseller is None or not reseller["enabled"]:
        await update.message.reply_text(
            "🔒 <b>VSP RESELLERS</b> is invite-only.\n"
            "Send your numeric Telegram ID to the admin to request access."
        )
        return
    upsert_reseller(user.id, user.username or "")
    pack_id = reseller["pack_id"]
    await update.message.reply_text(
        f"👋 Welcome to <b>{BOT_NAME}</b>\n"
        f"Balance: <b>{money(reseller['balance_cents'])}</b> · {PACKS.get(pack_id, pack_id)}\n\n"
        "Choose a plan:",
        parse_mode=ParseMode.HTML,
        reply_markup=plan_keyboard(pack_id),
    )


async def balance_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user = update.effective_user
    reseller = get_reseller(user.id) if user else None
    if reseller is None:
        await update.message.reply_text("🔒 Invite-only. Send your Telegram ID to the admin.")
        return
    await update.message.reply_text(
        f"Balance: <b>{money(reseller['balance_cents'])}</b> · {PACKS.get(reseller['pack_id'], reseller['pack_id'])}",
        parse_mode=ParseMode.HTML,
    )


async def buy_callback(update: Update, context: ContextTypes.DEFAULT_TYPE):
    query = update.callback_query
    await query.answer()
    user = query.from_user
    plan_id = query.data.split(":", 1)[1]
    status, key, price, balance = buy_key(user.id, plan_id)
    label = PLANS.get(plan_id, plan_id)
    if status == "ok":
        await query.message.reply_text(
            f"✅ <b>{label}</b> key — {money(price)}\n"
            f"Balance left: <b>{money(balance)}</b>\n\n"
            f"<code>{key}</code>",
            parse_mode=ParseMode.HTML,
        )
        # Notify admin WITHOUT the key itself.
        try:
            who = f"@{user.username}" if user.username else str(user.id)
            buyer = get_reseller(user.id)
            pack_label = PACKS.get(buyer["pack_id"], "") if buyer else ""
            await context.bot.send_message(
                ADMIN_ID,
                f"🧾 Sale: {who} ({user.id}) bought {label} for {money(price)} "
                f"({pack_label}). "
                f"Balance left {money(balance)}.",
            )
        except Exception:
            log.exception("failed to notify admin of sale")
    elif status == "insufficient":
        await query.message.reply_text(
            f"❌ Not enough balance for {label} ({money(price)}).\n"
            f"Your balance: {money(balance)}. Ask the admin to top you up."
        )
    elif status == "no_stock":
        await query.message.reply_text(f"❌ {label} is out of stock right now. Tell the admin.")
    elif status == "disabled":
        await query.message.reply_text("🚫 Your access is disabled. Contact the admin.")
    else:
        await query.message.reply_text("🔒 Invite-only. Send your Telegram ID to the admin.")


async def _deliver_keys_text(update, context, keys, label, total, balance):
    """Send bought keys to the reseller as text, chunked for Telegram limits."""
    body = "\n".join(keys)
    header = (
        f"✅ <b>{label}</b> × {len(keys)} keys — total {money(total)}\n"
        f"Balance left: <b>{money(balance)}</b>\n\n"
    )
    if len(header) + len(body) <= 4000:
        await update.message.reply_text(header + f"<code>{body}</code>", parse_mode=ParseMode.HTML)
        return
    await update.message.reply_text(
        f"✅ <b>{label}</b> × {len(keys)} keys — total {money(total)}\n"
        f"Balance left: <b>{money(balance)}</b>\n"
        "Sending in parts…",
        parse_mode=ParseMode.HTML,
    )
    chunk = []
    chunk_len = 0
    for key in keys:
        if chunk_len + len(key) + 1 > 4000 and chunk:
            await update.message.reply_text(f"<code>{chr(10).join(chunk)}</code>", parse_mode=ParseMode.HTML)
            chunk, chunk_len = [], 0
        chunk.append(key)
        chunk_len += len(key) + 1
    if chunk:
        await update.message.reply_text(f"<code>{chr(10).join(chunk)}</code>", parse_mode=ParseMode.HTML)


async def bulk_callback(update: Update, context: ContextTypes.DEFAULT_TYPE):
    query = update.callback_query
    await query.answer()
    user = query.from_user
    data = query.data or ""
    parts = data.split(":")

    if data == "bulk:menu":
        reseller = get_reseller(user.id)
        if reseller is None or not reseller["enabled"]:
            await query.message.reply_text("🔒 Invite-only or disabled. Contact the admin.")
            return
        rows = []
        for plan_id, label in PLANS.items():
            price = get_price(reseller["pack_id"], plan_id)
            rows.append([InlineKeyboardButton(
                f"{label} — {money(price)} each",
                callback_data=f"bulk:plan:{plan_id}",
            )])
        rows.append([InlineKeyboardButton("⬅ Back", callback_data="bulk:back")])
        await query.message.reply_text(
            f"📦 <b>Buy quantity</b> — balance: <b>{money(reseller['balance_cents'])}</b>\nChoose a plan:",
            parse_mode=ParseMode.HTML,
            reply_markup=InlineKeyboardMarkup(rows),
        )
        return

    if data == "bulk:back":
        reseller = get_reseller(user.id)
        if reseller is None or not reseller["enabled"]:
            await query.message.reply_text("🔒 Invite-only or disabled. Contact the admin.")
            return
        clear_pending(user.id)
        await query.message.reply_text(
            f"👋 Balance: <b>{money(reseller['balance_cents'])}</b> · {PACKS.get(reseller['pack_id'], reseller['pack_id'])}\nChoose a plan:",
            parse_mode=ParseMode.HTML,
            reply_markup=plan_keyboard(reseller["pack_id"]),
        )
        return

    if len(parts) == 3 and parts[0] == "bulk" and parts[1] == "plan":
        plan_id = parts[2]
        reseller = get_reseller(user.id)
        if reseller is None or not reseller["enabled"]:
            await query.message.reply_text("🔒 Invite-only or disabled. Contact the admin.")
            return
        set_pending(user.id, step="bulk_qty", plan=plan_id)
        label = PLANS.get(plan_id, plan_id)
        price = get_price(reseller["pack_id"], plan_id)
        await query.message.reply_text(
            f"📦 <b>{label}</b> — {money(price)} each.\n"
            "Send the quantity (just the number, e.g. <code>25</code>), or /cancel.",
            parse_mode=ParseMode.HTML,
        )
        return

    if len(parts) == 4 and parts[0] == "bulk" and parts[1] == "confirm":
        plan_id, qty_raw = parts[2], parts[3]
        try:
            qty = int(qty_raw)
        except ValueError:
            await query.message.reply_text("Invalid quantity. Start again with 📦 Buy quantity…")
            return
        clear_pending(user.id)
        status, keys, unit, total, balance, available = buy_keys(user.id, plan_id, qty)
        label = PLANS.get(plan_id, plan_id)
        if status == "ok":
            await _deliver_keys_text(query, context, keys, label, total, balance)
            try:
                who = f"@{user.username}" if user.username else str(user.id)
                buyer = get_reseller(user.id)
                pack_label = PACKS.get(buyer["pack_id"], "") if buyer else ""
                await context.bot.send_message(
                    ADMIN_ID,
                    f"🧾 Bulk sale: {who} ({user.id}) bought {qty} × {label} "
                    f"for {money(total)} ({pack_label}). Balance left {money(balance)}.",
                )
            except Exception:
                log.exception("failed to notify admin of bulk sale")
        elif status == "insufficient":
            await query.message.reply_text(
                f"❌ Not enough balance for {qty} × {label}.\n"
                f"Total needed: {money(total)} · Your balance: {money(balance)}. Nothing was charged."
            )
        elif status == "no_stock":
            await query.message.reply_text(
                f"❌ Only {available} × {label} left in stock (you asked for {qty}). Nothing was charged."
            )
        elif status == "disabled":
            await query.message.reply_text("🚫 Your access is disabled. Contact the admin.")
        else:
            await query.message.reply_text("🔒 Invite-only. Send your Telegram ID to the admin.")
        return


async def handle_reseller_text(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user = update.effective_user
    if user is None:
        return
    if is_admin(user.id):
        await handle_admin_text(update, context)
        return
    state = _pending.get(user.id)
    if not state or state.get("step") != "bulk_qty":
        return
    text = (update.message.text or "").strip()
    if not re.fullmatch(r"\d+", text):
        await update.message.reply_text("Send just the quantity as a number (e.g. 25), or /cancel.")
        return
    qty = int(text)
    if qty <= 0 or qty > MAX_KEYS_PER_UPLOAD:
        await update.message.reply_text(f"Quantity must be between 1 and {MAX_KEYS_PER_UPLOAD}.")
        return
    plan_id = state.get("plan")
    reseller = get_reseller(user.id)
    if reseller is None or not reseller["enabled"]:
        clear_pending(user.id)
        await update.message.reply_text("🔒 Invite-only or disabled. Contact the admin.")
        return
    label = PLANS.get(plan_id, plan_id)
    unit = get_price(reseller["pack_id"], plan_id)
    total = unit * qty
    available = stock_count(plan_id)
    state["step"] = "bulk_confirm"
    state["qty"] = qty
    kb = InlineKeyboardMarkup([[
        InlineKeyboardButton(f"✅ Confirm — pay {money(total)}", callback_data=f"bulk:confirm:{plan_id}:{qty}"),
        InlineKeyboardButton("❌ Cancel", callback_data="bulk:back"),
    ]])
    await update.message.reply_text(
        f"📦 <b>{label}</b> × {qty}\n"
        f"Unit price: {money(unit)} · Total: <b>{money(total)}</b>\n"
        f"Your balance: {money(reseller['balance_cents'])} · Stock: {available}\n\n"
        + ("⚠️ Balance is not enough — confirm will be refused and nothing charged.\n" if reseller["balance_cents"] < total else "")
        + ("⚠️ Not enough stock — confirm will be refused and nothing charged.\n" if available < qty else "")
        + "Confirm?",
        parse_mode=ParseMode.HTML,
        reply_markup=kb,
    )


async def admin_callback(update: Update, context: ContextTypes.DEFAULT_TYPE):
    query = update.callback_query
    user = query.from_user
    if not is_admin(user.id):
        await query.answer("Admins only.", show_alert=True)
        return
    await query.answer()
    data = query.data
    uid = user.id

    if data == "adm:home":
        clear_pending(uid)
        await query.edit_message_text("👑 Admin panel:", reply_markup=admin_keyboard())
    elif data == "adm:add_reseller":
        set_pending(uid, step="add_reseller")
        await query.edit_message_text("Send the reseller's numeric Telegram ID (one number):")
    elif data == "adm:add_balance":
        set_pending(uid, step="add_balance")
        await query.edit_message_text("Send: <code>TELEGRAM_ID AMOUNT</code>\nexample: <code>123456789 10.00</code>", parse_mode=ParseMode.HTML)
    elif data == "adm:deduct_balance":
        set_pending(uid, step="deduct_balance")
        await query.edit_message_text("Send: <code>TELEGRAM_ID AMOUNT</code>\nexample: <code>123456789 5.00</code>\nThe amount is taken from their balance (never below 0).", parse_mode=ParseMode.HTML)
    elif data == "adm:set_pack":
        set_pending(uid, step="set_pack_id")
        await query.edit_message_text("Send the Telegram ID whose pack you want to change:")
    elif data == "adm:add_keys_text":
        set_pending(uid, step="keys_plan_text")
        await query.edit_message_text("Which plan? 1 day / 7 days / 15 days / monthly — send 1 / 7 / 15 / 30:")
    elif data == "adm:add_keys_file":
        set_pending(uid, step="keys_plan_file")
        await query.edit_message_text("Which plan for the .txt file? Send: 1 / 7 / 15 / 30 (monthly)")
    elif data == "adm:prices":
        clear_pending(uid)
        await query.edit_message_text("🏷 <b>Prices</b> — tap a line to change it:", parse_mode=ParseMode.HTML, reply_markup=prices_keyboard())
    elif data.startswith("adm:price:"):
        _, _, pack_id, plan_id = data.split(":")
        set_pending(uid, step="set_price", pack=pack_id, plan=plan_id)
        await query.edit_message_text(
            f"Current: {PACKS[pack_id]} · {PLANS[plan_id]} = <b>{money(get_price(pack_id, plan_id))}</b>\n"
            "Send the new price, e.g. <code>0.45</code>",
            parse_mode=ParseMode.HTML,
        )
    elif data == "adm:stock":
        clear_pending(uid)
        await query.edit_message_text(stock_text(), parse_mode=ParseMode.HTML)
    elif data == "adm:list":
        clear_pending(uid)
        await query.edit_message_text(resellers_text(), parse_mode=ParseMode.HTML)
    elif data == "adm:sales":
        clear_pending(uid)
        rows = recent_purchases(10)
        if not rows:
            await query.edit_message_text("No sales yet.")
        else:
            lines = ["🧾 <b>Last sales</b>"]
            for r in rows:
                lines.append(
                    f"• <code>{r['telegram_id']}</code> {PLANS.get(r['plan_id'], r['plan_id'])} "
                    f"({PACKS.get(r['pack_id'], r['pack_id'])}) — {money(r['price_cents'])}"
                )
            await query.edit_message_text("\n".join(lines), parse_mode=ParseMode.HTML)


def parse_plan_token(text: str):
    t = (text or "").strip().lower()
    mapping = {"1": "d1", "1d": "d1", "d1": "d1", "7": "d7", "7d": "d7", "d7": "d7",
               "15": "d15", "15d": "d15", "d15": "d15", "31": "d31", "31d": "d31", "d31": "d31",
               "30": "d31", "30d": "d31", "monthly": "d31", "month": "d31"}
    return mapping.get(t)


def parse_amount_cents(text: str):
    """Parse '10', '10.5', '10.50' (and comma decimal) into integer cents."""
    t = (text or "").strip().replace(",", ".")
    if not re.fullmatch(r"\d+(\.\d{1,2})?", t):
        return None
    whole, dot, frac = t.partition(".")
    cents = int(whole) * 100
    if dot:
        cents += int((frac + "0")[:2])
    return cents


def extract_keys(text: str):
    """Split pasted text / .txt content into candidate keys."""
    out = []
    for line in (text or "").splitlines():
        token = line.strip().strip(",;")
        if token:
            out.append(token)
    return out


async def handle_admin_text(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user = update.effective_user
    if user is None or not is_admin(user.id):
        return
    state = _pending.get(user.id)
    if not state:
        return
    text = (update.message.text or "").strip()
    step = state.get("step")

    if step == "add_reseller":
        if not re.fullmatch(r"\d{5,15}", text):
            await update.message.reply_text("That is not a numeric Telegram ID. Send it again, or /cancel.")
            return
        tid = int(text)
        if tid == ADMIN_ID:
            await update.message.reply_text("That's you (the admin). Resellers must be other IDs.")
            clear_pending(user.id)
            return
        upsert_reseller(tid)
        clear_pending(user.id)
        await update.message.reply_text(
            f"✅ Reseller <code>{tid}</code> added (Pack 1, balance 0.00).\n"
            "They can now open the bot. Top them up with <b>💰 Add balance</b>.",
            parse_mode=ParseMode.HTML,
            reply_markup=admin_keyboard(),
        )
    elif step == "add_balance":
        parts = text.split()
        if len(parts) != 2 or not re.fullmatch(r"\d{5,15}", parts[0]):
            await update.message.reply_text("Send exactly: <code>TELEGRAM_ID AMOUNT</code> (e.g. 123456789 10.00), or /cancel.", parse_mode=ParseMode.HTML)
            return
        cents = parse_amount_cents(parts[1])
        if cents is None or cents <= 0:
            await update.message.reply_text("Amount must be like 10.00 (max 2 decimals). Try again.")
            return
        tid = int(parts[0])
        if get_reseller(tid) is None:
            upsert_reseller(tid)
        new_balance = add_balance(tid, cents)
        clear_pending(user.id)
        if new_balance < 0:
            await update.message.reply_text("Something went wrong adding the balance.")
            return
        await update.message.reply_text(
            f"✅ Added <b>{money(cents)}</b> to <code>{tid}</code>.\nNew balance: <b>{money(new_balance)}</b>",
            parse_mode=ParseMode.HTML,
            reply_markup=admin_keyboard(),
        )
        try:
            await context.bot.send_message(tid, f"💰 Your balance was topped up. New balance: {money(new_balance)}")
        except Exception:
            pass
    elif step == "deduct_balance":
        parts = text.split()
        if len(parts) != 2 or not re.fullmatch(r"\d{5,15}", parts[0]):
            await update.message.reply_text("Send exactly: <code>TELEGRAM_ID AMOUNT</code> (e.g. 123456789 5.00), or /cancel.", parse_mode=ParseMode.HTML)
            return
        cents = parse_amount_cents(parts[1])
        if cents is None or cents <= 0:
            await update.message.reply_text("Amount must be like 5.00 (max 2 decimals). Try again.")
            return
        tid = int(parts[0])
        status, new_balance = deduct_balance(tid, cents)
        if status == "no_reseller":
            await update.message.reply_text(f"❌ <code>{tid}</code> is not a reseller. Add them first with <b>➕ Add reseller</b>.", parse_mode=ParseMode.HTML)
            return
        if status == "insufficient":
            await update.message.reply_text(
                f"❌ Cannot deduct <b>{money(cents)}</b> from <code>{tid}</code>: balance is only <b>{money(new_balance)}</b>. Nothing changed.",
                parse_mode=ParseMode.HTML,
            )
            return
        clear_pending(user.id)
        await update.message.reply_text(
            f"✅ Deducted <b>{money(cents)}</b> from <code>{tid}</code>.\nNew balance: <b>{money(new_balance)}</b>",
            parse_mode=ParseMode.HTML,
            reply_markup=admin_keyboard(),
        )
        try:
            await context.bot.send_message(tid, f"➖ Your balance was adjusted by the admin. Deducted: {money(cents)}. New balance: {money(new_balance)}")
        except Exception:
            pass
    elif step == "set_pack_id":
        if not re.fullmatch(r"\d{5,15}", text):
            await update.message.reply_text("Send a numeric Telegram ID, or /cancel.")
            return
        state["tid"] = int(text)
        state["step"] = "set_pack_choice"
        kb = InlineKeyboardMarkup([
            [InlineKeyboardButton("Pack 1 (base prices)", callback_data="adm:packchoice:pack1")],
            [InlineKeyboardButton("Pack 2 (+0.25)", callback_data="adm:packchoice:pack2")],
        ])
        await update.message.reply_text(f"Pack for <code>{text}</code>:", parse_mode=ParseMode.HTML, reply_markup=kb)
    elif step == "keys_plan_text":
        plan_id = parse_plan_token(text)
        if not plan_id:
            await update.message.reply_text("Send 1, 7, 15 or 30 (monthly). Or /cancel.")
            return
        state["plan"] = plan_id
        state["step"] = "keys_text"
        await update.message.reply_text(
            f"Plan: <b>{PLANS[plan_id]}</b>. Now paste the keys, one per line "
            f"(max {MAX_KEYS_PER_UPLOAD} at once). Send /cancel to stop.",
            parse_mode=ParseMode.HTML,
        )
    elif step == "keys_plan_file":
        plan_id = parse_plan_token(text)
        if not plan_id:
            await update.message.reply_text("Send 1, 7, 15 or 30 (monthly). Or /cancel.")
            return
        state["plan"] = plan_id
        state["step"] = "keys_file"
        await update.message.reply_text(
            f"Plan: <b>{PLANS[plan_id]}</b>. Now send the .txt file "
            f"(one key per line, max {MAX_KEYS_PER_UPLOAD}).",
            parse_mode=ParseMode.HTML,
        )
    elif step == "keys_text":
        plan_id = state.get("plan")
        candidates = extract_keys(text)
        await _ingest_keys(update, plan_id, candidates)
        clear_pending(user.id)
    elif step == "set_price":
        cents = parse_amount_cents(text)
        if cents is None:
            await update.message.reply_text("Send a price like 0.45 (max 2 decimals), or /cancel.")
            return
        set_price(state["pack"], state["plan"], cents)
        clear_pending(user.id)
        await update.message.reply_text(
            f"✅ {PACKS[state['pack']]} · {PLANS[state['plan']]} set to <b>{money(cents)}</b>",
            parse_mode=ParseMode.HTML,
            reply_markup=admin_keyboard(),
        )


async def _ingest_keys(update: Update, plan_id: str, candidates):
    if not plan_id:
        await update.message.reply_text("No plan selected. Start again from the admin panel.")
        return
    if len(candidates) > MAX_KEYS_PER_UPLOAD:
        await update.message.reply_text(
            f"❌ Too many keys: {len(candidates)} in this upload (max {MAX_KEYS_PER_UPLOAD}).\n"
            "Split the file and send it in batches."
        )
        return
    valid = [k for k in candidates if KEY_RE.fullmatch(k)]
    invalid = len(candidates) - len(valid)
    # Dedupe inside the batch itself.
    seen = set()
    unique = []
    for k in valid:
        if k not in seen:
            seen.add(k)
            unique.append(k)
    added, dup_skipped = add_keys(plan_id, unique)
    total_stock = stock_count(plan_id)
    await update.message.reply_text(
        f"✅ <b>{PLANS[plan_id]}</b>: added <b>{added}</b> keys"
        + (f", skipped {dup_skipped} duplicates" if dup_skipped else "")
        + (f", ignored {invalid} invalid lines" if invalid else "")
        + f".\nStock now: {total_stock}",
        parse_mode=ParseMode.HTML,
        reply_markup=admin_keyboard(),
    )


async def handle_admin_document(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user = update.effective_user
    if user is None or not is_admin(user.id):
        return
    state = _pending.get(user.id)
    if not state or state.get("step") != "keys_file":
        await update.message.reply_text("Pick <b>📄 Add keys (.txt file)</b> first, then send the file.", parse_mode=ParseMode.HTML)
        return
    doc = update.message.document
    if doc is None:
        return
    name = (doc.file_name or "").lower()
    if not (name.endswith(".txt") or (doc.mime_type or "").startswith("text/")):
        await update.message.reply_text("Please send a .txt file (one key per line).")
        return
    if doc.file_size and doc.file_size > 2 * 1024 * 1024:
        await update.message.reply_text("File too large (max 2 MB).")
        return
    try:
        tg_file = await context.bot.get_file(doc.file_id)
        raw = await tg_file.download_as_bytearray()
        text = raw.decode("utf-8", errors="strict")
    except Exception:
        await update.message.reply_text("Could not read that file. Make sure it is plain UTF-8 text.")
        return
    plan_id = state.get("plan")
    clear_pending(user.id)
    await _ingest_keys(update, plan_id, extract_keys(text))


async def pack_choice_callback(update: Update, context: ContextTypes.DEFAULT_TYPE):
    query = update.callback_query
    user = query.from_user
    if not is_admin(user.id):
        await query.answer("Admins only.", show_alert=True)
        return
    await query.answer()
    pack_id = query.data.rsplit(":", 1)[1]
    state = _pending.get(user.id, {})
    tid = state.get("tid")
    if tid is None:
        await query.edit_message_text("Session expired. Start again from <b>🎁 Assign pack</b>.", parse_mode=ParseMode.HTML)
        return
    if get_reseller(tid) is None:
        upsert_reseller(tid)
    ok = set_pack(tid, pack_id)
    clear_pending(user.id)
    await query.edit_message_text(
        f"✅ <code>{tid}</code> is now on <b>{PACKS[pack_id]}</b>." if ok else "Reseller not found.",
        parse_mode=ParseMode.HTML,
        reply_markup=admin_keyboard(),
    )


async def cancel_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user = update.effective_user
    if user:
        clear_pending(user.id)
    await update.message.reply_text("Cancelled.", reply_markup=admin_keyboard() if user and is_admin(user.id) else None)


def main() -> int:
    global ADMIN_ID
    if not _TELEGRAM_AVAILABLE:
        logging.error("python-telegram-bot is not installed. Run: pip install -r requirements-reseller-bot.txt")
        return 2
    token = os.environ.get("RESELLER_BOT_TOKEN", "").strip()
    admin_raw = os.environ.get("RESELLER_ADMIN_ID", "").strip()
    if not token or not admin_raw.isdigit():
        logging.error("Set RESELLER_BOT_TOKEN and RESELLER_ADMIN_ID in the environment (see VSP_RESELLERS_BOT_SETUP.md).")
        return 2
    ADMIN_ID = int(admin_raw)
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(message)s")
    init_db()
    app = Application.builder().token(token).build()
    app.add_handler(CommandHandler("start", start))
    app.add_handler(CommandHandler("balance", balance_cmd))
    app.add_handler(CommandHandler("cancel", cancel_cmd))
    app.add_handler(CallbackQueryHandler(buy_callback, pattern=r"^buy:"))
    app.add_handler(CallbackQueryHandler(bulk_callback, pattern=r"^bulk:"))
    app.add_handler(CallbackQueryHandler(pack_choice_callback, pattern=r"^adm:packchoice:"))
    app.add_handler(CallbackQueryHandler(admin_callback, pattern=r"^adm:"))
    app.add_handler(MessageHandler(filters.Document.ALL, handle_admin_document))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, handle_reseller_text))
    log.info("VSP RESELLERS bot starting (admin=%s, db=%s)", ADMIN_ID, DB_PATH)
    app.run_polling(drop_pending_updates=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
