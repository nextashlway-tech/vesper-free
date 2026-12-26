# VSP RESELLERS Bot — setup (rewritten from scratch)

A fresh, simple invite-only reseller bot named **VSP RESELLERS**. It replaces
the old `vesper_reseller_bot.py` (which had username/password login, Stars
packages and a lot of machinery). The new bot has none of that: the Telegram
ID *is* the identity, resellers spend credit balance, and the admin controls
prices, packs and stock from inline buttons.

- Code: `vsp_resellers_bot.py` (single file, `python-telegram-bot` + `cryptography`)
- Service: `vsp-resellers-bot.service`
- Env file: `/etc/vesperdash-reseller-bot.env` (same variable names — only the
  token changes to the NEW bot's token; do **not** set `RESELLER_BOT_DB` there)
- Database: `/var/lib/vesperdash-reseller-bot/vsp_resellers.sqlite3` (**new and
  separate** — the old bot's `reseller.sqlite3` has different tables and is
  never touched by this bot)
- Keys are Fernet-encrypted at rest in `vsp_resellers.fernet` next to the database.

> The old bot file stays in the repo but is no longer deployed. Its database
> and keys are untouched. Stop the old service before starting the new one
> (two bots cannot poll with different tokens at the same time only if they
> share a token — they don't — but running both would confuse resellers).

## Plans and default prices (editable in the admin panel)

| Plan | Pack 1 | Pack 2 (+0.25) |
|------|--------|----------------|
| 1 day | 0.10 | 0.35 |
| 7 days | 0.40 | 0.65 |
| 15 days | 0.60 | 0.85 |
| Monthly (30 days) | 0.90 | 1.15 |

Prices are stored in integer cents and can be changed per pack/plan at any
time from **🏷 Prices**. Each reseller is assigned a pack by the admin;
purchases always use the current price of that reseller's pack.

## Create the bot (2 minutes, in Telegram)

1. Open `@BotFather`, send `/newbot`, name it **VSP RESELLERS**, pick a
   username ending in `bot` (e.g. `vesper_resellers_bot`).
2. Copy the token BotFather gives you. Keep it private — never paste it
   into GitHub or a chat.
3. Optional logo/description: `/setuserpic` for the photo,
   `/setdescription` for the text, `/setabouttext` for the short bio.

## Configure the VPS (edit the file on the VPS itself, no paste from chat)

```bash
sudo nano /etc/vesperdash-reseller-bot.env
```

Keep these lines (replace the token with the NEW bot's token). If the file
contains a `RESELLER_BOT_DB=` line from the old bot, **delete that line** —
the new service sets its own database path, and the old path points at the
old bot's database:

```text
RESELLER_BOT_TOKEN=PASTE_NEW_BOTFATHER_TOKEN_HERE
RESELLER_ADMIN_ID=YOUR_NUMERIC_TELEGRAM_ID
```

```bash
sudo chown root:root /etc/vesperdash-reseller-bot.env
sudo chmod 0600 /etc/vesperdash-reseller-bot.env
```

## Install the dependency and the service

First deploy the updated repo files onto the VPS (copy at least
`vesperdash/vsp_resellers_bot.py` and `vesperdash/vsp-resellers-bot.service`
into `/opt/vesperdash/app/` — `deploy.sh` only copies `server.py`, so copy
these two files by hand or with your usual deploy), then:

```bash
/opt/vesperdash/venv/bin/pip install -r /opt/vesperdash/app/requirements-reseller-bot.txt
sudo install -m 0644 /opt/vesperdash/app/vsp-resellers-bot.service /etc/systemd/system/vsp-resellers-bot.service
sudo systemctl daemon-reload
sudo systemctl stop vesper-reseller-bot 2>/dev/null || true
sudo systemctl enable --now vsp-resellers-bot
sudo systemctl status vsp-resellers-bot --no-pager
```

## How it works

**Admin (you)** — open the bot and press Start. You get the admin panel:

- **➕ Add reseller** — send the reseller's numeric Telegram ID. Only IDs you
  add can buy; everyone else sees an invite-only message.
- **💰 Add balance** — send `TELEGRAM_ID AMOUNT` (e.g. `123456789 10.00`).
  The reseller is notified of the top-up.
- **🎁 Assign pack** — choose Pack 1 or Pack 2 for a reseller.
- **🔑 Add keys (text)** — pick a plan (send 1 / 7 / 15 / 30), then paste keys, one per
  line, up to **100000 at a time**.
- **📄 Add keys (.txt file)** — pick a plan, then send a `.txt` file with one
  key per line, up to **100000 keys**. Invalid lines are ignored and reported,
  duplicates are skipped.
- **🏷 Prices** — tap any pack/plan line and send the new price.
- **📦 Stock / 👥 Resellers / 🧾 Last sales** — overviews.

**Reseller** — opens the bot, presses Start, sees their balance and the plan
buttons with prices from *their* pack. Tapping a plan buys one key: the price
is deducted atomically, the key is marked sold and delivered in the chat, and
you (the admin) get a notification **without** the key itself. If the balance
is too low or the plan is out of stock, the bot says so and nothing is charged.

`/balance` shows the current balance. `/cancel` aborts any admin input flow.

## Backups

Back up the whole state directory together:

```bash
sudo tar czf ~/vsp-resellers-backup.tgz -C /var/lib/vesperdash-reseller-bot .
```

You need both `vsp_resellers.sqlite3` and `vsp_resellers.fernet` — without the Fernet
key the stored keys cannot be decrypted.
