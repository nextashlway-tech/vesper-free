"""Tests for the VSP RESELLERS bot data layer and helpers."""
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

TEST_ROOT = Path(tempfile.mkdtemp(prefix="vsp-resellers-test-"))
os.environ["RESELLER_BOT_DB"] = str(TEST_ROOT / "reseller.sqlite3")
os.environ["RESELLER_BOT_KEYFILE"] = str(TEST_ROOT / "reseller.fernet")
sys.path.insert(0, str(Path(__file__).resolve().parent))

import vsp_resellers_bot as bot  # noqa: E402


class VspResellersBotTests(unittest.TestCase):
    def setUp(self):
        shutil.rmtree(TEST_ROOT, ignore_errors=True)
        TEST_ROOT.mkdir(parents=True, exist_ok=True)
        bot.DB_PATH = TEST_ROOT / "reseller.sqlite3"
        bot.KEY_PATH = TEST_ROOT / "reseller.fernet"
        bot._fernet = None
        bot.init_db()
        bot.ADMIN_ID = 999999999

    def tearDown(self):
        shutil.rmtree(TEST_ROOT, ignore_errors=True)

    def test_default_prices_both_packs(self):
        self.assertEqual(bot.get_price("pack1", "d1"), 10)
        self.assertEqual(bot.get_price("pack1", "d7"), 40)
        self.assertEqual(bot.get_price("pack1", "d15"), 60)
        self.assertEqual(bot.get_price("pack1", "d31"), 90)
        self.assertEqual(bot.get_price("pack2", "d1"), 35)
        self.assertEqual(bot.get_price("pack2", "d7"), 65)
        self.assertEqual(bot.get_price("pack2", "d15"), 85)
        self.assertEqual(bot.get_price("pack2", "d31"), 115)

    def test_only_added_reseller_can_buy(self):
        status, *_ = bot.buy_key(111111111, "d1")
        self.assertEqual(status, "no_reseller")
        bot.upsert_reseller(111111111, "buyer")
        bot.add_balance(111111111, 1000)
        bot.add_keys("d1", ["KEY-AAAA-1111"])
        status, key, price, balance = bot.buy_key(111111111, "d1")
        self.assertEqual(status, "ok")
        self.assertEqual(key, "KEY-AAAA-1111")
        self.assertEqual(price, 10)
        self.assertEqual(balance, 990)

    def test_pack2_pricing_applies(self):
        bot.upsert_reseller(222222222, "p2buyer")
        self.assertTrue(bot.set_pack(222222222, "pack2"))
        bot.add_balance(222222222, 1000)
        bot.add_keys("d31", ["KEY-MONTH-9999"])
        status, key, price, balance = bot.buy_key(222222222, "d31")
        self.assertEqual(status, "ok")
        self.assertEqual(price, 115)
        self.assertEqual(balance, 885)

    def test_admin_can_deduct_balance(self):
        bot.upsert_reseller(888888888, "deductme")
        bot.add_balance(888888888, 1000)
        status, balance = bot.deduct_balance(888888888, 250)
        self.assertEqual(status, "ok")
        self.assertEqual(balance, 750)
        self.assertEqual(bot.get_reseller(888888888)["balance_cents"], 750)

    def test_deduct_more_than_balance_is_rejected(self):
        bot.upsert_reseller(999888777, "small")
        bot.add_balance(999888777, 100)
        status, balance = bot.deduct_balance(999888777, 250)
        self.assertEqual(status, "insufficient")
        self.assertEqual(balance, 100)
        self.assertEqual(bot.get_reseller(999888777)["balance_cents"], 100)

    def test_deduct_unknown_reseller(self):
        status, balance = bot.deduct_balance(123123123, 100)
        self.assertEqual(status, "no_reseller")
        self.assertEqual(balance, -1)

    def test_insufficient_balance_charges_nothing(self):
        bot.upsert_reseller(333333333, "poor")
        bot.add_balance(333333333, 5)
        bot.add_keys("d1", ["KEY-AAAA-2222"])
        status, key, price, balance = bot.buy_key(333333333, "d1")
        self.assertEqual(status, "insufficient")
        self.assertIsNone(key)
        self.assertEqual(balance, 5)
        self.assertEqual(bot.stock_count("d1"), 1)

    def test_out_of_stock_charges_nothing(self):
        bot.upsert_reseller(444444444, "rich")
        bot.add_balance(444444444, 1000)
        status, key, price, balance = bot.buy_key(444444444, "d7")
        self.assertEqual(status, "no_stock")
        self.assertIsNone(key)
        self.assertEqual(balance, 1000)

    def test_disabled_reseller_cannot_buy(self):
        bot.upsert_reseller(555555555, "off")
        bot.add_balance(555555555, 1000)
        bot.add_keys("d1", ["KEY-AAAA-3333"])
        self.assertTrue(bot.set_enabled(555555555, False))
        status, *_ = bot.buy_key(555555555, "d1")
        self.assertEqual(status, "disabled")

    def test_admin_can_change_price(self):
        bot.set_price("pack1", "d1", 25)
        self.assertEqual(bot.get_price("pack1", "d1"), 25)
        bot.upsert_reseller(666666666, "priced")
        bot.add_balance(666666666, 100)
        bot.add_keys("d1", ["KEY-AAAA-4444"])
        status, key, price, balance = bot.buy_key(666666666, "d1")
        self.assertEqual(status, "ok")
        self.assertEqual(price, 25)
        self.assertEqual(balance, 75)

    def test_add_keys_dedupes(self):
        added, skipped = bot.add_keys("d7", ["KEY-BBBB-1111", "KEY-BBBB-1111", "KEY-BBBB-2222"])
        self.assertEqual(added, 2)
        self.assertEqual(bot.stock_count("d7"), 2)
        added2, skipped2 = bot.add_keys("d7", ["KEY-BBBB-1111"])
        self.assertEqual(added2, 0)
        self.assertEqual(skipped2, 1)

    def test_keys_are_encrypted_at_rest(self):
        bot.add_keys("d1", ["SECRETKEY12345"])
        conn = bot.db()
        try:
            row = conn.execute("SELECT cipher FROM keys").fetchone()
        finally:
            conn.close()
        self.assertNotIn("SECRETKEY12345", row["cipher"])

    def test_parse_amount_cents(self):
        self.assertEqual(bot.parse_amount_cents("10"), 1000)
        self.assertEqual(bot.parse_amount_cents("10.5"), 1050)
        self.assertEqual(bot.parse_amount_cents("0.10"), 10)
        self.assertEqual(bot.parse_amount_cents("0,25"), 25)
        self.assertIsNone(bot.parse_amount_cents("abc"))
        self.assertIsNone(bot.parse_amount_cents("1.234"))
        self.assertIsNone(bot.parse_amount_cents("-5"))

    def test_parse_plan_token(self):
        self.assertEqual(bot.parse_plan_token("1"), "d1")
        self.assertEqual(bot.parse_plan_token("7 days"), None)
        self.assertEqual(bot.parse_plan_token("15"), "d15")
        self.assertEqual(bot.parse_plan_token("31"), "d31")
        self.assertEqual(bot.parse_plan_token("30"), "d31")
        self.assertEqual(bot.parse_plan_token("monthly"), "d31")
        self.assertEqual(bot.parse_plan_token("month"), "d31")

    def test_extract_keys_from_txt(self):
        text = "KEY-ONE-1111\n\nKEY-TWO-2222,\n  KEY-THREE-3333  \n"
        self.assertEqual(bot.extract_keys(text), ["KEY-ONE-1111", "KEY-TWO-2222", "KEY-THREE-3333"])

    def test_over_500_keys_in_one_batch(self):
        self.assertGreaterEqual(bot.MAX_KEYS_PER_UPLOAD, 100000)
        keys = [f"KEY-BATCH-{i:04d}" for i in range(600)]
        added, skipped = bot.add_keys("d1", keys)
        self.assertEqual(added, 600)
        self.assertEqual(bot.stock_count("d1"), 600)

    def test_buy_is_atomic_no_double_charge(self):
        bot.upsert_reseller(777777777, "atomic")
        bot.add_balance(777777777, 1000)
        bot.add_keys("d1", ["KEY-ATOM-1111"])
        status, key, price, balance = bot.buy_key(777777777, "d1")
        self.assertEqual(status, "ok")
        self.assertEqual(key, "KEY-ATOM-1111")
        self.assertEqual(balance, 990)
        # Second buy: stock is gone, so nothing more is charged.
        status2, key2, price2, balance2 = bot.buy_key(777777777, "d1")
        self.assertEqual(status2, "no_stock")
        self.assertIsNone(key2)
        self.assertEqual(balance2, 990)

    def test_admin_guard(self):
        self.assertTrue(bot.is_admin(999999999))
        self.assertFalse(bot.is_admin(111111111))

    def test_bulk_buy_ok_charges_total_once(self):
        bot.upsert_reseller(121212121, "bulkbuyer")
        bot.add_balance(121212121, 1000)
        bot.add_keys("d7", [f"KEY-BULK-{i:04d}" for i in range(5)])
        status, keys, unit, total, balance, available = bot.buy_keys(121212121, "d7", 3)
        self.assertEqual(status, "ok")
        self.assertEqual(len(keys), 3)
        self.assertEqual(unit, 40)
        self.assertEqual(total, 120)
        self.assertEqual(balance, 880)
        self.assertEqual(bot.stock_count("d7"), 2)

    def test_bulk_buy_insufficient_balance_charges_nothing(self):
        bot.upsert_reseller(343434343, "bulkpoor")
        bot.add_balance(343434343, 100)
        bot.add_keys("d7", [f"KEY-BULK-{i:04d}" for i in range(5)])
        status, keys, unit, total, balance, available = bot.buy_keys(343434343, "d7", 3)
        self.assertEqual(status, "insufficient")
        self.assertEqual(keys, [])
        self.assertEqual(total, 120)
        self.assertEqual(balance, 100)
        self.assertEqual(bot.stock_count("d7"), 5)

    def test_bulk_buy_not_enough_stock_charges_nothing(self):
        bot.upsert_reseller(565656565, "bulkstock")
        bot.add_balance(565656565, 100000)
        bot.add_keys("d7", ["KEY-BULK-0001", "KEY-BULK-0002"])
        status, keys, unit, total, balance, available = bot.buy_keys(565656565, "d7", 5)
        self.assertEqual(status, "no_stock")
        self.assertEqual(keys, [])
        self.assertEqual(available, 2)
        self.assertEqual(balance, 100000)
        self.assertEqual(bot.stock_count("d7"), 2)

    def test_bulk_buy_requires_added_reseller(self):
        status, *_ = bot.buy_keys(787878787, "d1", 2)
        self.assertEqual(status, "no_reseller")


if __name__ == "__main__":
    unittest.main()
