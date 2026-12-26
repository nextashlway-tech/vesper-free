"""Regression tests for separate Basic and VSP catalogs."""

import hashlib
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
import io

MODULE_TEST_ROOT = Path(tempfile.mkdtemp(prefix="vesperdash-catalog-module-"))
os.environ["VESPERDASH_DATA"] = str(MODULE_TEST_ROOT / "data")
sys.path.insert(0, str(Path(__file__).resolve().parent))
import server  # noqa: E402

server.app.config.update(TESTING=True)


class CatalogModeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="vesperdash-catalog-test-")
        self.root = Path(self.temp.name)
        self.data = self.root / "data"
        self.patchers = [
            patch.object(server, "DATA", self.data),
            patch.object(server, "PATCH_DIR", self.data / "patches"),
            patch.object(server, "IMAGE_DIR", self.data / "images"),
            patch.object(server, "DB", self.data / "vesperdash.sqlite3"),
            patch.object(server, "ADMIN_TOKEN", "test-catalog-admin-token"),
        ]
        for patcher in self.patchers:
            patcher.start()
        server._DB_INITIALIZED.clear()
        self.client = server.app.test_client()
        self.admin_headers = {"X-Admin-Token": "test-catalog-admin-token"}

    def tearDown(self):
        server._DB_INITIALIZED.clear()
        for patcher in reversed(self.patchers):
            patcher.stop()
        self.temp.cleanup()

    def upload(self, mode, payload, patch_id="shared-id"):
        return self.client.post(
            "/api/admin/patches",
            headers=self.admin_headers,
            data={
                "id": patch_id,
                "name": f"{mode.upper()} test patch",
                "category": "aim",
                "game": "max",
                "bundle_id": "com.dts.freefiremax",
                "version": "1.0",
                "catalog_mode": mode,
                "file": (io.BytesIO(b"3105PATCH\x00" + payload), f"{mode}.3105"),
            },
            content_type="multipart/form-data",
        )

    def client_headers(self):
        token = "test-catalog-client-token"
        conn = server.db()
        conn.execute(
            "INSERT INTO client_sessions(token_hash,license_hash,device_hash,expires_at) VALUES(?,?,?,?)",
            (
                hashlib.sha256(token.encode()).hexdigest(),
                "test-license-hash",
                "test-device-hash",
                int(time.time()) + 3600,
            ),
        )
        conn.commit()
        conn.close()
        return {"Authorization": f"Bearer {token}"}

    def test_same_id_can_exist_in_both_modes_and_admin_crud_is_scoped(self):
        basic = self.upload("basic", b"basic-package")
        vsp = self.upload("vsp", b"vsp-package")
        self.assertEqual(basic.status_code, 201, basic.get_data(as_text=True))
        self.assertEqual(vsp.status_code, 201, vsp.get_data(as_text=True))
        basic_patch = basic.get_json()["patch"]
        vsp_patch = vsp.get_json()["patch"]
        self.assertEqual(basic_patch["catalog_mode"], "basic")
        self.assertEqual(vsp_patch["catalog_mode"], "vsp")

        basic_path = server.PATCH_DIR / basic_patch["stored_filename"]
        vsp_path = server.PATCH_DIR / "vsp" / vsp_patch["stored_filename"]
        self.assertEqual(basic_path.read_bytes(), b"3105PATCH\x00basic-package")
        self.assertEqual(vsp_path.read_bytes(), b"3105PATCH\x00vsp-package")

        basic_list = self.client.get("/api/admin/patches", headers=self.admin_headers).get_json()["patches"]
        vsp_list = self.client.get("/api/admin/patches?catalog_mode=vsp", headers=self.admin_headers).get_json()["patches"]
        self.assertEqual([item["catalog_mode"] for item in basic_list], ["basic"])
        self.assertEqual([item["catalog_mode"] for item in vsp_list], ["vsp"])

        state = self.client.post(
            "/api/admin/patches/shared-id/state?catalog_mode=vsp",
            headers=self.admin_headers,
            json={"enabled": False},
        )
        self.assertEqual(state.status_code, 200)
        self.assertFalse(state.get_json()["patch"]["enabled"])
        self.assertTrue(self.client.get("/api/admin/patches", headers=self.admin_headers).get_json()["patches"][0]["enabled"])

        removed = self.client.delete("/api/admin/patches/shared-id?catalog_mode=vsp", headers=self.admin_headers)
        self.assertEqual(removed.status_code, 200)
        self.assertTrue(basic_path.exists())
        self.assertFalse(vsp_path.exists())

    def test_client_manifest_and_download_urls_keep_catalog_mode(self):
        self.upload("basic", b"basic-package")
        self.upload("vsp", b"vsp-package")
        headers = self.client_headers()

        basic_manifest = self.client.get("/api/patches", headers=headers)
        vsp_manifest = self.client.get("/api/patches?catalog_mode=vsp", headers=headers)
        self.assertEqual(basic_manifest.status_code, 200)
        self.assertEqual(vsp_manifest.status_code, 200)
        basic_item = basic_manifest.get_json()["patches"][0]
        vsp_item = vsp_manifest.get_json()["patches"][0]
        self.assertEqual(basic_item["catalog_mode"], "basic")
        self.assertEqual(vsp_item["catalog_mode"], "vsp")
        self.assertIn("catalog_mode=basic", basic_item["download_url"])
        self.assertIn("catalog_mode=vsp", vsp_item["download_url"])

        basic_file = self.client.get(basic_item["download_url"], headers=headers)
        vsp_file = self.client.get(vsp_item["download_url"], headers=headers)
        self.assertEqual(basic_file.data, b"3105PATCH\x00basic-package")
        self.assertEqual(vsp_file.data, b"3105PATCH\x00vsp-package")
        basic_file.close()
        vsp_file.close()

    def test_legacy_database_migrates_existing_rows_to_basic(self):
        legacy_db = self.root / "legacy.sqlite3"
        conn = sqlite3.connect(legacy_db)
        conn.execute("""CREATE TABLE patches (
            id TEXT PRIMARY KEY, name TEXT NOT NULL, owner TEXT NOT NULL DEFAULT 'vesper', category TEXT NOT NULL DEFAULT 'aim', game TEXT NOT NULL,
            bundle_id TEXT NOT NULL, target_path TEXT NOT NULL, target_paths TEXT NOT NULL DEFAULT '[]', filename TEXT NOT NULL,
            stored_filename TEXT NOT NULL, sha256 TEXT NOT NULL, size INTEGER NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1, paused INTEGER NOT NULL DEFAULT 0,
            version TEXT NOT NULL, image_filename TEXT NOT NULL DEFAULT '', status_text TEXT NOT NULL DEFAULT 'NO STATUS', sort_order INTEGER NOT NULL DEFAULT 1000, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
        )""")
        conn.execute(
            "INSERT INTO patches(id,name,owner,category,game,bundle_id,target_path,target_paths,filename,stored_filename,sha256,size,version,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            ("legacy", "Legacy patch", "vesper", "aim", "normal", "com.dts.freefireth", "", "[]", "legacy.3105", "legacy-hash.3105", "abc", 14, "1.0", 1, 1),
        )
        conn.commit()
        conn.close()

        with patch.object(server, "DB", legacy_db):
            server._DB_INITIALIZED.clear()
            migrated = server.db()
            row = migrated.execute("SELECT catalog_mode FROM patches WHERE id='legacy'").fetchone()
            pk_columns = [item["name"] for item in sorted(migrated.execute("PRAGMA table_info(patches)"), key=lambda item: item["pk"]) if item["pk"]]
            migrated.close()
        self.assertEqual(row["catalog_mode"], "basic")
        self.assertEqual(pk_columns, ["id", "owner", "catalog_mode"])


if __name__ == "__main__":
    unittest.main()
