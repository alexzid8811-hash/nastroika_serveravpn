"""Offline checks for the installer; no root, VPS or network required."""
import base64
import hashlib
import json
import re
import sqlite3
import tempfile
import unittest
from pathlib import Path
from contextlib import closing
from unittest.mock import patch
from urllib.parse import urlencode

import install
import migration

ROOT = Path(__file__).resolve().parents[1]


class InstallerTests(unittest.TestCase):
    def test_bootstrap_checksums(self):
        for checksum, name in re.findall(
                r"^([a-f0-9]{64})  (\S+)$",
                (ROOT / "install.sh").read_text(encoding="utf-8"), re.MULTILINE):
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), checksum, name)

    def test_latest_release_rejects_prerelease(self):
        with patch.object(install, "github_json", return_value={"tag_name": "v3.12.0", "prerelease": False}):
            self.assertEqual(install.stable_release("MHSanaei/3x-ui")["tag_name"], "v3.12.0")
        with patch.object(install, "github_json", return_value={"tag_name": "v3.12.0", "prerelease": True}):
            with self.assertRaises(install.InstallError):
                install.stable_release("MHSanaei/3x-ui")

    def test_subscription_checks_path(self):
        path = "/assets/0123456789abcdef/"
        query = urlencode({"type": "xhttp", "security": "reality", "pbk": "key",
                           "sid": "id", "sni": "www.pinterest.com", "path": path})
        links = [f"vless://uuid@new.example.com:{p}?{query}" for p in (14443, 24443)]
        body = base64.b64encode("\n".join(links).encode())
        headers = {"Routing": "route", "Routing-Enable": "true"}
        self.assertEqual(install.verify_subscription("new.example.com", [14443, 24443],
                         "uuid", "route", headers, body, path), links)
        with self.assertRaises(install.InstallError):
            install.verify_subscription("new.example.com", [14443, 24443],
                                        "uuid", "route", headers, body, "/wrong/")

    def test_prepare_preserves_source_and_credentials(self):
        with tempfile.TemporaryDirectory() as directory:
            src = Path(directory) / "source.sqlite3"
            dst = Path(directory) / "prepared.sqlite3"
            with closing(sqlite3.connect(src)) as db, db:
                db.executescript("""
                    CREATE TABLE settings (id INTEGER PRIMARY KEY, key TEXT UNIQUE, value TEXT);
                    CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT);
                    CREATE TABLE clients (id INTEGER PRIMARY KEY, uuid TEXT, sub_id TEXT);
                    CREATE TABLE api_tokens (id INTEGER PRIMARY KEY, name TEXT);
                    CREATE TABLE inbounds (id INTEGER PRIMARY KEY, port INTEGER,
                        protocol TEXT, listen TEXT, stream_settings TEXT, settings TEXT,
                        enable INTEGER, share_addr_strategy TEXT, share_addr TEXT);
                    INSERT INTO users VALUES (1,'oldadmin','password-hash');
                    INSERT INTO clients VALUES (1,'old-uuid','old-sub-id');
                    INSERT INTO api_tokens VALUES (1,'old-token');
                    INSERT INTO settings (key,value) VALUES ('webPort','40104'),('subPort','2096'),
                        ('subPath','/sub/'),('webBasePath','/panel/'),('subEnable','true'),
                        ('subRoutingRules','old-routing'),('subEnableRouting','true');
                """)
                for port, path in [(14443, "/api/v1"), (24443, "/existing/")]:
                    stream = {"network": "xhttp", "security": "reality",
                              "xhttpSettings": {"path": path, "mode": "auto"},
                              "realitySettings": {"target": "www.pinterest.com:443",
                                                  "privateKey": "old-key", "shortIds": ["1234"]}}
                    db.execute("INSERT INTO inbounds (port,protocol,listen,stream_settings,settings,"
                               "enable,share_addr_strategy,share_addr) VALUES (?,?,?,?,?,?,?,?)",
                               (port, "vless", "198.51.100.1", json.dumps(stream), "{}",
                                1, "custom", "old.example.com"))
            original = src.read_bytes()
            options = {"domain": "new.example.com", "ip": "203.0.113.1"}
            with patch.object(install, "check_reality_host"):
                expected = migration.prepare(install, src, dst, options)
            self.assertEqual(original, src.read_bytes())
            self.assertEqual(expected["clients"], {("old-uuid", "old-sub-id")})
            self.assertEqual(expected["paths"][24443], "/existing/")
            self.assertRegex(expected["paths"][14443], r"^/assets/[a-f0-9]{24}/$")
            with closing(sqlite3.connect(dst)) as db:
                self.assertEqual(db.execute("SELECT username,password FROM users").fetchone(),
                                 ("oldadmin", "password-hash"))
                self.assertEqual(db.execute("SELECT COUNT(*) FROM api_tokens").fetchone()[0], 0)
                self.assertEqual(db.execute("SELECT value FROM settings WHERE key='subRoutingRules'").fetchone()[0],
                                 "old-routing")
                for address, share, stream in db.execute("SELECT listen,share_addr,stream_settings FROM inbounds"):
                    self.assertEqual((address, share), ("203.0.113.1", "new.example.com"))
                    self.assertEqual(json.loads(stream)["realitySettings"]["privateKey"], "old-key")


if __name__ == "__main__":
    unittest.main()
