# Documentation references:
# base64: https://docs.python.org/3.12/library/base64.html
# json: https://docs.python.org/3.12/library/json.html
# pathlib: https://docs.python.org/3.12/library/pathlib.html
# tempfile: https://docs.python.org/3.12/library/tempfile.html
# unittest: https://docs.python.org/3.12/library/unittest.html
# unittest.mock: https://docs.python.org/3.12/library/unittest.mock.html
# Test data: synthetic, created for WardBox.

import base64
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from vault import Vault, VaultError


class VaultTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "vault.enc"
        self.password = "test-only master password"
        self.entry = {
            "id": "demo", "service": "Test service \U0001F512",
            "username": "student@example.invalid", "password": "fake-demo-password",
        }

    def open_vault(self):
        vault = Vault(self.path)
        vault.open(self.password)
        return vault

    def test_save_and_open_after_restart(self):
        vault = Vault(self.path)
        vault.create(self.password)
        vault.save([self.entry])
        self.assertNotIn(self.entry["password"].encode(), self.path.read_bytes())
        opened = self.open_vault()
        self.assertEqual(opened.entries, [self.entry])
        edited = self.entry.copy()
        edited["password"] = "changed-demo-password"
        edited["website"] = "https://example.invalid"
        edited["notes"] = "Demo note"
        edited["updated_at"] = "2026-12-16"
        edited["favorite"] = True
        opened.save([edited])
        self.assertNotIn(b"Demo note", self.path.read_bytes())
        self.assertEqual(self.open_vault().entries, [edited])
        opened.save([])
        self.assertEqual(self.open_vault().entries, [])

    def test_wrong_password_cannot_open_or_change_file(self):
        Vault(self.path).create(self.password)
        original = self.path.read_bytes()
        with self.assertRaises(VaultError):
            Vault(self.path).open("wrong password")
        self.assertEqual(self.path.read_bytes(), original)

    def test_modified_ciphertext_cannot_open(self):
        Vault(self.path).create(self.password)
        document = json.loads(self.path.read_bytes())
        ciphertext = bytearray(base64.b64decode(document["ciphertext"]))
        ciphertext[0] ^= 1
        document["ciphertext"] = base64.b64encode(ciphertext).decode("ascii")
        self.path.write_text(json.dumps(document), encoding="utf-8")
        with self.assertRaises(VaultError):
            Vault(self.path).open(self.password)

    def test_invalid_file_format_is_rejected(self):
        self.path.write_bytes(b"invalid vault")
        with self.assertRaises(VaultError):
            Vault(self.path).open(self.password)

    def test_save_rotates_nonce_and_rejects_a_stale_session(self):
        vault = Vault(self.path)
        vault.create(self.password)
        stale_session = self.open_vault()
        initial_nonce = json.loads(self.path.read_bytes())["nonce"]
        vault.save([self.entry])
        new_file = self.path.read_bytes()
        self.assertNotEqual(initial_nonce, json.loads(new_file)["nonce"])
        with self.assertRaises(VaultError):
            stale_session.save([])
        self.assertEqual(self.path.read_bytes(), new_file)

    def test_create_does_not_replace_an_existing_file(self):
        Vault(self.path).create(self.password)
        original = self.path.read_bytes()
        with self.assertRaises(VaultError):
            Vault(self.path).create("different password")
        self.assertEqual(self.path.read_bytes(), original)

    def test_master_password_minimum_length(self):
        vault = Vault(self.path)
        for password in ("123456789", " " * 10):
            with self.assertRaises(VaultError):
                vault.create(password)
            self.assertFalse(self.path.exists())
        vault.create("1234567890")
        Vault(self.path).open("1234567890")

    def test_change_master_password(self):
        vault = Vault(self.path)
        vault.create(self.password)
        vault.save([self.entry])
        original = json.loads(self.path.read_bytes())
        stale_session = self.open_vault()
        new_password = "new test master password"
        vault.change_master_password(self.password, new_password)
        current = json.loads(self.path.read_bytes())
        self.assertNotEqual(original["salt"], current["salt"])
        self.assertNotEqual(original["nonce"], current["nonce"])
        with self.assertRaises(VaultError):
            self.open_vault()
        with self.assertRaises(VaultError):
            stale_session.save([])
        opened = Vault(self.path)
        opened.open(new_password)
        self.assertEqual(opened.entries, [self.entry])
        vault.save([])
        opened.open(new_password)
        self.assertEqual(opened.entries, [])

    def test_reject_invalid_password_change(self):
        vault = Vault(self.path)
        vault.create(self.password)
        original = self.path.read_bytes()
        for current, new in (("wrong password", "new test password"), (self.password, "short")):
            with self.assertRaises(VaultError):
                vault.change_master_password(current, new)
            self.assertEqual(self.path.read_bytes(), original)

    def test_password_change_write_failure(self):
        vault = Vault(self.path)
        vault.create(self.password)
        original = self.path.read_bytes()
        with patch.object(vault, "_replace_file", side_effect=OSError):
            with self.assertRaises(OSError):
                vault.change_master_password(self.password, "new test password")
        self.assertEqual(self.path.read_bytes(), original)
        vault.save([self.entry])
        self.assertEqual(self.open_vault().entries, [self.entry])

    def test_stale_session_cannot_change_password(self):
        vault = Vault(self.path)
        vault.create(self.password)
        stale = self.open_vault()
        vault.save([self.entry])
        original = self.path.read_bytes()
        with self.assertRaises(VaultError):
            stale.change_master_password(self.password, "new test password")
        self.assertEqual(self.path.read_bytes(), original)

    def test_existing_short_password_can_be_changed(self):
        vault = Vault(self.path)
        with patch("vault.MIN_MASTER_PASSWORD_LENGTH", 1):
            vault.create("old")
        vault.open("old")
        vault.change_master_password("old", "new test password")
        vault.open("new test password")


if __name__ == "__main__":
    unittest.main()
