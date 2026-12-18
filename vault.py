# Documentation references:
# base64: https://docs.python.org/3.12/library/base64.html
# json: https://docs.python.org/3.12/library/json.html
# os: https://docs.python.org/3.12/library/os.html
# secrets: https://docs.python.org/3.12/library/secrets.html
# pathlib: https://docs.python.org/3.12/library/pathlib.html
# tempfile: https://docs.python.org/3.12/library/tempfile.html
# cryptography exceptions: https://cryptography.io/en/stable/exceptions/
# filelock: https://py-filelock.readthedocs.io/en/latest/

import base64
import json
import os
from secrets import compare_digest
from pathlib import Path
from tempfile import NamedTemporaryFile

from cryptography.exceptions import InvalidTag
from filelock import FileLock, Timeout

from crypto import NONCE_SIZE, SALT_SIZE, decrypt, derive_key, encrypt


MIN_MASTER_PASSWORD_LENGTH = 10


class VaultError(Exception):
    pass


class Vault:
    def __init__(self, path: Path):
        self.path = path
        self.entries = []
        self._last_saved = None

    def create(self, master_password: str):
        self._validate_master_password(master_password)
        if self.path.exists():
            raise VaultError("The vault already exists. Unlock it with your master password.")
        salt = os.urandom(SALT_SIZE)
        self._save([], salt, derive_key(master_password, salt))

    @staticmethod
    def _validate_master_password(password):
        if len(password) < MIN_MASTER_PASSWORD_LENGTH or not password.strip():
            raise VaultError(f"Master password must be at least {MIN_MASTER_PASSWORD_LENGTH} characters.")

    def open(self, master_password: str):
        raw = self.path.read_bytes()
        try:
            document = json.loads(raw)
            if document["version"] != 1:
                raise VaultError("This vault file version is unsupported.")
            salt = base64.b64decode(document["salt"], validate=True)
            nonce = base64.b64decode(document["nonce"], validate=True)
            ciphertext = base64.b64decode(document["ciphertext"], validate=True)
            if len(salt) != SALT_SIZE or len(nonce) != NONCE_SIZE:
                raise ValueError("Invalid salt or nonce length")
            key = derive_key(master_password, salt)
            entries = json.loads(decrypt(key, nonce, ciphertext))
            self._validate_entries(entries)
        except InvalidTag as error:
            raise VaultError("Incorrect master password or damaged vault file.") from error
        except (KeyError, TypeError, ValueError) as error:
            raise VaultError("The vault file is damaged.") from error
        self.entries = entries
        self._salt = salt
        self._key = key
        self._last_saved = raw

    def save(self, entries):
        self._save(entries, self._salt, self._key)

    def change_master_password(self, current_password, new_password):
        if self._last_saved is None:
            raise VaultError("Unlock the vault first.")
        self._validate_master_password(new_password)
        if not compare_digest(derive_key(current_password, self._salt), self._key):
            raise VaultError("Incorrect current master password.")
        salt = os.urandom(SALT_SIZE)
        self._save(self.entries, salt, derive_key(new_password, salt))

    def _save(self, entries, salt, key):
        self._validate_entries(entries)
        nonce = os.urandom(NONCE_SIZE)
        plaintext = json.dumps(entries, ensure_ascii=False)
        ciphertext = encrypt(key, nonce, plaintext.encode("utf-8"))
        raw = json.dumps({
            "version": 1,
            "salt": base64.b64encode(salt).decode("ascii"),
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        }).encode("utf-8")

        try:
            with FileLock(str(self.path) + ".lock", timeout=0):
                current = self.path.read_bytes() if self.path.exists() else None
                if current != self._last_saved:
                    raise VaultError("The file has changed. Reopen the vault.")
                self._replace_file(raw)
        except Timeout as error:
            raise VaultError("The vault is busy. Try again.") from error

        self._last_saved = raw
        self.entries = entries
        self._salt = salt
        self._key = key

    @staticmethod
    def _validate_entries(entries):
        if not isinstance(entries, list):
            raise ValueError("Expected a list of entries.")
        required = {"id", "service", "username", "password"}
        optional = {"website", "notes", "updated_at", "favorite"}
        ids = set()
        for entry in entries:
            if not isinstance(entry, dict) or not required <= entry.keys() <= required | optional:
                raise ValueError("Invalid entry format.")
            if any(not isinstance(entry.get(field, ""), str) for field in (required | optional) - {"favorite"}):
                raise ValueError("Entry fields must be strings.")
            if not isinstance(entry.get("favorite", False), bool):
                raise ValueError("Favorite must be true or false.")
            if not entry["service"].strip() or not entry["password"]:
                raise ValueError("Enter a service name and password.")
            if not entry["id"] or entry["id"] in ids:
                raise ValueError("Invalid entry ID.")
            ids.add(entry["id"])

    def _replace_file(self, raw: bytes):
        with NamedTemporaryFile(dir=self.path.parent, suffix=".vault.tmp", delete=False) as file:
            temp_path = Path(file.name)
        try:
            with temp_path.open("wb") as file:
                file.write(raw)
                file.flush()
                os.fsync(file.fileno())
            os.replace(temp_path, self.path)
        finally:
            temp_path.unlink(missing_ok=True)
