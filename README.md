# WardBox

WardBox is a local password manager built in Python for our Foundations of Cybersecurity course. It stores login credentials in an encrypted file on the user's computer. No database or internet connection is required to use the vault.

## Features

- Create, edit, delete and search password entries.
- Generate random 20-character passwords.
- Automatically clear copied credentials from the clipboard after a selected delay.
- Open and export encrypted vault files (`.enc`).
- Change the master password.

## Installation

Python 3.12 is required. Run the following commands in PowerShell from the project folder:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

On the first launch, create a master password with at least 10 characters. The application creates `vault.enc` in the project folder. To open a previously saved vault, click **Open file (.enc)** and enter its master password.

## How it works

The master password and a random salt are used by Argon2id to derive a 256-bit encryption key. The password entries are converted to JSON and encrypted using AES-256-GCM. A new nonce is generated every time the vault is saved.

The master password is not stored in the file. Changing it re-encrypts the vault with a new salt and key. Previously exported copies still require the password used when they were exported. There is no master password recovery.

## Project structure

- `app.py` - graphical interface built with CustomTkinter.
- `vault.py` - vault operations, validation and encrypted file storage.
- `crypto.py` - key derivation, encryption and decryption.
- `tests/test_vault.py` - unit tests for vault operations and security checks.
- `examples/sample_entries.json` - fictional credentials for manual testing.
- `requirements.txt` - project dependencies.

## Tests

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

The tests use temporary vaults and cover saving, reopening, invalid passwords, modified ciphertext and master password changes. They do not modify the user's vault.

## References

- [Python 3.12 documentation](https://docs.python.org/3.12/)
- [CustomTkinter](https://customtkinter.tomschimansky.com/documentation/)
- [Cryptography documentation](https://cryptography.io/en/stable/)
- [RFC 9106 - Argon2](https://www.rfc-editor.org/rfc/rfc9106)
- [FileLock](https://py-filelock.readthedocs.io/en/latest/)
