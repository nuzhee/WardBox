# Documentation references:
# AES-GCM: https://cryptography.io/en/stable/hazmat/primitives/aead/#cryptography.hazmat.primitives.ciphers.aead.AESGCM
# Argon2id: https://cryptography.io/en/stable/hazmat/primitives/key-derivation-functions/#argon2id
# Argon2id parameters: https://www.rfc-editor.org/rfc/rfc9106#section-4

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id


SALT_SIZE = 16
NONCE_SIZE = 12
VAULT_CONTEXT = b"local-password-manager-v1"


def derive_key(master_password: str, salt: bytes) -> bytes:
    return Argon2id(
        salt=salt, length=32, iterations=3, lanes=4, memory_cost=64 * 1024
    ).derive(master_password.encode("utf-8"))


def encrypt(key: bytes, nonce: bytes, plaintext: bytes) -> bytes:
    return AESGCM(key).encrypt(nonce, plaintext, VAULT_CONTEXT)


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    return AESGCM(key).decrypt(nonce, ciphertext, VAULT_CONTEXT)
