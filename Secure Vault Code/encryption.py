"""Envelope encryption.
 - A fresh AES-256-GCM data key encrypts every note (done in the app).
 - That data key is wrapped (RSA-OAEP-256) by an RSA key that NEVER leaves Key Vault.
 - Only the wrapped key + ciphertext + nonce are stored in SQL.
"""
import base64
import os
from functools import lru_cache

from azure.keyvault.keys.crypto import CryptographyClient, KeyWrapAlgorithm
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from keyvault import _credential


@lru_cache(maxsize=1)
def _crypto_client():
    key_id = os.environ.get("KEY_VAULT_KEY_ID")
    if not key_id:
        raise RuntimeError("App setting KEY_VAULT_KEY_ID is missing.")
    return CryptographyClient(key_id, credential=_credential())


def encrypt_content(plaintext: str) -> dict:
    if not plaintext:
        raise ValueError("Content must not be empty.")
    data_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    ciphertext = AESGCM(data_key).encrypt(nonce, plaintext.encode("utf-8"), None)
    wrapped = _crypto_client().wrap_key(KeyWrapAlgorithm.rsa_oaep_256, data_key)
    b64 = lambda b: base64.b64encode(b).decode("ascii")
    return {
        "encrypted_content": b64(ciphertext),
        "nonce": b64(nonce),
        "wrapped_key": b64(wrapped.encrypted_key),
    }


def decrypt_content(encrypted_content: str, nonce: str, wrapped_key: str) -> str:
    # unwrap ALWAYS happens inside Key Vault -> shows up in Key Vault audit logs
    data_key = _crypto_client().unwrap_key(
        KeyWrapAlgorithm.rsa_oaep_256, base64.b64decode(wrapped_key)
    ).key
    plain = AESGCM(data_key).decrypt(
        base64.b64decode(nonce), base64.b64decode(encrypted_content), None
    )
    return plain.decode("utf-8")
