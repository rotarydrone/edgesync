from __future__ import annotations

import base64
import hashlib
import hmac
import struct
from dataclasses import dataclass
from typing import Any, Iterable

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.padding import PKCS7

from .proto import edge_sync_pb2 as pb
from .sync_client import SyncPage, iter_entities, unb64


PBKDF2_SALT = bytes.fromhex("c7cafb23ec2a9d4c035a90aeed8ba498")
PASSPHRASE_SCRYPT = 2


class DecryptionError(RuntimeError):
    pass


@dataclass(frozen=True)
class NigoriKey:
    encryption_key: bytes
    mac_key: bytes

    def __post_init__(self) -> None:
        if len(self.encryption_key) != 16 or len(self.mac_key) != 16:
            raise ValueError("Nigori V1 requires two 16-byte keys")

    @property
    def name(self) -> str:
        stream = struct.pack(">II", 4, 1) + struct.pack(">I", 10) + b"nigori-key"
        padder = PKCS7(128).padder()
        padded = padder.update(stream) + padder.finalize()
        cipher = Cipher(algorithms.AES(self.encryption_key), modes.CBC(b"\0" * 16))
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(padded) + encryptor.finalize()
        return base64.b64encode(ciphertext + hmac.new(self.mac_key, ciphertext, hashlib.sha256).digest()).decode("ascii")


def derive_pbkdf2(passphrase: str) -> NigoriKey:
    password = passphrase.encode("utf-8")
    return NigoriKey(
        hashlib.pbkdf2_hmac("sha1", password, PBKDF2_SALT, 1003, 16),
        hashlib.pbkdf2_hmac("sha1", password, PBKDF2_SALT, 1004, 16),
    )


def derive_keystore_nigori_key(keystore_key: bytes) -> NigoriKey:
    """Derive the Nigori key that a Chromium keystore key unlocks.

    Confirmed by static RE of Edge (``keystore_keys_cryptographer.cc`` ->
    ``Nigori::CreateByDerivation`` PBKDF2 path) and byte-for-byte against a
    controlled owner capture: the passphrase is the **base64 encoding** of the
    raw keystore-key bytes, run through the same PBKDF2-HMAC-SHA1 derivation as
    any Nigori key (salt ``PBKDF2_SALT``, 1003 iterations for the encryption
    key, 1004 for the MAC key). The resulting key name matches the capture's
    ``encryption_keybag``/``keystore_decryptor_token`` ``key_name``.
    """
    return derive_pbkdf2(base64.b64encode(keystore_key).decode("ascii"))


def keyring_from_keystore_keys(keys: Iterable[bytes]) -> dict[str, NigoriKey]:
    result: dict[str, NigoriKey] = {}
    for keystore_key in keys:
        key = derive_keystore_nigori_key(keystore_key)
        result[key.name] = key
    return result


def derive_scrypt(passphrase: str, salt_base64: str) -> NigoriKey:
    salt = unb64(salt_base64)
    material = hashlib.scrypt(
        passphrase.encode("utf-8"), salt=salt, n=8192, r=8, p=11,
        maxmem=64 * 1024 * 1024, dklen=32,
    )
    return NigoriKey(material[:16], material[16:])


def decrypt_v1(key: NigoriKey, blob: bytes) -> bytes:
    if len(blob) < 64 or (len(blob) - 48) % 16:
        raise DecryptionError("Invalid Nigori V1 blob length")
    iv, ciphertext, supplied_mac = blob[:16], blob[16:-32], blob[-32:]
    expected_with_iv = hmac.new(key.mac_key, blob[:-32], hashlib.sha256).digest()
    expected_legacy = hmac.new(key.mac_key, ciphertext, hashlib.sha256).digest()
    if not (hmac.compare_digest(supplied_mac, expected_with_iv) or
            hmac.compare_digest(supplied_mac, expected_legacy)):
        raise DecryptionError("Nigori HMAC verification failed (wrong key or corrupt data)")
    cipher = Cipher(algorithms.AES(key.encryption_key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = PKCS7(128).unpadder()
    try:
        return unpadder.update(padded) + unpadder.finalize()
    except ValueError as error:
        raise DecryptionError("Nigori PKCS#7 padding is invalid") from error


def decrypt_encrypted_data(keyring: dict[str, NigoriKey], encrypted: pb.EncryptedData) -> bytes:
    if encrypted.blob_v2:
        raise DecryptionError("Nigori V2 blob found; this PoC currently implements V1 only")
    key_name = encrypted.key_name
    if key_name not in keyring:
        raise DecryptionError(f"Nigori key {key_name!r} is absent from the keyring")
    return decrypt_v1(keyring[key_name], unb64(encrypted.blob))


def keyring_from_encryption_keys(message: pb.EncryptionKeys) -> dict[str, NigoriKey]:
    result = {}
    for item in message.key:
        key = NigoriKey(item.encryption_key, item.mac_key)
        result[key.name] = key
    return result


def keyring_for_capture(
    pages: Iterable[SyncPage],
    passphrase: str | None = None,
    supplied: dict[str, NigoriKey] | None = None,
    keystore_keys: Iterable[bytes] | None = None,
) -> dict[str, NigoriKey]:
    pages = list(pages)
    # Keystore keys (e.g. recovered from AADRM for an Entra account) derive the
    # Nigori key that unwraps the keybag; keep them available as candidates.
    bootstrap = keyring_from_keystore_keys(keystore_keys or [])
    keyring = dict(supplied or {})
    keyring.update(bootstrap)
    nigori_entities = list(iter_entities(pages, 47745))
    if passphrase is not None:
        if not nigori_entities:
            raise DecryptionError("No Nigori entity exists in this capture")
        specifics = nigori_entities[-1].specifics.nigori
        if specifics.custom_passphrase_key_derivation_method == PASSPHRASE_SCRYPT:
            outer = derive_scrypt(
                passphrase, specifics.custom_passphrase_key_derivation_salt
            )
        else:
            outer = derive_pbkdf2(passphrase)
        keyring[outer.name] = outer

    for page in pages:
        for raw_keys in page.response.get_updates.encryption_keys:
            message = pb.EncryptionKeys()
            message.ParseFromString(raw_keys)
            keyring.update(keyring_from_encryption_keys(message))

    for entity in nigori_entities:
        encrypted = entity.specifics.nigori.encryption_keybag
        if not encrypted.blob and not encrypted.blob_v2:
            continue
        # The keybag is wrapped with an account/passphrase/keystore key, not
        # necessarily with one of the data keys it contains.
        candidates = {**bootstrap, **(keyring if supplied is None else dict(supplied))}
        if passphrase is not None:
            outer = derive_scrypt(
                passphrase,
                entity.specifics.nigori.custom_passphrase_key_derivation_salt,
            ) if entity.specifics.nigori.custom_passphrase_key_derivation_method == PASSPHRASE_SCRYPT else derive_pbkdf2(passphrase)
            candidates = {outer.name: outer, **candidates}
        plaintext = decrypt_encrypted_data(candidates, encrypted)
        message = pb.EncryptionKeys()
        try:
            message.ParseFromString(plaintext)
        except Exception as error:
            raise DecryptionError("Decrypted keybag is not EncryptionKeys") from error
        keyring.update(keyring_from_encryption_keys(message))
    return keyring


def decrypt_passwords(
    pages: Iterable[SyncPage], keyring: dict[str, NigoriKey]
) -> list[dict[str, Any]]:
    output = []
    for entity in iter_entities(pages, 45873):
        record: dict[str, Any] = {
            "id": entity.id_string,
            "version": entity.version,
            "deleted": entity.deleted,
        }
        if entity.deleted:
            output.append(record)
            continue
        encrypted = entity.specifics.password.encrypted
        plaintext = decrypt_encrypted_data(keyring, encrypted)
        password = pb.PasswordSpecificsData()
        try:
            password.ParseFromString(plaintext)
        except Exception as error:
            raise DecryptionError(
                f"Password entity {entity.id_string!r} is not PasswordSpecificsData"
            ) from error
        for field in (
            "signon_realm", "origin", "action", "username_element",
            "username_value", "password_element", "password_value",
            "display_name", "federation_url",
        ):
            record[field] = getattr(password, field)
        for field in (
            "scheme", "type", "times_used", "blacklisted", "date_created",
            "date_last_used", "date_password_modified_windows_epoch_micros",
        ):
            record[field] = getattr(password, field)
        output.append(record)
    return output
