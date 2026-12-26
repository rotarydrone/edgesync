"""Azure Rights Management (AADRM / MIP) key-delivery path for Entra accounts.

On a fresh Edge sign-in for an Entra (work/school) account, the Chromium sync
*keystore key* is not delivered as a plaintext ``GetKeystoreKeys`` field. Instead
Edge ships it MIP-protected, in-band in the sync feed, as a JSON object::

    {"data": "<base64 AES-CBC4K ciphertext>", "license": "<base64 publishing license>"}

The client sends the publishing ``license`` to the AADRM end-user-license REST
endpoint, receives the AES content key, and decrypts ``data`` to recover the
keystore key(s). Verified end to end against a controlled owner capture:

* ``POST https://api.aadrm.com/my/v2/enduserlicenses`` ->
  ``{"AccessStatus": "AccessGranted", "Key": {"Value": <b64>, "CipherMode":
  "MICROSOFT.CBC4K", "Algorithm": "AES", "Size": 32}}``.
* ``MICROSOFT.CBC4K`` == AES-256-CBC + PKCS#7 with
  ``IV = AES-ECB-encrypt(content_key, b"\\x00" * 16)`` (deterministic from the
  content key; no side-channel IV). The keystore-key payloads are a single
  CBC4K chunk (far under 4096 bytes).
* Plaintext is ``{"creation_time": <float>, "new_key": "<b64, 32 bytes>"}`` for
  the current key, or ``["<b64, 32 bytes>", ...]`` for the prior-keys array.

The recovered keystore key then feeds :func:`edge_sync.nigori.derive_keystore_nigori_key`.

This module performs only owner-authenticated, read-only license reads; it never
writes, grants, or re-issues rights.
"""
from __future__ import annotations

import base64
import json
import re
import secrets
import uuid
from typing import Any, Iterable

import requests
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.padding import PKCS7


AADRM_LICENSE_URL = "https://api.aadrm.com/my/v2/enduserlicenses"
AADRM_SCOPE = "https://aadrm.com/user_impersonation"

EDGE_CLIENT_ID = "ecd6b820-32c2-49b6-98a6-444530e5a77a"
DEFAULT_APP_VERSION = "159.0.4402.72"
# RMS enforces a tenant "device platform" allow-list. Edge identifies as
# WindowsStore via X-Ms-Rms-Platform-Id; omitting it makes RMS classify the
# caller as "Web", which some tenants disable (DevicePlatformDisabledException).
DEFAULT_DEVICE_PLATFORM = "WindowsStore"
DEFAULT_MIP_VERSION = "1.19.0"
DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0"
)


def build_platform_id(
    app_version: str = DEFAULT_APP_VERSION,
    device_platform: str = DEFAULT_DEVICE_PLATFORM,
    os_name: str = "osx",
    os_version: str = "10.0",
    mip_version: str = DEFAULT_MIP_VERSION,
) -> str:
    """The X-Ms-Rms-Platform-Id value Edge sends; DevicePlatform gates access."""
    return (
        f"AppName=Microsoft Edge (stable) (RustyMIP=1);AppVersion={app_version};"
        f"DevicePlatform={device_platform};SDKVersion=4.3;UniqueId={EDGE_CLIENT_ID};"
        f"OsName={os_name};OsVersion={os_version};MipVersion={mip_version};"
    )

# The MIP envelope as it appears verbatim in the sync feed bytes. Matching on the
# raw response is robust: the JSON is a plain string field Chromium does not model
# in our proto subset, so there is no entity path to walk.
_MIP_RE = re.compile(rb'\{"data":"([A-Za-z0-9+/=]+)","license":"([A-Za-z0-9+/=]+)"\}')

CBC4K_CHUNK = 4096


class AadrmError(RuntimeError):
    pass


def random_mac() -> str:
    """A locally-administered, unicast MAC.

    AADRM records a ``MacAddress`` for license binding/audit; any value is
    accepted. We synthesise one rather than read the host's real hardware
    address, so no device identifier leaves the machine.
    """
    octets = bytearray(secrets.token_bytes(6))
    octets[0] = (octets[0] & 0xFE) | 0x02  # unicast, locally administered
    return ":".join(f"{value:02x}" for value in octets)


def cbc4k_iv(content_key: bytes) -> bytes:
    """``MICROSOFT.CBC4K`` IV = AES-ECB-encrypt(content_key, zero block)."""
    encryptor = Cipher(algorithms.AES(content_key), modes.ECB()).encryptor()
    return encryptor.update(b"\x00" * 16) + encryptor.finalize()


def cbc4k_decrypt(content_key: bytes, ciphertext: bytes) -> bytes:
    """Decrypt a ``MICROSOFT.CBC4K`` buffer (AES-256-CBC + PKCS#7, derived IV)."""
    if len(content_key) not in (16, 24, 32):
        raise AadrmError(f"Unexpected AES content key length {len(content_key)}")
    if not ciphertext or len(ciphertext) % 16:
        raise AadrmError("CBC4K ciphertext is not a whole number of AES blocks")
    if len(ciphertext) > CBC4K_CHUNK:
        # The keystore-key messages are always a single chunk. Multi-chunk CBC4K
        # (per-4096-byte CBC under the same derived IV) is not needed here and is
        # left unimplemented rather than guessed.
        raise AadrmError(
            "CBC4K payload exceeds one 4096-byte chunk; not expected for a keystore key"
        )
    iv = cbc4k_iv(content_key)
    decryptor = Cipher(algorithms.AES(content_key), modes.CBC(iv)).decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    try:
        unpadder = PKCS7(128).unpadder()
        return unpadder.update(padded) + unpadder.finalize()
    except ValueError as error:
        raise AadrmError(
            "CBC4K PKCS#7 padding is invalid (wrong content key or corrupt data)"
        ) from error


def _license_document(payload: Any) -> dict[str, Any]:
    """The endpoint is plural; accept either a single object or a one-item list."""
    if isinstance(payload, list):
        if len(payload) != 1:
            raise AadrmError(f"Expected one license object, got {len(payload)}")
        payload = payload[0]
    if not isinstance(payload, dict):
        raise AadrmError("AADRM response is not a JSON object")
    return payload


def acquire_license(
    serialized_publishing_license: str,
    access_token: str,
    mac_address: str | None = None,
    session: requests.Session | None = None,
    url: str = AADRM_LICENSE_URL,
    device_platform: str = DEFAULT_DEVICE_PLATFORM,
    user_agent: str = DEFAULT_USER_AGENT,
) -> dict[str, Any]:
    """Exchange a publishing license for its AES content key (owner read).

    Sends the same ``X-Ms-Rms-Platform-Id`` as Edge so RMS applies the tenant's
    device-platform policy for that platform rather than the default "Web".
    """
    http = session or requests.Session()
    body = {
        "MacAddress": mac_address or random_mac(),
        "SerializedPublishingLicense": serialized_publishing_license,
    }
    response = http.post(
        url,
        json=body,
        headers={
            "Authorization": f"Bearer {access_token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Accept-Language": "en-US",
            "User-Agent": user_agent,
            "X-Ms-Rms-Platform-Id": build_platform_id(device_platform=device_platform),
            "X-Ms-Rms-Request-Id": str(uuid.uuid4()),
        },
        timeout=45,
    )
    if response.status_code != 200:
        raise AadrmError(
            f"AADRM HTTP {response.status_code}: {response.text[:300]!r}"
        )
    document = _license_document(response.json())
    status = document.get("AccessStatus")
    if status != "AccessGranted":
        raise AadrmError(f"AADRM did not grant access: {status!r}")
    key = document.get("Key") or {}
    value = key.get("Value")
    if not value:
        raise AadrmError("AADRM response has no Key.Value")
    return {
        "content_key": base64.b64decode(value),
        "cipher_mode": key.get("CipherMode"),
        "algorithm": key.get("Algorithm"),
        "size": key.get("Size"),
    }


def extract_mip_payloads(raw_pages: Iterable[bytes]) -> list[tuple[str, str]]:
    """Find the ``{data, license}`` MIP envelopes in raw sync-response bytes."""
    seen: set[tuple[str, str]] = set()
    payloads: list[tuple[str, str]] = []
    for raw in raw_pages:
        for match in _MIP_RE.finditer(raw):
            pair = (match.group(1).decode("ascii"), match.group(2).decode("ascii"))
            if pair not in seen:
                seen.add(pair)
                payloads.append(pair)
    return payloads


def keystore_keys_from_plaintext(plaintext: bytes) -> list[bytes]:
    """Pull 32-byte keystore keys out of a decrypted key message."""
    document = json.loads(plaintext)
    candidates: list[str] = []
    if isinstance(document, dict) and document.get("new_key"):
        candidates.append(document["new_key"])
    elif isinstance(document, list):
        candidates.extend(value for value in document if isinstance(value, str))
    keys = []
    for value in candidates:
        raw = base64.b64decode(value)
        if len(raw) == 32:
            keys.append(raw)
    return keys


def recover_keystore_keys(
    raw_pages: Iterable[bytes],
    access_token: str,
    mac_address: str | None = None,
    session: requests.Session | None = None,
    device_platform: str = DEFAULT_DEVICE_PLATFORM,
) -> list[bytes]:
    """Owner-authenticated recovery of the Chromium keystore key(s) via AADRM.

    Returns the distinct 32-byte keystore keys carried in the sync feed, newest
    first (current key before the prior-keys array), so the caller can derive the
    matching Nigori keystore key.
    """
    payloads = extract_mip_payloads(raw_pages)
    if not payloads:
        raise AadrmError(
            "No MIP {data,license} envelope in the sync feed. This account may use "
            "the consumer (MSA) key-data path rather than the Entra/AADRM path."
        )
    http = session or requests.Session()
    keys: list[bytes] = []
    seen: set[bytes] = set()
    for data_b64, license_b64 in payloads:
        info = acquire_license(
            license_b64, access_token, mac_address, http,
            device_platform=device_platform,
        )
        plaintext = cbc4k_decrypt(info["content_key"], base64.b64decode(data_b64))
        for key in keystore_keys_from_plaintext(plaintext):
            if key not in seen:
                seen.add(key)
                keys.append(key)
    return keys
