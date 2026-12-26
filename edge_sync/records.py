"""Recover the readable sync datatypes beyond passwords: history, sessions (open tabs),
bookmarks, and whatever else the account syncs (including encrypted entities).

Design notes
------------
* Edge syncs these through the same Chromium ``GetUpdates`` feed we already use.
  With ``encrypt_everything=false`` most are plaintext; a subset arrives wrapped
  in ``EntitySpecifics.encrypted`` and is decrypted with the same Nigori data
  keyring the sync recovery already derives. A Chromium encrypted entity decrypts to a
  serialized ``EntitySpecifics``, so a decrypted entity self-identifies by
  datatype -- we never have to pre-guess what the encrypted ones are.
* Rather than carry a fragile proto for every datatype, we parse generically:
  history gets a structured parse (layout confirmed against real captures), and
  every other datatype is reduced to the human-meaningful parts (URLs, readable
  strings, timestamps). This stays correct across Edge-specific/unknown types.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Any, Iterable

from .nigori import DecryptionError, NigoriKey, decrypt_encrypted_data
from .proto import edge_sync_pb2 as pb
from .sync_client import SyncPage


# EntitySpecifics field number (Chromium "ModelType" tag) -> friendly name.
DATATYPE_NAMES = {
    1: "encrypted",
    32904: "bookmark",
    37702: "preference",
    31729: "autofill",
    48119: "autofill_profile",
    50119: "session",
    45873: "password",
    47745: "nigori",
    895275: "webauthn_credential",
    40223: "typed_url",
    63951: "extension",
    96159: "app_setting",
    150251: "history_delete_directive",
    963985: "history",
    154522: "datatype_154522",
}

# Datatypes recovered elsewhere or not useful as generic records.
_SKIP = {"password", "nigori"}

_URL_SCHEMES = ("http://", "https://", "edge://", "chrome://", "file://", "ftp://")
# A varint this large is a timestamp (micro/milliseconds since an epoch), not a flag.
_TIMESTAMP_MIN = 10**11


def _read_varint(buf: bytes, i: int) -> tuple[int, int]:
    shift = 0
    value = 0
    while True:
        byte = buf[i]
        i += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, i
        shift += 7


def _walk(buf: bytes):
    """Yield (field_number, wire_type, value) for one protobuf message.

    value is an int for varint/fixed, bytes for length-delimited. Malformed
    trailing bytes stop iteration rather than raise.
    """
    i = 0
    n = len(buf)
    while i < n:
        try:
            tag, i = _read_varint(buf, i)
            field, wire = tag >> 3, tag & 7
            if wire == 0:
                value, i = _read_varint(buf, i)
            elif wire == 2:
                length, i = _read_varint(buf, i)
                value = buf[i:i + length]
                i += length
            elif wire == 1:
                value = buf[i:i + 8]
                i += 8
            elif wire == 5:
                value = buf[i:i + 4]
                i += 4
            else:
                return
        except (IndexError, ValueError):
            return
        yield field, wire, value


def _first_datatype(specifics: bytes) -> tuple[int, bytes]:
    """Return (datatype field number, inner specifics bytes) of an EntitySpecifics."""
    for field, wire, value in _walk(specifics):
        if wire == 2:
            return field, value
        return field, b""
    return 0, b""


def _is_printable(data: bytes) -> bool:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return all(ch == "\t" or ch == "\n" or 32 <= ord(ch) < 127 for ch in text)


def extract_readable(specifics: bytes, _depth: int = 0) -> dict[str, list]:
    """Pull URLs, readable strings and timestamps from an arbitrary specifics."""
    urls: list[str] = []
    strings: list[str] = []
    timestamps: list[int] = []
    for field, wire, value in _walk(specifics):
        if wire == 0:
            if value >= _TIMESTAMP_MIN:
                timestamps.append(value)
        elif wire == 2 and isinstance(value, bytes) and value:
            if _is_printable(value):
                text = value.decode("utf-8")
                if text.startswith(_URL_SCHEMES):
                    urls.append(text)
                elif len(text) <= 300 and text.strip():
                    strings.append(text)
            elif _depth < 4:
                # Nested submessage (e.g. session tabs); recurse.
                nested = extract_readable(value, _depth + 1)
                urls.extend(nested["urls"])
                strings.extend(nested["strings"])
                timestamps.extend(nested["timestamps"])
    # De-duplicate while preserving order.
    def _dedupe(items: list) -> list:
        seen = set()
        out = []
        for item in items:
            if item not in seen:
                seen.add(item)
                out.append(item)
        return out
    return {"urls": _dedupe(urls), "strings": _dedupe(strings),
            "timestamps": _dedupe(timestamps)}


def parse_history(specifics: bytes) -> dict[str, Any]:
    """Structured parse of HistorySpecifics (layout confirmed against captures).

    field 1 = visit_time (windows-epoch microseconds); field 3 = repeated
    redirect entry {f2 url, f3 title}.
    """
    visit_time = None
    pages: list[dict[str, str]] = []
    for field, wire, value in _walk(specifics):
        if field == 1 and wire == 0:
            visit_time = value
        elif field == 3 and wire == 2:
            url = title = None
            for sub_field, sub_wire, sub_value in _walk(value):
                if sub_wire != 2:
                    continue
                text = sub_value.decode("utf-8", "replace")
                if sub_field == 2:
                    url = text
                elif sub_field == 3:
                    title = text
            if url is not None:
                pages.append({"url": url, "title": title or ""})
    return {"visit_time_windows_epoch_micros": visit_time, "pages": pages}


def recover_all(
    pages: Iterable[SyncPage],
    keyring: dict[str, NigoriKey],
) -> dict[str, Any]:
    """Recover readable records for every datatype in the feed (passwords excluded).

    Encrypted entities are decrypted with ``keyring`` and routed by their true
    datatype. Returns records grouped by datatype plus recovery stats.
    """
    grouped: dict[str, list] = defaultdict(list)
    stats = {"entities": 0, "encrypted": 0, "decrypt_failed": 0}
    for page in pages:
        for entity in page.response.get_updates.entries:
            specifics = entity.specifics.SerializeToString()
            if not specifics:
                continue
            stats["entities"] += 1
            datatype, inner = _first_datatype(specifics)
            if datatype == 1:  # EntitySpecifics.encrypted
                stats["encrypted"] += 1
                try:
                    plaintext = decrypt_encrypted_data(
                        keyring, entity.specifics.encrypted
                    )
                except DecryptionError:
                    stats["decrypt_failed"] += 1
                    continue
                datatype, inner = _first_datatype(plaintext)
            name = DATATYPE_NAMES.get(datatype, f"datatype_{datatype}")
            if name in _SKIP:
                continue
            record: dict[str, Any] = {
                "id": entity.id_string,
                "deleted": entity.deleted,
            }
            if entity.deleted:
                grouped[name].append(record)
                continue
            if name == "history":
                record.update(parse_history(inner))
            else:
                record.update(extract_readable(inner))
            grouped[name].append(record)
    return {"records": dict(grouped), "stats": stats,
            "counts": {name: len(items) for name, items in grouped.items()}}
