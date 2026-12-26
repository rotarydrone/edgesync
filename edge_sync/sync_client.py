from __future__ import annotations

import base64
import os
from dataclasses import dataclass
from typing import Any, Iterable

import requests

from .proto import edge_sync_pb2 as pb


SYNC_URL = "https://edge.microsoft.com/sync/v1/feeds/me/syncEntities/command/"
TYPE_NAMES = {
    45873: "password",
    47745: "nigori",
    895275: "webauthn_credential",
}
DEFAULT_TYPES = tuple(TYPE_NAMES)


class SyncError(RuntimeError):
    pass


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def unb64(value: str) -> bytes:
    return base64.b64decode(value.encode("ascii"), validate=True)


def make_get_updates_request(
    markers: dict[int, bytes] | None = None,
    store_birthday: str | None = None,
    server_chips: bytes | None = None,
    data_types: Iterable[int] = DEFAULT_TYPES,
    need_encryption_key: bool = False,
) -> bytes:
    request = pb.ClientToServerMessage(
        share="",
        protocol_version=99,
        message_contents=pb.ClientToServerMessage.GET_UPDATES,
    )
    updates = request.get_updates
    updates.fetch_folders = False
    updates.streaming = False
    updates.get_updates_origin = 9  # NEW_CLIENT / initial configuration.
    # Ask the server to return the encryption-key material. For Entra accounts
    # this is what triggers delivery of the MIP-wrapped keystore key
    # ({data,license}); without it the server withholds the envelope.
    updates.need_encryption_key = need_encryption_key
    if store_birthday:
        request.store_birthday = store_birthday
    if server_chips is not None:
        request.bag_of_chips.server_chips = server_chips
    request.client_status.is_sync_feature_enabled = True
    current = markers or {}
    for data_type in data_types:
        marker = updates.from_progress_marker.add()
        marker.data_type_id = data_type
        marker.token = current.get(data_type, b"")
        if not marker.token:
            marker.get_update_triggers.initial_sync_in_progress = True
    return request.SerializeToString()


def parse_response(data: bytes) -> pb.ClientToServerResponse:
    response = pb.ClientToServerResponse()
    try:
        response.ParseFromString(data)
    except Exception as error:  # protobuf exposes different errors by version.
        raise SyncError(f"Response is not a ClientToServerResponse: {error}") from error
    if response.error_code not in (0, 100):
        raise SyncError(
            f"Sync error {response.error_code}: {response.error_message or 'no message'}"
        )
    if not response.HasField("get_updates"):
        raise SyncError(
            f"Response has no get_updates body (error_code={response.error_code}, "
            f"message={response.error_message!r})"
        )
    return response


@dataclass
class SyncPage:
    raw: bytes
    response: pb.ClientToServerResponse

    def to_json(self) -> dict[str, Any]:
        updates = self.response.get_updates
        return {
            "raw_response_base64": b64(self.raw),
            "store_birthday": self.response.store_birthday,
            "server_chips_base64": b64(self.response.new_bag_of_chips.server_chips)
            if self.response.HasField("new_bag_of_chips") else None,
            "changes_remaining": updates.changes_remaining,
            "entity_count": len(updates.entries),
            "progress_markers": [
                {"data_type_id": marker.data_type_id, "token_base64": b64(marker.token)}
                for marker in updates.new_progress_marker
            ],
        }


class EdgeSyncClient:
    def __init__(
        self,
        access_token: str,
        url: str = SYNC_URL,
        session: requests.Session | None = None,
        edge_version: str = "159.0.4402.72",
        client_name: str = "Chromium",
        client_id: str | None = None,
    ) -> None:
        self.access_token = access_token
        self.url = url
        self.session = session or requests.Session()
        self.edge_version = edge_version
        self.params = {
            "client": client_name,
            "client_id": client_id or base64.b64encode(os.urandom(16)).decode("ascii"),
        }

    def post(self, body: bytes) -> SyncPage:
        response = self.session.post(
            self.url,
            params=self.params,
            data=body,
            headers={
                "Authorization": f"Bearer {self.access_token}",
                "Accept": "application/x-protobuf",
                "Content-Type": "application/x-protobuf",
                "User-Agent": f"Microsoft Edge/{self.edge_version}",
                "X-AFS-ClientInfo": f"edge-sync-research; appVer={self.edge_version}",
            },
            timeout=60,
        )
        if response.status_code != 200:
            detail = ""
            if response.status_code == 404:
                detail = (
                    " The token was accepted, but no sync feed was found for this "
                    "account or request. Initialize Edge Sync for the account and "
                    "compare an Edge capture."
                )
            correlation = response.headers.get("MS-CV")
            if correlation:
                detail += f" MS-CV={correlation}"
            raise SyncError(
                f"Sync HTTP {response.status_code}: {response.text[:500]!r}.{detail}"
            )
        return SyncPage(response.content, parse_response(response.content))

    def download(
        self,
        data_types: Iterable[int] = DEFAULT_TYPES,
        max_pages: int = 100,
        need_encryption_key: bool = False,
    ) -> list[SyncPage]:
        markers: dict[int, bytes] = {}
        birthday: str | None = None
        chips: bytes | None = None
        pages: list[SyncPage] = []
        selected = tuple(data_types)
        for _ in range(max_pages):
            request = make_get_updates_request(
                markers, birthday, chips, selected, need_encryption_key
            )
            page = self.post(request)
            pages.append(page)
            response = page.response
            updates = response.get_updates
            if response.store_birthday:
                birthday = response.store_birthday
            if response.HasField("new_bag_of_chips"):
                chips = response.new_bag_of_chips.server_chips
            for marker in updates.new_progress_marker:
                markers[marker.data_type_id] = marker.token
            if not updates.changes_remaining:
                return pages
        raise SyncError(f"Sync did not finish after {max_pages} pages")


def save_capture(
    path: str,
    pages: list[SyncPage],
    token_claims: dict[str, Any] | None = None,
) -> None:
    from .state import save_json_secret

    document = {
        "format": "edge-sync-capture-v1",
        "warning": "Contains private encrypted records and account metadata. No bearer tokens.",
        "token_claims_unverified": token_claims or {},
        "pages": [page.to_json() for page in pages],
    }
    save_json_secret(path, document)


def iter_entities(pages: Iterable[SyncPage], data_type: int | None = None):
    for page in pages:
        for entity in page.response.get_updates.entries:
            if data_type is None or entity.specifics.WhichOneof("specifics_variant") == TYPE_NAMES[data_type]:
                yield entity


def capture_counts(pages: Iterable[SyncPage]) -> dict[str, int]:
    counts = {name: 0 for name in TYPE_NAMES.values()}
    for page in pages:
        for entity in page.response.get_updates.entries:
            kind = entity.specifics.WhichOneof("specifics_variant")
            if kind:
                counts[kind] = counts.get(kind, 0) + 1
    return counts
