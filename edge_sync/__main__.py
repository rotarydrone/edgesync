from __future__ import annotations

import argparse
import base64
import json
import re
import sys
from pathlib import Path
from typing import Any

from .aadrm import (
    AADRM_SCOPE,
    DEFAULT_DEVICE_PLATFORM,
    AadrmError,
    recover_keystore_keys,
)
from .auth import (
    EDGE_CLIENT_ID,
    SCOPES,
    OAuthError,
    TokenEndpoint,
    acquire_token,
    public_token_claims,
    tokens_from_ests_cookie,
)
from .logconf import LOGGER, setup_logging
from .nigori import NigoriKey, decrypt_passwords, keyring_for_capture
from .records import recover_all
from .state import load_state, save_json_secret, save_state
from .sync_client import EdgeSyncClient, capture_counts, save_capture


DEFAULT_STATE = Path(".edge-sync-state.json")
DEFAULT_OUT_DIR = Path("exports")
# Datatypes requested from the sync feed. The nigori keybag is required to
# unwrap the data keys; the rest are the readable datatypes Edge syncs. The list
# is the union of what real Edge captures request, so the server returns whatever
# the account actually has and skips the rest.
SYNC_DATATYPES = (
    47745,           # nigori keybag (required)
    45873,           # password
    963985,          # history
    50119,           # session / open tabs
    32904,           # bookmark
    31729,           # autofill
    48119,           # autofill_profile
    37702,           # preference
    63951,           # extension
    96159,           # app_setting
    150251,          # history_delete_directive
    895275,          # webauthn_credential (metadata)
    154522, 601980, 673225, 1004874, 1308713, 1902948,  # Edge-specific, observed
)


def _feed_diagnostics(pages: list[Any]) -> dict[str, Any]:
    """Structure-only summary of a sync feed, to diagnose key delivery.

    Reports counts and booleans about how the keystore key *might* be arriving,
    never key or password material.
    """
    nigori_count = 0
    passphrase_types: list[int] = []
    has_keybag = False
    has_keystore_decryptor = False
    encryption_keys_blobs = 0
    markers: dict[str, bool] = {m: False for m in ("data", "license", "new_key")}
    for page in pages:
        updates = page.response.get_updates
        encryption_keys_blobs += len(updates.encryption_keys)
        for marker in ("data", "license", "new_key"):
            if (b'"%s"' % marker.encode()) in page.raw:
                markers[marker] = True
        for entity in updates.entries:
            if entity.specifics.WhichOneof("specifics_variant") == "nigori":
                nigori_count += 1
                nigori = entity.specifics.nigori
                passphrase_types.append(nigori.passphrase_type)
                kb = nigori.encryption_keybag
                if kb.blob or kb.blob_v2:
                    has_keybag = True
                if nigori.keystore_decryptor_token.blob:
                    has_keystore_decryptor = True
    return {
        "nigori_entities": nigori_count,
        "passphrase_types": sorted(set(passphrase_types)),
        "has_encryption_keybag": has_keybag,
        "has_keystore_decryptor_token": has_keystore_decryptor,
        "get_updates_encryption_keys_blobs": encryption_keys_blobs,
        "raw_contains": markers,
        "entity_counts": capture_counts(pages),
    }


def _shared_refresh_token(state: dict[str, Any]) -> str | None:
    for record in state.get("tokens", {}).values():
        token = record.get("refresh_token")
        if token:
            return token
    return None


def _auth_method(args: argparse.Namespace) -> str:
    """Pick the flow from the flags: --cookie, --refresh-token, else device code."""
    if args.cookie:
        return "ests-cookie"
    if args.refresh_token:
        return "refresh-token"
    return "device-code"


def _bootstrap_auth(
    args: argparse.Namespace, endpoint: TokenEndpoint, method: str
) -> str | None:
    """Obtain an initial refresh token for the chosen flow.

    device-code returns None (the interactive flow runs lazily in acquire_token);
    refresh-token and ests-cookie return a refresh token that seeds both the
    sync and AADRM token acquisitions, keeping the whole run to one credential.
    """
    if method == "device-code":
        return None
    if method == "refresh-token":
        LOGGER.info("Using the supplied refresh token")
        return args.refresh_token.strip()
    # ests-cookie
    LOGGER.info("Exchanging the ESTS cookie for tokens")
    response = tokens_from_ests_cookie(endpoint, args.cookie.strip(), scope=SCOPES["sync"])
    token = response.get("refresh_token")
    if not token:
        raise OAuthError(
            "The ESTS cookie exchange returned no refresh token "
            "(the scope must include offline_access)."
        )
    return token


def _account_slug(claims: dict[str, Any]) -> str:
    """A filesystem-safe folder name for the signed-in account."""
    for key in ("preferred_username", "upn", "unique_name", "email", "oid", "sub"):
        value = claims.get(key)
        if value:
            slug = re.sub(r"[^A-Za-z0-9._@-]", "_", str(value)).strip("_")
            if slug:
                return slug
    return "account"


def _keys_document(
    keystore_keys: list[bytes], keyring: dict[str, NigoriKey]
) -> dict[str, Any]:
    """The recovered key material, base64-encoded (sensitive; written 0600)."""
    return {
        "keystore_keys_base64": [base64.b64encode(key).decode("ascii") for key in keystore_keys],
        "data_keys": [
            {
                "name": name,
                "encryption_key_base64": base64.b64encode(key.encryption_key).decode("ascii"),
                "mac_key_base64": base64.b64encode(key.mac_key).decode("ascii"),
            }
            for name, key in keyring.items()
        ],
    }


def _write_outputs(
    out_dir: Path,
    keys: dict[str, Any],
    passwords: list,
    recovered: dict[str, Any],
) -> dict[str, str]:
    """Write one JSON per raw datatype into out_dir (dir 0700, files 0600).

    keys.json always; passwords.json and each datatype file only when non-empty.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    out_dir.chmod(0o700)
    written: dict[str, str] = {}

    def _emit(name: str, value: Any) -> None:
        path = out_dir / f"{name}.json"
        save_json_secret(path, value)
        written[name] = str(path)

    _emit("keys", keys)
    if passwords:
        _emit("passwords", passwords)
    for name, records in sorted(recovered["records"].items()):
        if records:
            _emit(name, records)
    return written


def _authenticate(
    args: argparse.Namespace, method: str, endpoint: TokenEndpoint, state: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Turn one credential into a sync token and an AADRM token.

    Only device-code prompts; the other flows refresh silently. interactive is
    False for AADRM so the single-authentication promise holds: if the silent
    exchange fails we raise rather than prompt a second time.
    """
    bootstrap_rt = _bootstrap_auth(args, endpoint, method)
    token_sync = acquire_token(
        "sync", state, endpoint, scope=SCOPES["sync"],
        interactive=(method == "device-code"),
        fallback_refresh_token=bootstrap_rt,
        printer=lambda message: print(message, file=sys.stderr),
    )
    LOGGER.info("Sync access token acquired")

    shared = _shared_refresh_token(state) or bootstrap_rt
    try:
        token_aadrm = acquire_token(
            "aadrm", state, endpoint, scope=AADRM_SCOPE,
            interactive=False, fallback_refresh_token=shared,
        )
    except OAuthError as error:
        raise OAuthError(
            "Could not obtain an AADRM token from the sign-in's refresh token "
            f"without a second prompt: {error}"
        ) from error
    LOGGER.info("AADRM access token acquired")
    return token_sync, token_aadrm


def run(args: argparse.Namespace) -> int:
    setup_logging(getattr(args, "verbose", False))
    method = _auth_method(args)
    endpoint = TokenEndpoint(
        authority=f"https://login.microsoftonline.com/{args.tenant}",
        client_id=args.client_id,
    )
    state = load_state(args.state)
    LOGGER.info("Authenticating (%s)", method)

    # (1) One credential -> sync + AADRM tokens. Persist whatever we obtained,
    # even on failure, so a re-run can reuse it.
    try:
        token_sync, token_aadrm = _authenticate(args, method, endpoint, state)
    except OAuthError as error:
        save_state(args.state, state)
        LOGGER.error("Authentication failed: %s", error)
        return 2
    save_state(args.state, state)

    # (2) Read-only sync download (keybag + datatypes).
    LOGGER.info("Downloading sync feed (%d datatypes, need_encryption_key=True)",
                len(SYNC_DATATYPES))
    client = EdgeSyncClient(token_sync["access_token"])
    pages = client.download(SYNC_DATATYPES, need_encryption_key=True)
    raw_pages = [page.raw for page in pages]
    counts = capture_counts(pages)
    LOGGER.info("Downloaded %d page(s); entity counts: %s", len(pages), counts)

    # Save the raw feed before anything can fail, so a failed run is still
    # diagnosable.
    if args.capture_out:
        save_capture(
            str(args.capture_out), pages,
            public_token_claims(token_sync["access_token"]),
        )
        LOGGER.info("Saved raw capture to %s", args.capture_out)

    # (3) Recover the keystore key(s) via AADRM.
    LOGGER.info("Recovering keystore key(s) via AADRM")
    try:
        keystore_keys = recover_keystore_keys(
            raw_pages, token_aadrm["access_token"],
            device_platform=args.device_platform,
        )
    except AadrmError as error:
        LOGGER.error("Keystore-key recovery failed: %s", error)
        LOGGER.warning(
            "Feed diagnostics (structure only, no secrets):\n%s",
            json.dumps(_feed_diagnostics(pages), indent=2, sort_keys=True),
        )
        if not args.capture_out:
            LOGGER.warning(
                "Re-run with --capture-out exports/live-capture.json to save the "
                "raw encrypted feed for offline inspection."
            )
        return 3

    # (4) Derive -> unwrap keybag -> decrypt passwords, all locally.
    keyring = keyring_for_capture(pages, keystore_keys=keystore_keys)
    LOGGER.info("Recovered %d keystore key(s); keyring has %d data key(s)",
                len(keystore_keys), len(keyring))
    passwords = decrypt_passwords(pages, keyring)
    LOGGER.info("Decrypted %d password record(s)", len(passwords))

    # (5) Recover the other readable datatypes (history, sessions, ...),
    # decrypting any encrypted entities with the same keyring.
    recovered = recover_all(pages, keyring)
    LOGGER.info("Recovered records %s (%d encrypted, %d undecryptable)",
                recovered["counts"], recovered["stats"]["encrypted"],
                recovered["stats"]["decrypt_failed"])

    # (6) Split the results into per-account, per-datatype files. The sync token
    # is an encrypted JWE (no readable claims); the AADRM token is a plain JWT,
    # so take the account identity from there.
    slug = _account_slug(public_token_claims(token_aadrm["access_token"]))
    out_dir = args.out_dir / slug
    files = _write_outputs(
        out_dir, _keys_document(keystore_keys, keyring), passwords, recovered,
    )
    LOGGER.info("Wrote results to %s/", out_dir)

    summary = {
        "account": slug,
        "out_dir": str(out_dir),
        "files": files,
        "entities": counts,
        "keystore_keys_recovered": len(keystore_keys),
        "data_keys_in_keyring": len(keyring),
        "password_records": len(passwords),
        "recovered_counts": recovered["counts"],
        "encrypted_entities": recovered["stats"]["encrypted"],
        "decrypt_failed": recovered["stats"]["decrypt_failed"],
    }
    if args.capture_out:
        summary["capture"] = str(args.capture_out)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="edge-sync",
        description=(
            "Recover your own Microsoft Edge sync passwords from your own "
            "account via one interactive sign-in (Entra/AADRM keystore bootstrap)."
        ),
    )
    parser.add_argument("-o", "--out-dir", type=Path, default=DEFAULT_OUT_DIR,
                        help="Base directory for results; files are written to "
                             "<out-dir>/<account>/ (default: exports).")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Verbose logging to stderr.")
    parser.add_argument("--state", type=Path, default=DEFAULT_STATE,
                        help="Token cache so re-runs need no new sign-in.")
    parser.add_argument("--tenant", default="common",
                        help="Entra tenant for sign-in (default: common).")

    auth = parser.add_argument_group(
        "authentication",
        "Use your own credentials. With neither flag, sign in with a device code.",
    )
    creds = auth.add_mutually_exclusive_group()
    creds.add_argument("-c", "--cookie",
                       help="Your ESTS auth cookie value (works for persistent and "
                            "non-persistent); exchanged for tokens.")
    creds.add_argument("-r", "--refresh-token",
                       help="Your refresh token. A FOCI token works for any family "
                            "client (see --client-id).")
    auth.add_argument("--client-id", default=EDGE_CLIENT_ID,
                      help="OAuth client id to present (default: Edge).")
    parser.add_argument("--device-platform", default=DEFAULT_DEVICE_PLATFORM,
                        help="RMS DevicePlatform reported to AADRM (default: "
                             f"{DEFAULT_DEVICE_PLATFORM}). Must be a platform your "
                             "tenant permits for Rights Management.")
    parser.add_argument("--capture-out", type=Path, default=None,
                        help="Also save the raw encrypted sync capture here.")
    return parser


def main() -> int:
    return run(build_parser().parse_args())


if __name__ == "__main__":
    raise SystemExit(main())
