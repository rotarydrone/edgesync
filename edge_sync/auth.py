from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import time
import uuid
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import parse_qs, urlparse

import requests

from .logconf import LOGGER


EDGE_CLIENT_ID = "ecd6b820-32c2-49b6-98a6-444530e5a77a"
DEFAULT_AUTHORITY = "https://login.microsoftonline.com/common"
DEVICE_CODE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
# Redirect registered for the Edge public client (also used by its PRT bootstrap).
NATIVE_REDIRECT_URI = "https://login.microsoftonline.com/common/oauth2/nativeclient"
# The authorize endpoint expects a browser-shaped caller; this matches Edge.
DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0"
)
# A GET here primes the jar with the supporting cookies (buid/esctx/fpc/...)
# that the authorize endpoint expects alongside the ESTS cookie.
_ESTS_PRIMING_URL = "https://login.microsoftonline.com/error"
_ESTS_COOKIE_DOMAIN = "login.microsoftonline.com"

SCOPES = {
    "sync": "https://edgesync.microsoft.com/UserSettings.ReadWrite.CreatedByApp.Secure",
    # Azure Rights Management: unwraps the MIP-protected keystore key for Entra
    # accounts. The Edge public client is preauthorized here (observed appid in a
    # live aadrm.com token with scp=user_impersonation).
    "aadrm": "https://aadrm.com/user_impersonation",
}


class OAuthError(RuntimeError):
    pass


@dataclass
class TokenEndpoint:
    authority: str = DEFAULT_AUTHORITY
    client_id: str = EDGE_CLIENT_ID
    timeout: int = 30

    @property
    def device_code_url(self) -> str:
        return f"{self.authority}/oauth2/v2.0/devicecode"

    @property
    def token_url(self) -> str:
        return f"{self.authority}/oauth2/v2.0/token"

    @property
    def authorize_url(self) -> str:
        return f"{self.authority}/oauth2/v2.0/authorize"


def _response_json(response: requests.Response) -> dict[str, Any]:
    try:
        value = response.json()
    except requests.JSONDecodeError as error:
        raise OAuthError(
            f"Expected JSON from {response.url}, got HTTP {response.status_code}"
        ) from error
    if not isinstance(value, dict):
        raise OAuthError(f"Unexpected token response from {response.url}")
    return value


def _raise_response_error(response: requests.Response, value: dict[str, Any]) -> None:
    error = value.get("error", f"http_{response.status_code}")
    description = value.get("error_description", response.text[:500])
    raise OAuthError(f"OAuth error {error}: {description}")


def full_scope(scope: str) -> str:
    """Keep offline access and an ID token for local account correlation."""
    parts = scope.split()
    for required in ("offline_access", "openid", "profile"):
        if required not in parts:
            parts.append(required)
    return " ".join(parts)


def start_device_code(
    endpoint: TokenEndpoint,
    scope: str,
    session: requests.Session | None = None,
) -> dict[str, Any]:
    http = session or requests
    response = http.post(
        endpoint.device_code_url,
        data={"client_id": endpoint.client_id, "scope": full_scope(scope)},
        timeout=endpoint.timeout,
    )
    value = _response_json(response)
    if not response.ok:
        _raise_response_error(response, value)
    for field in ("device_code", "user_code", "verification_uri", "expires_in"):
        if field not in value:
            raise OAuthError(f"Device-code response is missing {field}")
    return value


def redeem_device_code(
    endpoint: TokenEndpoint,
    device_code: str,
    session: requests.Session | None = None,
) -> dict[str, Any]:
    http = session or requests
    response = http.post(
        endpoint.token_url,
        data={
            "client_id": endpoint.client_id,
            "grant_type": DEVICE_CODE_GRANT,
            "device_code": device_code,
        },
        timeout=endpoint.timeout,
    )
    value = _response_json(response)
    if not response.ok and "error" not in value:
        _raise_response_error(response, value)
    return value


def wait_for_device_code(
    endpoint: TokenEndpoint,
    authorization: dict[str, Any],
    session: requests.Session | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    interval = float(authorization.get("interval", 5))
    deadline = time.monotonic() + int(authorization["expires_in"])
    while time.monotonic() < deadline:
        value = redeem_device_code(endpoint, authorization["device_code"], session)
        error = value.get("error")
        if not error:
            if "access_token" not in value:
                raise OAuthError("Successful token response has no access_token")
            return value
        if error == "authorization_pending":
            pass
        elif error == "slow_down":
            interval += 5
        elif error in {"expired_token", "authorization_declined", "bad_verification_code"}:
            raise OAuthError(f"Device authorization failed: {error}")
        else:
            description = value.get("error_description", "unknown error")
            raise OAuthError(f"Device authorization failed: {error}: {description}")
        sleep(interval)
    raise OAuthError("Device authorization expired")


def refresh_token(
    endpoint: TokenEndpoint,
    refresh_token_value: str,
    scope: str,
    session: requests.Session | None = None,
) -> dict[str, Any]:
    http = session or requests
    response = http.post(
        endpoint.token_url,
        data={
            "client_id": endpoint.client_id,
            "grant_type": "refresh_token",
            "refresh_token": refresh_token_value,
            "scope": full_scope(scope),
        },
        timeout=endpoint.timeout,
    )
    value = _response_json(response)
    if not response.ok:
        _raise_response_error(response, value)
    if "access_token" not in value:
        raise OAuthError("Refresh response has no access_token")
    return value


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def generate_pkce() -> tuple[str, str]:
    """Return (code_verifier, code_challenge) for an S256 PKCE exchange."""
    verifier = _b64url(secrets.token_bytes(48))
    challenge = _b64url(hashlib.sha256(verifier.encode("ascii")).digest())
    return verifier, challenge


def redeem_auth_code(
    endpoint: TokenEndpoint,
    code: str,
    code_verifier: str,
    redirect_uri: str,
    scope: str,
    session: requests.Session | None = None,
) -> dict[str, Any]:
    http = session or requests
    response = http.post(
        endpoint.token_url,
        data={
            "client_id": endpoint.client_id,
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": code_verifier,
            "scope": full_scope(scope),
        },
        timeout=endpoint.timeout,
    )
    value = _response_json(response)
    if not response.ok:
        _raise_response_error(response, value)
    if "access_token" not in value:
        raise OAuthError("Authorization-code response has no access_token")
    return value


# Entra reads the session cookie under ESTSAUTH and the persistent one under
# ESTSAUTHPERSISTENT. Setting a bare value under both makes a single --cookie
# input work whether it was captured as a persistent or a non-persistent cookie.
_ESTS_COOKIE_NAMES = ("ESTSAUTH", "ESTSAUTHPERSISTENT")


def _load_ests_cookies(http: requests.Session, cookie: str) -> None:
    """Add the owner's ESTS cookie(s) to the jar, scoped to the login host.

    ``cookie`` is a bare value (set under both ESTS cookie names) or a full
    ``name=value; name2=value2`` string, in which case every pair is loaded.
    """
    if "=" in cookie:
        for part in cookie.split(";"):
            name, sep, value = part.strip().partition("=")
            if sep and name:
                http.cookies.set(name, value, domain=_ESTS_COOKIE_DOMAIN)
    else:
        for name in _ESTS_COOKIE_NAMES:
            http.cookies.set(name, cookie, domain=_ESTS_COOKIE_DOMAIN)


def _parse_app_config(html: str) -> dict[str, Any]:
    """Extract the ``$Config={...};`` blob Entra embeds in its interstitials."""
    match = re.search(r"\$Config=({.*?});", html, re.DOTALL)
    if not match:
        return {}
    try:
        return json.loads(match.group(1))
    except ValueError:
        return {}


def _code_from_redirect(response: requests.Response) -> str | None:
    """Return the ``code`` from a 3xx Location, raising on an ``error=`` redirect."""
    location = response.headers.get("Location", "")
    if not location:
        return None
    query = parse_qs(urlparse(location).query)
    if query.get("error"):
        raise OAuthError(
            f"Authorize error {query['error'][0]}: "
            f"{(query.get('error_description') or [''])[0][:200]}"
        )
    return (query.get("code") or [None])[0]


def _authorize_with_cookie(
    http: requests.Session,
    endpoint: TokenEndpoint,
    params: dict[str, str],
    headers: dict[str, str],
    timeout: float,
) -> str:
    """GET the authorize endpoint with the primed cookie jar and return a code.

    Follows the one interstitial a persistent-cookie SSO commonly lands on
    (ConvergedSignIn session reload); surfaces anything else as needing
    interaction (an expired cookie, consent, or MFA).
    """
    response = http.get(
        endpoint.authorize_url, params=params, headers=headers,
        allow_redirects=False, timeout=timeout,
    )
    LOGGER.debug("authorize returned HTTP %s", response.status_code)
    code = _code_from_redirect(response)
    if code:
        return code

    if response.status_code == 200 and "$Config=" in response.text:
        config = _parse_app_config(response.text)
        pgid = config.get("pgid")
        sessions = config.get("arrSessions") or config.get("arrUserProofs") or []
        url_login = config.get("urlLogin") or config.get("urlPost")
        if pgid == "ConvergedSignIn" and sessions and url_login:
            LOGGER.debug("following ConvergedSignIn session reload")
            session_id = sessions[0].get("id")
            follow = http.get(
                url_login + ("&" if "?" in url_login else "?") + f"sessionid={session_id}",
                headers=headers, allow_redirects=False, timeout=timeout,
            )
            code = _code_from_redirect(follow)
            if code:
                return code
        raise OAuthError(
            f"The ESTS cookie reached an interactive page (pgid={pgid!r}); "
            "it is likely expired or the account needs consent/MFA. Re-capture "
            "a fresh cookie or omit --cookie to sign in interactively."
        )
    raise OAuthError(
        "The ESTS cookie did not yield an authorization code "
        f"(HTTP {response.status_code}); it may be expired or need interaction."
    )


def tokens_from_ests_cookie(
    endpoint: TokenEndpoint,
    cookie: str,
    scope: str,
    redirect_uri: str = NATIVE_REDIRECT_URI,
    session: requests.Session | None = None,
    login_hint: str | None = None,
    user_agent: str = DEFAULT_USER_AGENT,
) -> dict[str, Any]:
    """Exchange an owner-supplied ESTS auth cookie for tokens.

    Mirrors the TokenTacticsV2 cookie flow: prime the cookie jar, add the ESTS
    cookie, then run a PKCE authorization-code request with **no ``prompt``**
    (``prompt=none`` triggers AADSTS50058 against a persistent cookie, since
    that is not an active session). The cookie authenticates the authorize GET,
    the redirect carries the code, and the code is redeemed for tokens.
    ``cookie`` is a bare ESTS value (set under both cookie names) or a full
    ``name=value; ...`` string.
    """
    http = session or requests.Session()
    headers = {"User-Agent": user_agent}
    verifier, challenge = generate_pkce()

    # (1) Prime the jar with the server-set supporting cookies.
    LOGGER.debug("priming cookie jar at %s", _ESTS_PRIMING_URL)
    try:
        http.get(_ESTS_PRIMING_URL, headers=headers,
                 allow_redirects=False, timeout=endpoint.timeout)
    except requests.RequestException:
        pass

    # (2) Add the owner's ESTS cookie(s).
    _load_ests_cookies(http, cookie)
    LOGGER.debug("exchanging ESTS cookie via authorization-code flow")

    # (3) Authorize (no prompt), then redeem the code.
    params = {
        "client_id": endpoint.client_id,
        "response_type": "code",
        "redirect_uri": redirect_uri,
        "scope": full_scope(scope),
        "state": str(uuid.uuid4()),
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    if login_hint:
        params["login_hint"] = login_hint
    code = _authorize_with_cookie(http, endpoint, params, headers, endpoint.timeout)
    return redeem_auth_code(endpoint, code, verifier, redirect_uri, scope, http)


def token_from_response(
    scope: str, response: dict[str, Any], now: float | None = None
) -> dict[str, Any]:
    current = time.time() if now is None else now
    # Refresh before the actual service expiry to avoid boundary failures.
    expires_at = current + max(0, int(response.get("expires_in", 3600)) - 60)
    result = {
        "scope": scope,
        "access_token": response["access_token"],
        "expires_at": expires_at,
    }
    for field in ("refresh_token", "id_token"):
        if response.get(field):
            result[field] = response[field]
    return result


def acquire_token(
    alias: str,
    state: dict[str, Any],
    endpoint: TokenEndpoint,
    scope: str | None = None,
    interactive: bool = True,
    session: requests.Session | None = None,
    printer: Callable[[str], None] = print,
    fallback_refresh_token: str | None = None,
) -> dict[str, Any]:
    scope = scope or SCOPES[alias]
    tokens = state.setdefault("tokens", {})
    record = tokens.get(alias)
    if record and record.get("scope") == scope:
        if float(record.get("expires_at", 0)) > time.time():
            return record
    refresh_value = (
        record.get("refresh_token") if record else None
    ) or fallback_refresh_token
    if refresh_value:
        try:
            response = refresh_token(endpoint, refresh_value, scope, session)
        except OAuthError as error:
            if not interactive:
                raise
            printer(f"Refresh for {alias} did not complete; use device authorization: {error}")
        else:
            tokens[alias] = token_from_response(scope, response)
            # Entra may rotate the refresh token. Retain the old one otherwise.
            tokens[alias].setdefault("refresh_token", refresh_value)
            return tokens[alias]
    if not interactive:
        raise OAuthError(f"Token {alias!r} requires interactive authentication")
    authorization = start_device_code(endpoint, scope, session)
    printer(authorization.get("message") or (
        f"Open {authorization['verification_uri']} and enter {authorization['user_code']}"
    ))
    response = wait_for_device_code(endpoint, authorization, session)
    tokens[alias] = token_from_response(scope, response)
    return tokens[alias]


def jwt_payload(token: str) -> dict[str, Any]:
    """Decode a JWT for diagnostics only; do not treat this as validation."""
    parts = token.split(".")
    if len(parts) != 3:
        return {}
    try:
        padded = parts[1] + "=" * (-len(parts[1]) % 4)
        value = json.loads(base64.urlsafe_b64decode(padded))
    except (ValueError, UnicodeDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def public_token_claims(token: str) -> dict[str, Any]:
    payload = jwt_payload(token)
    allowed = (
        "aud", "iss", "tid", "oid", "sub", "scp", "roles", "appid",
        "exp", "iat", "nbf", "ver", "upn", "preferred_username",
    )
    return {name: payload[name] for name in allowed if name in payload}
