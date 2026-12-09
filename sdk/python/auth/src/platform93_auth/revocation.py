import json
import threading
import time
from dataclasses import dataclass, field
from typing import Callable
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
from uuid import UUID

from .verifier import Claims, Verifier


class AccessTokenStatusError(ValueError):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


@dataclass
class _Snapshot:
    lock: threading.Lock = field(default_factory=threading.Lock)
    ids: frozenset[str] = frozenset()
    etag: str = ""
    next_poll: float = 0.0


_snapshots: dict[tuple[str, str], _Snapshot] = {}
_snapshots_lock = threading.Lock()


def _uuid(value: object) -> bool:
    if not isinstance(value, str):
        return False
    try:
        return str(UUID(value)) == value
    except ValueError:
        return False


class RevocationVerifier:
    def __init__(self, verifier: Verifier, *, machine_token: Callable[[], str] | None = None):
        issuer = urlsplit(verifier.issuer)
        if issuer.scheme != "https" or not issuer.netloc or issuer.username or not _uuid(verifier.application_id) or verifier.audience != f"platform93:application:{verifier.application_id}":
            raise ValueError("Invalid Platform93 verification context")
        self._verifier = verifier
        self._machine_token = machine_token
        self._root = f"https://{issuer.netloc}/v1/applications/{verifier.application_id}/authorization"
        self._opener = build_opener(_NoRedirect())
        with _snapshots_lock:
            self._snapshot = _snapshots.setdefault((verifier.issuer, verifier.application_id), _Snapshot())

    def verify(self, token: str) -> Claims:
        claims = self._verifier.verify(token)
        if claims.values.get("act"):
            if self._machine_token is not None:
                raise AccessTokenStatusError("invalid_access_token")
            return claims
        expected = f"platform93:application:{self._verifier.application_id}"
        if claims.values.get("aud") not in (expected, [expected]):
            raise AccessTokenStatusError("invalid_access_token")
        jti = claims.values.get("jti")
        if not isinstance(jti, str) or not _uuid(jti):
            raise AccessTokenStatusError("invalid_access_token")
        if self._machine_token is not None:
            self._verify_live(token, self._machine_token)
        else:
            self._verify_cached(jti)
        return claims

    def _verify_live(self, token: str, machine_token: Callable[[], str]) -> None:
        try:
            request = Request(self._root + "/verify-token",
                              data=json.dumps({"access_token": token}).encode(),
                              headers={"Authorization": "Bearer " + machine_token(), "Content-Type": "application/json"})
            with self._opener.open(request, timeout=5) as response:
                if response.status == 204:
                    return
        except HTTPError as error:
            with error:
                if error.code == 401 and error.headers.get("X-Platform93-Verification-Target") == "true":
                    try:
                        code = json.loads(error.read()).get("code")
                    except (ValueError, AttributeError, OSError):
                        code = None
                    if code in ("authorization_stale", "invalid_access_token", "inactive_user_session",
                                "inactive_machine_client", "oauth_consent_inactive"):
                        raise AccessTokenStatusError(code if code == "authorization_stale" else "invalid_access_token") from None
        except Exception:
            pass
        raise AccessTokenStatusError("authorization_unavailable")

    def _verify_cached(self, jti: str) -> None:
        snapshot = self._snapshot
        with snapshot.lock:
            if time.monotonic() >= snapshot.next_poll:
                snapshot.next_poll = time.monotonic() + 30
                try:
                    request = Request(self._root + "/revocations", headers={"If-None-Match": snapshot.etag} if snapshot.etag else {})
                    with self._opener.open(request, timeout=5) as response:
                        value = json.load(response)
                        if response.status == 200 and isinstance(value, list) and all(_uuid(item) for item in value):
                            snapshot.ids = frozenset(value)
                            snapshot.etag = response.headers.get("ETag", "")
                except HTTPError as error:
                    error.close()
                except (URLError, OSError, ValueError):
                    pass
            if jti in snapshot.ids:
                raise AccessTokenStatusError("authorization_stale")
