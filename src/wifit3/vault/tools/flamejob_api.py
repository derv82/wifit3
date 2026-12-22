"""flamejob client: the REST API of a flamejob server (``flamejobd``), authenticated with an
``fj_…`` API key as a bearer token."""
import http.client
import json
import ssl
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Optional

from wifit3.crack.wpa_psk import hashcat_plain

TIMEOUT_SECONDS = 10.0
WPA_HASH_TYPE = 22000
STRAIGHT_ATTACK = 0
_GATEWAY_ERRORS = (502, 503, 504)


class FlamejobError(Exception):
    """The server answered with an error; the message is the server's own."""


class FlamejobUnreachable(FlamejobError):
    """No answer from the server, or an answer that isn't its API."""


@dataclass(frozen=True)
class ServerWordlist:
    file_id: str
    name: str


@dataclass(frozen=True)
class JobStatus:
    state: str          # queued, assigned, running, paused, completed, exhausted, cancelled, error
    progress: float     # 0.0 to 1.0
    cracked: int
    total: int


class FlamejobApi:
    def __init__(self, url: str, api_key: str, ca_bundle: Optional[str] = None) -> None:
        self.base = server_base(url)
        self.api_key = _normalize_api_key(api_key)
        self._ssl_context = ssl.create_default_context(cafile=ca_bundle) if ca_bundle else None

    def check_access(self) -> str:
        """The user the key belongs to."""
        me = self._json("GET", "/auth/me")
        with _reply_to("/auth/me"):
            return str(me["username"])

    def wordlists(self) -> list[ServerWordlist]:
        files = self._json("GET", "/files")
        with _reply_to("/files"):
            return [ServerWordlist(str(f["id"]), str(f["name"])) for f in files
                    if f.get("kind") == "wordlist"]

    def create_hashlist(self, name: str, sensitive: bool) -> str:
        hashlist = self._json("POST", "/hashlists",
                              {"name": name, "hash_type": WPA_HASH_TYPE, "sensitive": sensitive})
        with _reply_to("/hashlists"):
            return str(hashlist["id"])

    def upload_hashes(self, hashlist_id: str, hashlines: list[str]) -> None:
        body = ("\n".join(hashlines) + "\n").encode("utf-8")
        self._request("POST", f"/hashlists/{_segment(hashlist_id)}/hashes", body,
                      {"Content-Type": "text/plain"})

    def create_job(self, name: str, hashlist_id: str, wordlist_id: str) -> str:
        config = {"wordlist_file_id": wordlist_id, "mask": None, "rule_file_ids": [],
                  "extra_args": []}
        job = self._json("POST", "/jobs", {"name": name, "hashlist_id": hashlist_id,
                                           "attack_mode": STRAIGHT_ATTACK, "priority": None,
                                           "config": config})
        with _reply_to("/jobs"):
            return str(job["id"])

    def job_status(self, job_id: str) -> JobStatus:
        job = self._json("GET", f"/jobs/{_segment(job_id)}")
        with _reply_to("/jobs/{id}"):
            return JobStatus(state=str(job["state"]), progress=float(job["progress"]),
                             cracked=int(job["cracked"]), total=int(job["total"]))

    def cracked_keys(self, hashlist_id: str) -> list[str]:
        cracked = self._json("GET", f"/hashlists/{_segment(hashlist_id)}/cracked")
        with _reply_to("/hashlists/{id}/cracked"):
            return [hashcat_plain(str(c["plain"])) for c in cracked if c.get("plain")]

    def cancel_job(self, job_id: str) -> None:
        self._request("POST", f"/jobs/{_segment(job_id)}/cancel", None, {})

    def _json(self, method: str, path: str, body: Any = None) -> Any:
        data = None if body is None else json.dumps(body).encode("utf-8")
        headers = {"Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        raw = self._request(method, path, data, headers)
        try:
            return json.loads(raw)
        except ValueError:
            raise FlamejobUnreachable(f"{self.base} is not a flamejob API") from None

    def _request(self, method: str, path: str, data: Optional[bytes],
                 headers: dict[str, str]) -> bytes:
        headers = {**headers, "Authorization": f"Bearer {self.api_key}"}
        try:
            request = urllib.request.Request(self.base + path, data=data, headers=headers,
                                             method=method)
            with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS,
                                        context=self._ssl_context) as response:
                return response.read()
        except urllib.error.HTTPError as e:
            raise self._http_error(e) from None
        except urllib.error.URLError as e:
            raise FlamejobUnreachable(f"Cannot reach {self.base}: {e.reason}") from None
        except OSError as e:
            raise FlamejobUnreachable(f"Cannot reach {self.base}: {e}") from None
        except (ValueError, OverflowError, http.client.InvalidURL):
            raise FlamejobError(f"Invalid server URL: {self.base}") from None
        except http.client.HTTPException:
            raise FlamejobUnreachable(f"{self.base} is not a flamejob API") from None

    def _http_error(self, error: urllib.error.HTTPError) -> FlamejobError:
        try:
            problem = json.loads(error.read() or b"")
        except (ValueError, OSError):
            problem = None
        detail = ""
        if isinstance(problem, dict):
            detail = str(problem.get("detail") or problem.get("title") or "")
        message = f"HTTP {error.code} from {self.base}" + (f": {detail}" if detail else "")
        if error.code in _GATEWAY_ERRORS:
            return FlamejobUnreachable(message)
        return FlamejobError(message)


@contextmanager
def _reply_to(request: str) -> Generator[None]:
    try:
        yield
    except (KeyError, TypeError, ValueError, AttributeError):
        raise FlamejobError(f"Unexpected reply to {request}") from None


def server_base(url: str) -> str:
    """``host:8443`` (scheme optional, trailing slash ignored) to ``http://host:8443``."""
    base = url.strip().rstrip("/")
    if "://" not in base:
        base = "http://" + base
    return base


def _normalize_api_key(api_key: str) -> str:
    key = api_key.strip()
    return key[7:].strip() if key.lower().startswith("bearer ") else key


def _segment(server_id: str) -> str:
    return urllib.parse.quote(server_id, safe="")
