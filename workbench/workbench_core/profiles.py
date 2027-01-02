# Community research project. Use at your own risk. No warranty. Provided as is; not affiliated with the author's employer or Microsoft.
"""Single-active-tenant profile store, sovereign cloud loader, isolated CLI dirs, and local-ollama validator."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import CLOUD_IDS, PLANE_KEYS

DEFAULT_WORKBENCH_ROOT = Path(__file__).resolve().parent.parent


def _resolve_default_contracts_dir() -> Path:
    source_dir = DEFAULT_WORKBENCH_ROOT / "contracts"
    if (source_dir / "cloud-profiles.v1.json").is_file():
        return source_dir
    mcp_pkg = DEFAULT_WORKBENCH_ROOT / "mcp_server"
    if mcp_pkg.is_dir() and str(mcp_pkg) not in sys.path:
        sys.path.insert(0, str(mcp_pkg))
    try:
        from avd_swarm_mcp import resolve_repo_root

        candidate = resolve_repo_root() / "contracts"
        if (candidate / "cloud-profiles.v1.json").is_file():
            return candidate
    except (ImportError, FileNotFoundError, OSError):
        return source_dir
    return source_dir


DEFAULT_CONTRACTS_DIR = _resolve_default_contracts_dir()


def default_tenant_hash(profile_id: str) -> str:
    """Standardized 64-hex fallback tenantHash derived from profileId."""
    return hashlib.sha256(profile_id.encode("utf-8")).hexdigest()

_PROFILE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_TENANT_HASH_RE = re.compile(r"^(?:sha256:)?[0-9a-f]{16,64}$")
_FORBIDDEN_PROFILE_KEYS = frozenset(
    {
        "token",
        "accesstoken",
        "access_token",
        "refreshtoken",
        "refresh_token",
        "idtoken",
        "id_token",
        "secret",
        "clientsecret",
        "client_secret",
        "password",
        "passwd",
        "pwd",
        "apikey",
        "api_key",
        "byo_cloud",
        "byocloud",
    }
)
_CLOUD_PROFILES_CACHE: dict[str, dict[str, Any]] = {}


class ProfileError(ValueError):
    """Raised on invalid tenant profile, cloud profile, or unsafe persistence state."""


class LocalOllamaUrlError(ValueError):
    """Raised when a local-ollama URL fails loopback, redirect, userinfo, or scheme validation."""


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject HTTP 3xx redirects unconditionally for local-ollama SSRF defense."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise LocalOllamaUrlError(f"HTTP redirects are forbidden for local-ollama requests (status {code})")


def _assert_safe_filesystem_path(path: Path) -> None:
    """Refuse symlinks, Windows directory junctions/reparse points, and Alternate Data Streams."""
    raw = str(path)
    if os.name == "nt":
        # Allow drive prefix like C:\, reject any other ':' (Windows ADS)
        check_part = raw[2:] if (len(raw) >= 2 and raw[1] == ":" and raw[0].isalpha()) else raw
        if ":" in check_part:
            raise ProfileError(f"Alternate Data Stream refused in path: {raw!r}")
    else:
        if ":" in raw:
            raise ProfileError(f"Colon syntax refused in path: {raw!r}")

    cur = path
    for ancestor in (cur, *cur.parents):
        if not ancestor.exists() and not ancestor.is_symlink():
            continue
        try:
            st = os.lstat(ancestor)
        except OSError:
            continue
        if stat.S_ISLNK(st.st_mode):
            raise ProfileError(f"Symlink refused in profile path: {ancestor!r}")
        if os.name == "nt" and (getattr(st, "st_file_attributes", 0) & 0x0400):
            raise ProfileError(f"Reparse point / junction refused in profile path: {ancestor!r}")


def _set_owner_only_permissions(path: Path, *, is_dir: bool = False) -> None:
    if os.name != "nt":
        os.chmod(path, 0o700 if is_dir else 0o600)
        return
    # Best-effort owner-only NTFS ACL on Windows via icacls (without invoking shell=True).
    icacls = shutil.which("icacls")
    if not icacls:
        return
    user = os.environ.get("USERNAME") or ""
    if not user or any(c in user for c in ("\r", "\n", "\x00")):
        return
    grant = f"{user}:(OI)(CI)F" if is_dir else f"{user}:F"
    subprocess.run(
        [icacls, str(path), "/inheritance:r", "/grant:r", grant],
        capture_output=True,
        text=True,
        check=False,
        shell=False,
    )


def _read_cloud_profiles_doc(contracts_dir: Path | None = None) -> dict[str, Any]:
    base = Path(contracts_dir) if contracts_dir is not None else DEFAULT_CONTRACTS_DIR
    resolved = str(base.resolve())
    cached = _CLOUD_PROFILES_CACHE.get(resolved)
    if cached is not None:
        return cached
    profile_path = base / "cloud-profiles.v1.json"
    if not profile_path.is_file():
        raise FileNotFoundError(f"Missing cloud-profiles.v1.json at {profile_path}")
    doc = json.loads(profile_path.read_text(encoding="utf-8"))
    if doc.get("schema") != "avd-cloud-profiles/v1":
        raise ProfileError(f"Unexpected cloud-profiles schema: {doc.get('schema')!r}")
    _CLOUD_PROFILES_CACHE[resolved] = doc
    return doc


def load_cloud_profile(cloud: str, contracts_dir: Path | None = None) -> dict[str, Any]:
    """Load sovereign cloud endpoints and CLI cloud names from contracts/cloud-profiles.v1.json."""
    if not isinstance(cloud, str) or cloud not in CLOUD_IDS:
        raise ProfileError(f"Unsupported cloud {cloud!r}; expected one of {CLOUD_IDS}")
    doc = _read_cloud_profiles_doc(contracts_dir)
    profiles = doc.get("profiles") or {}
    entry = profiles.get(cloud)
    if not isinstance(entry, dict):
        raise ProfileError(f"Cloud profile {cloud!r} missing from cloud-profiles.v1.json")
    return dict(entry)


def resolve_c26_cloud(cloud: str, contracts_dir: Path | None = None) -> str:
    """Map Phase 1 4-cloud ID (`commercial|usgov-gcc|usgov-gcchigh|usgov-dod`) to C26 (`commercial|usgov`)."""
    if not isinstance(cloud, str) or cloud not in CLOUD_IDS:
        raise ProfileError(f"Unsupported cloud {cloud!r}; expected one of {CLOUD_IDS}")
    doc = _read_cloud_profiles_doc(contracts_dir)
    c26_map = doc.get("c26Map") or {}
    mapped = c26_map.get(cloud)
    if mapped not in ("commercial", "usgov"):
        raise ProfileError(f"Invalid c26Map entry for {cloud!r}: {mapped!r}")
    return str(mapped)


def resolve_portal_origin(cloud: str, plane: str, contracts_dir: Path | None = None) -> str:
    """Resolve the pinned HTTPS admin portal origin for a `(cloud, plane)` pair."""
    profile = load_cloud_profile(cloud, contracts_dir=contracts_dir)
    origins = profile.get("portalOrigins")
    if not isinstance(origins, dict):
        raise ProfileError(f"Cloud profile {cloud!r} missing portalOrigins map")
    if not isinstance(plane, str) or plane not in origins:
        raise ProfileError(f"Unsupported plane {plane!r} for cloud {cloud!r}; expected one of {sorted(origins)}")
    origin = str(origins[plane]).rstrip("/")
    if not origin.startswith("https://"):
        raise ProfileError(f"Portal origin for ({cloud!r}, {plane!r}) must use https://")
    return origin


def allowed_portal_origins_by_cloud(plane: str, contracts_dir: Path | None = None) -> dict[str, list[str]]:
    """Return cloud-pinned portal origin allowlists across all 4 clouds for a given admin plane."""
    return {
        cloud_id: [resolve_portal_origin(cloud_id, plane, contracts_dir=contracts_dir)]
        for cloud_id in CLOUD_IDS
    }


def assert_runtime_byo_cloud_non_sticky(profile: dict[str, Any]) -> None:
    """Refuse `byo-cloud` or any secret/token field from being persisted in tenant-profile/v1."""
    if not isinstance(profile, dict):
        raise ProfileError("Profile must be a JSON object")
    ai_mode = profile.get("aiMode")
    if ai_mode == "byo-cloud":
        raise ProfileError("aiMode='byo-cloud' is runtime session-only and must never be persisted")
    for k in profile:
        if str(k).lower() in _FORBIDDEN_PROFILE_KEYS:
            raise ProfileError(f"Forbidden secret/token/non-sticky key in profile: {k!r}")


def validate_tenant_profile(profile: dict[str, Any], contracts_dir: Path | None = None) -> dict[str, Any]:
    """Validate a tenant profile dict against tenant-profile/v1 and non-sticky/secret rules."""
    assert_runtime_byo_cloud_non_sticky(profile)

    required = ("profileId", "label", "cloud", "badgeColorToken", "authMode", "enabledPlanes", "aiMode")
    for req in required:
        if req not in profile:
            raise ProfileError(f"Missing required profile field: {req!r}")

    allowed_keys = set(required) | {
        "publicClientId",
        "tenantHash",
        "active",
        "witnessEnabled",
        "federationEnabled",
        "itAdminsMcpOptIn",
        "createdAtUtc",
        "updatedAtUtc",
    }
    extra = [k for k in profile if k not in allowed_keys]
    if extra:
        raise ProfileError(f"Unexpected additional profile properties: {extra!r}")

    profile_id = profile["profileId"]
    if not isinstance(profile_id, str) or not _PROFILE_ID_RE.fullmatch(profile_id):
        raise ProfileError(f"Invalid profileId: {profile_id!r}")

    label = profile["label"]
    if not isinstance(label, str) or not (1 <= len(label) <= 80):
        raise ProfileError("label must be 1..80 characters")

    cloud = profile["cloud"]
    if not isinstance(cloud, str) or cloud not in CLOUD_IDS:
        raise ProfileError(f"Invalid cloud: {cloud!r}")
    load_cloud_profile(cloud, contracts_dir)

    badge = profile["badgeColorToken"]
    if not isinstance(badge, str) or not (1 <= len(badge) <= 64):
        raise ProfileError("badgeColorToken must be 1..64 characters")

    auth_mode = profile["authMode"]
    if auth_mode not in ("cli-broker", "byo-public-client"):
        raise ProfileError(f"Invalid authMode: {auth_mode!r}")

    public_client_id = profile.get("publicClientId")
    if public_client_id is not None and (not isinstance(public_client_id, str) or not _UUID_RE.fullmatch(public_client_id)):
        raise ProfileError(f"Invalid publicClientId UUID: {public_client_id!r}")

    planes = profile["enabledPlanes"]
    if not isinstance(planes, list) or not (1 <= len(planes) <= 6):
        raise ProfileError("enabledPlanes must contain 1..6 planes")
    if len(set(planes)) != len(planes):
        raise ProfileError("enabledPlanes must not contain duplicates")
    for p in planes:
        if p not in PLANE_KEYS:
            raise ProfileError(f"Unsupported plane key in enabledPlanes: {p!r}")

    ai_mode = profile["aiMode"]
    if ai_mode not in ("deterministic", "local-ollama"):
        raise ProfileError(f"Invalid aiMode {ai_mode!r}; expected 'deterministic' or 'local-ollama'")

    if "tenantHash" in profile and profile["tenantHash"] is not None:
        th = profile["tenantHash"]
        if not isinstance(th, str) or not _TENANT_HASH_RE.fullmatch(th):
            raise ProfileError(f"Invalid tenantHash: {th!r}")

    if "active" in profile and not isinstance(profile["active"], bool):
        raise ProfileError("active must be a boolean")

    for opt_key in ("witnessEnabled", "federationEnabled", "itAdminsMcpOptIn"):
        if opt_key in profile and not isinstance(profile[opt_key], bool):
            raise ProfileError(f"{opt_key} must be a boolean")

    if profile.get("itAdminsMcpOptIn") is True and cloud != "commercial":
        raise ProfileError("itAdminsMcpOptIn is only permitted on 'commercial' cloud profiles")

    # Cross-validate with ArtifactSchemaRegistry when available under contracts_dir.
    base_contracts = Path(contracts_dir) if contracts_dir is not None else DEFAULT_CONTRACTS_DIR
    schema_file = base_contracts / "artifacts" / "tenant-profile.v1.schema.json"
    if schema_file.is_file():
        wb_root = base_contracts.parent
        mcp_pkg = wb_root / "mcp_server"
        if mcp_pkg.is_dir():
            import sys

            if str(mcp_pkg) not in sys.path:
                sys.path.insert(0, str(mcp_pkg))
            from avd_swarm_mcp import contracts as mcp_contracts

            schema = json.loads(schema_file.read_text(encoding="utf-8"))
            errs = mcp_contracts.validate_against_schema(profile, schema)
            if errs:
                raise ProfileError("; ".join(errs))

    return dict(profile)


def _normalize_local_ollama_parts(url: str) -> tuple[str, int | None]:
    """Validate and return (literal_loopback_host, optional_port) for local-ollama."""
    if not isinstance(url, str) or not url.strip():
        raise LocalOllamaUrlError("local-ollama URL must be a non-empty string")
    candidate = url.strip()
    if any(c.isspace() or ord(c) < 0x20 or ord(c) == 0x7F for c in candidate):
        raise LocalOllamaUrlError("local-ollama URL must not contain whitespace or control characters")
    parsed = urllib.parse.urlsplit(candidate)
    if parsed.scheme.lower() != "http":
        raise LocalOllamaUrlError(f"local-ollama URL must use http scheme only, got {parsed.scheme!r}")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise LocalOllamaUrlError("local-ollama URL must not contain userinfo")
    if parsed.query or parsed.fragment:
        raise LocalOllamaUrlError("local-ollama URL must not contain query or fragment")
    if parsed.path not in ("", "/", "/api/tags"):
        raise LocalOllamaUrlError(f"local-ollama path must be empty, '/', or '/api/tags', got {parsed.path!r}")

    netloc = parsed.netloc
    if not netloc:
        raise LocalOllamaUrlError("local-ollama URL missing host")
    if netloc.startswith("["):
        end_bracket = netloc.find("]")
        if end_bracket <= 0:
            raise LocalOllamaUrlError("Malformed IPv6 bracketed host in local-ollama URL")
        raw_host = netloc[: end_bracket + 1]
        rest = netloc[end_bracket + 1 :]
        if raw_host != "[::1]":
            raise LocalOllamaUrlError(f"local-ollama IPv6 host must be literally [::1], got {raw_host!r}")
        literal_host = "[::1]"
        if rest:
            if not rest.startswith(":") or not rest[1:].isascii() or not rest[1:].isdigit():
                raise LocalOllamaUrlError(f"Invalid port in local-ollama URL: {rest!r}")
            port: int | None = int(rest[1:])
            if not (1 <= port <= 65535):
                raise LocalOllamaUrlError(f"Port out of range in local-ollama URL: {port}")
        else:
            port = None
    else:
        host_part, sep, port_part = netloc.partition(":")
        if host_part != "127.0.0.1":
            raise LocalOllamaUrlError(f"local-ollama host must be literally 127.0.0.1 or [::1], got {host_part!r}")
        literal_host = "127.0.0.1"
        if sep:
            if not port_part.isascii() or not port_part.isdigit():
                raise LocalOllamaUrlError(f"Invalid port in local-ollama URL: {port_part!r}")
            port = int(port_part)
            if not (1 <= port <= 65535):
                raise LocalOllamaUrlError(f"Port out of range in local-ollama URL: {port}")
        else:
            port = None

    return literal_host, port


def validate_local_ollama_url(url: str) -> str:
    """Strictly validate a local-ollama endpoint URL (http only, literal 127.0.0.1 or [::1], no userinfo)."""
    literal_host, port = _normalize_local_ollama_parts(url)
    host_const = "[::1]" if literal_host == "[::1]" else "127.0.0.1"
    if port is not None:
        return f"http://{host_const}:{int(port)}"
    return f"http://{host_const}"


def build_local_ollama_opener() -> urllib.request.OpenerDirector:
    """Build an isolated urllib opener with proxies disabled (trust_env=False equivalent) and redirects rejected."""
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirectHandler())


def probe_local_ollama(
    url: str,
    *,
    opener: urllib.request.OpenerDirector | None = None,
    timeout_s: float = 2.0,
) -> dict[str, Any]:
    """Validate and probe a local-ollama HTTP endpoint without proxy env vars or redirects."""
    literal_host, port = _normalize_local_ollama_parts(url)
    host_const = "[::1]" if literal_host == "[::1]" else "127.0.0.1"
    if port is not None:
        port_num = int(port)
        if not (1 <= port_num <= 65535):
            raise LocalOllamaUrlError(f"Port out of range in local-ollama URL: {port_num}")
        safe_base = f"http://{host_const}:{port_num}"
    else:
        safe_base = f"http://{host_const}"
    target = f"{safe_base}/api/tags"
    req = urllib.request.Request(target, method="GET")
    client = opener or build_local_ollama_opener()
    try:
        with client.open(req, timeout=timeout_s) as resp:
            status = getattr(resp, "status", 200)
            if 300 <= status < 400:
                raise LocalOllamaUrlError(f"HTTP redirects are forbidden for local-ollama (status {status})")
            raw = resp.read(65536)
    except LocalOllamaUrlError:
        raise
    except urllib.error.HTTPError as exc:
        if 300 <= exc.code < 400:
            raise LocalOllamaUrlError(f"HTTP redirects are forbidden for local-ollama (status {exc.code})") from exc
        raise LocalOllamaUrlError(f"local-ollama probe failed with HTTP {exc.code}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise LocalOllamaUrlError(f"local-ollama probe failed: {exc}") from exc

    try:
        parsed = json.loads(raw.decode("utf-8")) if raw else {}
    except (UnicodeDecodeError, json.JSONDecodeError):
        parsed = {}
    models = []
    if isinstance(parsed, dict) and isinstance(parsed.get("models"), list):
        models = [str(m.get("name")) for m in parsed["models"] if isinstance(m, dict) and m.get("name")]
    return {"ok": True, "url": safe_base, "models": models}


class ProfileStore:
    """Thread-safe, atomic single-active-tenant profile manager with isolated CLI config dirs."""

    def __init__(
        self,
        state_dir: Path,
        contracts_dir: Path | None = None,
        *,
        on_profile_switch: Callable[[str], None] | None = None,
    ) -> None:
        self.state_dir = Path(state_dir)
        _assert_safe_filesystem_path(self.state_dir)
        self.contracts_dir = Path(contracts_dir) if contracts_dir is not None else DEFAULT_CONTRACTS_DIR
        self._lock = threading.RLock()
        self._profiles_file = self.state_dir / "profiles.json"
        self._cli_root = self.state_dir / "cli_profiles"
        self._caches: dict[str, Any] = {}
        self._switch_callbacks: list[Callable[[str], None]] = []
        if on_profile_switch is not None:
            self._switch_callbacks.append(on_profile_switch)
        self._bridge_ref: Any = None
        self.state_dir.mkdir(parents=True, exist_ok=True)
        _set_owner_only_permissions(self.state_dir, is_dir=True)
        self._cli_root.mkdir(parents=True, exist_ok=True)
        _set_owner_only_permissions(self._cli_root, is_dir=True)

    def register_switch_callback(self, callback: Callable[[str], None]) -> None:
        with self._lock:
            self._switch_callbacks.append(callback)

    def bind_bridge(self, bridge: Any) -> None:
        """Bind a LocalBridgeState so activate_profile rotates its CSRF HMAC key."""
        with self._lock:
            self._bridge_ref = bridge

    def cache_get(self, key: str) -> Any:
        with self._lock:
            return self._caches.get(key)

    def cache_set(self, key: str, value: Any) -> None:
        with self._lock:
            self._caches[key] = value

    def clear_caches(self) -> None:
        with self._lock:
            self._caches.clear()

    def _load_all_unlocked(self) -> dict[str, dict[str, Any]]:
        _assert_safe_filesystem_path(self._profiles_file)
        if not self._profiles_file.exists():
            return {}
        st = os.lstat(self._profiles_file)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_nlink > 1:
            raise ProfileError("Refusing unsafe profiles.json (symlink or hardlink)")
        raw = self._profiles_file.read_text(encoding="utf-8")
        if not raw.strip():
            return {}
        doc = json.loads(raw)
        if not isinstance(doc, dict):
            raise ProfileError("profiles.json must contain a JSON object")
        profiles = doc.get("profiles") or {}
        if not isinstance(profiles, dict):
            raise ProfileError("profiles.json 'profiles' must be an object")
        out: dict[str, dict[str, Any]] = {}
        for pid, pdata in profiles.items():
            validated = validate_tenant_profile(pdata, self.contracts_dir)
            if validated["profileId"] != pid:
                raise ProfileError(f"Mismatched profileId key {pid!r} != {validated['profileId']!r}")
            out[pid] = validated
        return out

    def _save_all_unlocked(self, profiles: dict[str, dict[str, Any]]) -> None:
        _assert_safe_filesystem_path(self.state_dir)
        _assert_safe_filesystem_path(self._profiles_file)
        payload = {
            "version": 1,
            "updatedAtUtc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "profiles": profiles,
        }
        encoded = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
        fd, tmp_name = tempfile.mkstemp(prefix=".profiles-", suffix=".tmp", dir=str(self.state_dir))
        tmp_path = Path(tmp_name)
        try:
            if os.name != "nt":
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(encoded)
                fh.flush()
                os.fsync(fh.fileno())
            _set_owner_only_permissions(tmp_path, is_dir=False)
            os.replace(tmp_path, self._profiles_file)
            _set_owner_only_permissions(self._profiles_file, is_dir=False)
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise

    def list_profiles(self) -> list[dict[str, Any]]:
        with self._lock:
            profiles = self._load_all_unlocked()
            return [dict(profiles[k]) for k in sorted(profiles.keys())]

    def get_profile(self, profile_id: str) -> dict[str, Any] | None:
        with self._lock:
            profiles = self._load_all_unlocked()
            entry = profiles.get(profile_id)
            return dict(entry) if entry is not None else None

    def get_active_profile(self) -> dict[str, Any] | None:
        with self._lock:
            profiles = self._load_all_unlocked()
            for entry in profiles.values():
                if entry.get("active") is True:
                    return dict(entry)
            return None

    def save_profile(self, profile: dict[str, Any]) -> dict[str, Any]:
        """Validate and atomically save a tenant profile; enforces single-active-profile invariant."""
        with self._lock:
            now_iso = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            candidate = dict(profile)
            candidate.setdefault("createdAtUtc", now_iso)
            candidate["updatedAtUtc"] = now_iso
            validated = validate_tenant_profile(candidate, self.contracts_dir)
            pid = validated["profileId"]

            profiles = self._load_all_unlocked()
            prev_active = next((v for v in profiles.values() if v.get("active") is True), None)
            prev_sig = (
                (prev_active["profileId"], prev_active["cloud"], prev_active.get("tenantHash"))
                if prev_active is not None
                else None
            )

            if pid in profiles and "createdAtUtc" not in profile:
                validated["createdAtUtc"] = profiles[pid].get("createdAtUtc", now_iso)

            if validated.get("active") is True:
                for other_id, other in profiles.items():
                    if other_id != pid and other.get("active"):
                        other["active"] = False
            elif not profiles and "active" not in profile:
                validated["active"] = False

            profiles[pid] = validated
            self._save_all_unlocked(profiles)
            self.ensure_cli_dirs(pid)

            new_active = next((v for v in profiles.values() if v.get("active") is True), None)
            new_sig = (
                (new_active["profileId"], new_active["cloud"], new_active.get("tenantHash"))
                if new_active is not None
                else None
            )
            if prev_sig != new_sig:
                self._notify_profile_switch(new_active["profileId"] if new_active else pid)
            return dict(validated)

    def delete_profile(self, profile_id: str) -> bool:
        with self._lock:
            if not _PROFILE_ID_RE.fullmatch(profile_id):
                raise ProfileError(f"Invalid profileId: {profile_id!r}")
            profiles = self._load_all_unlocked()
            if profile_id not in profiles:
                return False
            was_active = profiles[profile_id].get("active") is True
            del profiles[profile_id]
            self._save_all_unlocked(profiles)
            if was_active:
                self._notify_profile_switch("")
            return True

    def ensure_cli_dirs(self, profile_id: str) -> dict[str, Path]:
        if not _PROFILE_ID_RE.fullmatch(profile_id):
            raise ProfileError(f"Invalid profileId: {profile_id!r}")
        base = self._cli_root / profile_id
        _assert_safe_filesystem_path(base)
        base.mkdir(parents=True, exist_ok=True)
        _set_owner_only_permissions(base, is_dir=True)
        dirs: dict[str, Path] = {}
        for tool in ("azure", "pac", "m365"):
            sub = base / tool
            _assert_safe_filesystem_path(sub)
            sub.mkdir(parents=True, exist_ok=True)
            _set_owner_only_permissions(sub, is_dir=True)
            dirs[tool] = sub
        return dirs

    def get_cli_env(self, profile_id: str) -> dict[str, str]:
        """Return isolated per-profile CLI config directory environment variables."""
        dirs = self.ensure_cli_dirs(profile_id)
        return {
            "AZURE_CONFIG_DIR": str(dirs["azure"]),
            "PAC_CONFIG_DIR": str(dirs["pac"]),
            "M365_CONFIG_DIR": str(dirs["m365"]),
        }

    def _notify_profile_switch(self, profile_id: str) -> None:
        self._caches.clear()
        for cb in list(self._switch_callbacks):
            cb(profile_id)
        if self._bridge_ref is not None and hasattr(self._bridge_ref, "rotate_csrf_secret"):
            self._bridge_ref.rotate_csrf_secret()

    def activate_profile(self, profile_id: str) -> dict[str, Any]:
        """Switch active tenant profile, clear caches, invalidate pending plans, and rotate CSRF key."""
        with self._lock:
            if not _PROFILE_ID_RE.fullmatch(profile_id):
                raise ProfileError(f"Invalid profileId: {profile_id!r}")
            profiles = self._load_all_unlocked()
            if profile_id not in profiles:
                raise ProfileError(f"Profile {profile_id!r} not found")
            now_iso = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            for pid, pdata in profiles.items():
                pdata["active"] = pid == profile_id
                if pid == profile_id:
                    pdata["updatedAtUtc"] = now_iso
            self._save_all_unlocked(profiles)
            self.ensure_cli_dirs(profile_id)
            self._notify_profile_switch(profile_id)
            return dict(profiles[profile_id])
