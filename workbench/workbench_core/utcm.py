# Community research project. Use at your own risk. No warranty. Provided as is; not affiliated with the author's employer or Microsoft.
"""Commercial-only Microsoft Graph UTCM (Tenant Configuration Management) drift reader (ADR 0086 Phase 2).

Verified Microsoft Learn Graph v1.0 contract:
- GET https://graph.microsoft.com/v1.0/admin/configurationManagement/configurationDrifts
- Least-privilege delegated permission: ConfigurationMonitoring.Read.All
- Cloud availability: Global commercial ONLY (USGov L4/L5/DoD/China return `unsupported-cloud` with ZERO HTTP calls)
- API limits: 30 monitors/tenant, fixed 6h interval, 800 resources/day, fixed drifts retained 30 days.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any

from .profiles import load_cloud_profile

UTCM_DRIFTS_PATH = "/v1.0/admin/configurationManagement/configurationDrifts"
UTCM_MONITORS_PATH = "/v1.0/admin/configurationManagement/configurationMonitors"
UTCM_REQUIRED_SCOPE = "ConfigurationMonitoring.Read.All"
UTCM_API_LIMITS: dict[str, int] = {
    "maxMonitorsPerTenant": 30,
    "monitorIntervalHours": 6,
    "maxResourcesPerDay": 800,
    "fixedDriftRetentionDays": 30,
}
_COMMERCIAL_GRAPH_HOST = "https://graph.microsoft.com"
_MAX_TOP = 25


def _map_resource_type_to_plane(resource_type: str) -> str:
    low = (resource_type or "").strip().lower()
    if low.startswith(("microsoft.aad.", "microsoft.entra.")):
        return "entra"
    if low.startswith(("microsoft.intune.", "microsoft.devicemanagement.")):
        return "intune"
    if low.startswith(
        (
            "microsoft.exchange.",
            "microsoft.teams.",
            "microsoft.compliance.",
            "microsoft.securityandcompliance.",
            "microsoft.sharepoint.",
            "microsoft.defender.",
        )
    ):
        return "m365"
    return "m365"


def _utc_now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _default_cli_backup(cloud: str) -> dict[str, str]:
    if cloud != "commercial":
        return {
            "command": f"# UTCM Graph API is unavailable in cloud {cloud}; verify national-cloud parity on Microsoft Learn.",
            "requiredScope": UTCM_REQUIRED_SCOPE,
        }
    return {
        "command": (
            f"Connect-MgGraph -Environment Global -Scopes {UTCM_REQUIRED_SCOPE}; "
            "Get-MgAdminConfigurationManagementConfigurationDrift"
        ),
        "requiredScope": UTCM_REQUIRED_SCOPE,
    }


def _parse_drifts(payload: Mapping[str, Any]) -> tuple[list[dict[str, Any]], dict[str, int]]:
    raw_items = payload.get("value")
    drifts: list[dict[str, Any]] = []
    by_plane: dict[str, int] = {"entra": 0, "intune": 0, "m365": 0}
    if not isinstance(raw_items, list):
        return drifts, by_plane
    for item in raw_items[:_MAX_TOP]:
        if not isinstance(item, Mapping):
            continue
        resource_type = str(item.get("resourceType") or "")
        plane = _map_resource_type_to_plane(resource_type)
        status = str(item.get("status") or "unknown").lower()
        drifted_props = []
        raw_props = item.get("driftedProperties")
        if isinstance(raw_props, list):
            for prop in raw_props[:16]:
                if isinstance(prop, Mapping):
                    drifted_props.append(
                        {
                            "propertyName": str(prop.get("propertyName") or "")[:128],
                            "currentValue": prop.get("currentValue"),
                            "desiredValue": prop.get("desiredValue"),
                        }
                    )
        # Deliberately strip raw tenantId from returned payload.
        drifts.append(
            {
                "id": str(item.get("id") or "")[:128],
                "monitorId": str(item.get("monitorId") or "")[:128],
                "plane": plane,
                "resourceType": resource_type[:128],
                "baselineResourceDisplayName": str(item.get("baselineResourceDisplayName") or "")[:160],
                "firstReportedDateTime": str(item.get("firstReportedDateTime") or ""),
                "status": status,
                "driftedProperties": drifted_props,
            }
        )
        if status == "active":
            by_plane[plane] = by_plane.get(plane, 0) + 1
    return drifts, by_plane


class UtcmDriftClient:
    """Read-only Commercial Graph UTCM drift collector with zero-HTTP sovereign gating."""

    def __init__(
        self,
        *,
        transport: Callable[[str, Mapping[str, str], float], tuple[int, Mapping[str, Any]]] | None = None,
        timeout_s: float = 4.0,
    ) -> None:
        self._transport = transport
        self.timeout_s = max(1.0, min(float(timeout_s), 15.0))

    def _default_get(self, url: str, headers: Mapping[str, str], timeout_s: float) -> tuple[int, Mapping[str, Any]]:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(url, headers=dict(headers), method="GET")
        try:
            with opener.open(req, timeout=timeout_s) as resp:
                status = int(getattr(resp, "status", 200))
                raw = resp.read(262144)
        except urllib.error.HTTPError as exc:
            raw_err = exc.read(16384) if hasattr(exc, "read") else b""
            try:
                body = json.loads(raw_err.decode("utf-8")) if raw_err else {}
            except (UnicodeDecodeError, json.JSONDecodeError):
                body = {}
            return int(exc.code), body if isinstance(body, dict) else {}
        try:
            parsed = json.loads(raw.decode("utf-8")) if raw else {}
        except (UnicodeDecodeError, json.JSONDecodeError):
            parsed = {}
        return status, parsed if isinstance(parsed, dict) else {}

    def collect_drifts(
        self,
        profile: Mapping[str, Any],
        *,
        token_broker: Any = None,
        top: int = _MAX_TOP,
    ) -> dict[str, Any]:
        cloud = str(profile.get("cloud") or "commercial")
        cloud_cfg = load_cloud_profile(cloud)
        bounded_top = max(1, min(int(top), _MAX_TOP))
        collected_at = _utc_now_iso()
        cli_backup = _default_cli_backup(cloud)

        # Zero-HTTP sovereign cloud gate: UTCM is Global commercial only.
        if cloud != "commercial" or not bool(cloud_cfg.get("supportsUtcm", cloud == "commercial")):
            return {
                "status": "unsupported-cloud",
                "cloud": cloud,
                "collectedAtUtc": collected_at,
                "activeCount": 0,
                "byPlane": {"entra": 0, "intune": 0, "m365": 0},
                "drifts": [],
                "requiredScope": UTCM_REQUIRED_SCOPE,
                "apiLimits": dict(UTCM_API_LIMITS),
                "degradedReason": f"Microsoft Graph UTCM is unavailable in cloud '{cloud}' (Global commercial only).",
                "cliBackup": cli_backup,
            }

        token = ""
        if token_broker is not None and hasattr(token_broker, "acquire_token"):
            try:
                token = str(
                    token_broker.acquire_token(
                        profile,
                        resource=_COMMERCIAL_GRAPH_HOST,
                        scopes=(UTCM_REQUIRED_SCOPE,),
                    )
                    or ""
                )
            except Exception as exc:  # noqa: BLE001
                return {
                    "status": "missing-scope",
                    "cloud": cloud,
                    "collectedAtUtc": collected_at,
                    "activeCount": 0,
                    "byPlane": {"entra": 0, "intune": 0, "m365": 0},
                    "drifts": [],
                    "requiredScope": UTCM_REQUIRED_SCOPE,
                    "apiLimits": dict(UTCM_API_LIMITS),
                    "degradedReason": f"Token acquisition failed for {UTCM_REQUIRED_SCOPE}: {type(exc).__name__}",
                    "cliBackup": cli_backup,
                }

        if not token and self._transport is None:
            return {
                "status": "missing-scope",
                "cloud": cloud,
                "collectedAtUtc": collected_at,
                "activeCount": 0,
                "byPlane": {"entra": 0, "intune": 0, "m365": 0},
                "drifts": [],
                "requiredScope": UTCM_REQUIRED_SCOPE,
                "apiLimits": dict(UTCM_API_LIMITS),
                "degradedReason": f"Missing delegated scope {UTCM_REQUIRED_SCOPE} for UTCM drift read.",
                "cliBackup": cli_backup,
            }

        query = urllib.parse.urlencode({"$top": str(bounded_top)})
        url = f"{_COMMERCIAL_GRAPH_HOST}{UTCM_DRIFTS_PATH}?{query}"
        headers = {"Accept": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"

        getter = self._transport or self._default_get
        try:
            status_code, body = getter(url, headers, self.timeout_s)
        except TimeoutError:
            return {
                "status": "timeout",
                "cloud": cloud,
                "collectedAtUtc": collected_at,
                "activeCount": 0,
                "byPlane": {"entra": 0, "intune": 0, "m365": 0},
                "drifts": [],
                "requiredScope": UTCM_REQUIRED_SCOPE,
                "apiLimits": dict(UTCM_API_LIMITS),
                "degradedReason": "UTCM Graph request timed out.",
                "cliBackup": cli_backup,
            }
        except Exception as exc:  # noqa: BLE001
            return {
                "status": "degraded",
                "cloud": cloud,
                "collectedAtUtc": collected_at,
                "activeCount": 0,
                "byPlane": {"entra": 0, "intune": 0, "m365": 0},
                "drifts": [],
                "requiredScope": UTCM_REQUIRED_SCOPE,
                "apiLimits": dict(UTCM_API_LIMITS),
                "degradedReason": f"UTCM Graph request failed: {type(exc).__name__}",
                "cliBackup": cli_backup,
            }

        if status_code in (401, 403):
            return {
                "status": "missing-scope",
                "cloud": cloud,
                "collectedAtUtc": collected_at,
                "activeCount": 0,
                "byPlane": {"entra": 0, "intune": 0, "m365": 0},
                "drifts": [],
                "requiredScope": UTCM_REQUIRED_SCOPE,
                "apiLimits": dict(UTCM_API_LIMITS),
                "degradedReason": f"HTTP {status_code}: grant {UTCM_REQUIRED_SCOPE} and onboard TCM service principal.",
                "cliBackup": cli_backup,
            }
        if status_code == 404:
            return {
                "status": "degraded",
                "cloud": cloud,
                "collectedAtUtc": collected_at,
                "activeCount": 0,
                "byPlane": {"entra": 0, "intune": 0, "m365": 0},
                "drifts": [],
                "requiredScope": UTCM_REQUIRED_SCOPE,
                "apiLimits": dict(UTCM_API_LIMITS),
                "degradedReason": "UTCM service principal is not yet onboarded in this tenant (HTTP 404).",
                "cliBackup": cli_backup,
            }
        if status_code == 429:
            return {
                "status": "degraded",
                "cloud": cloud,
                "collectedAtUtc": collected_at,
                "activeCount": 0,
                "byPlane": {"entra": 0, "intune": 0, "m365": 0},
                "drifts": [],
                "requiredScope": UTCM_REQUIRED_SCOPE,
                "apiLimits": dict(UTCM_API_LIMITS),
                "degradedReason": "Microsoft Graph UTCM throttled the request (HTTP 429).",
                "cliBackup": cli_backup,
            }
        if not (200 <= status_code < 300):
            return {
                "status": "degraded",
                "cloud": cloud,
                "collectedAtUtc": collected_at,
                "activeCount": 0,
                "byPlane": {"entra": 0, "intune": 0, "m365": 0},
                "drifts": [],
                "requiredScope": UTCM_REQUIRED_SCOPE,
                "apiLimits": dict(UTCM_API_LIMITS),
                "degradedReason": f"Unexpected HTTP {status_code} from Graph UTCM endpoint.",
                "cliBackup": cli_backup,
            }

        drifts, by_plane = _parse_drifts(body)
        active_count = sum(1 for d in drifts if d["status"] == "active")
        return {
            "status": "ok",
            "cloud": cloud,
            "collectedAtUtc": collected_at,
            "activeCount": active_count,
            "byPlane": by_plane,
            "drifts": drifts,
            "requiredScope": UTCM_REQUIRED_SCOPE,
            "apiLimits": dict(UTCM_API_LIMITS),
            "degradedReason": None,
            "cliBackup": cli_backup,
        }
