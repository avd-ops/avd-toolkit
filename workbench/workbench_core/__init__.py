# Community research project. Use at your own risk. No warranty. Provided as is; not affiliated with the author's employer or Microsoft.
"""Core Phase 1 Workbench Engine: profiles, brokered auth, JCS hashing, action catalog, adapters, audit, executor."""

from __future__ import annotations

PLANE_KEYS: tuple[str, ...] = ("azure", "avd", "entra", "intune", "m365", "power-platform")
CLOUD_IDS: tuple[str, ...] = ("commercial", "usgov-gcc", "usgov-gcchigh", "usgov-dod")

__all__ = [
    "CLOUD_IDS",
    "PLANE_KEYS",
]
