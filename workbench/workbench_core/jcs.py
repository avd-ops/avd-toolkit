# Community research project. Use at your own risk. No warranty. Provided as is; not affiliated with the author's employer or Microsoft.
"""Pure-stdlib RFC 8785 JSON Canonicalization Scheme (JCS) and Local L2 planHash64 computation."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
from collections.abc import Mapping
from typing import Any

LOCAL_L2_HASH_FIELDS: tuple[str, ...] = (
    "profileId",
    "cloud",
    "tenantHash",
    "operator",
    "catalogHash",
    "actionId",
    "targetRef",
    "params",
    "beforeState",
)
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def _format_es6_number(value: float) -> str:
    """Format a finite IEEE-754 float per RFC 8785 section 3.2.2.3 (ECMAScript Number.toString)."""
    if not math.isfinite(value):
        raise ValueError(f"RFC 8785 JCS rejects non-finite float: {value!r}")
    if value == 0.0:
        return "0"
    neg = value < 0
    abs_val = -value if neg else value
    raw = repr(abs_val)
    if "e" in raw or "E" in raw:
        mant_str, _, exp_str = raw.lower().partition("e")
        exp_val = int(exp_str)
    else:
        mant_str = raw
        exp_val = 0

    if "." in mant_str:
        int_part, _, frac_part = mant_str.partition(".")
        digits_raw = int_part + frac_part
        shift = exp_val - len(frac_part)
    else:
        digits_raw = mant_str
        shift = exp_val

    stripped_leading = digits_raw.lstrip("0") or "0"
    digits = stripped_leading.rstrip("0") or "0"
    trailing_zeros = len(stripped_leading) - len(digits)
    n = shift + trailing_zeros + len(digits)
    k = len(digits)

    if k <= n <= 21:
        body = digits + ("0" * (n - k))
    elif 0 < n <= 21:
        body = f"{digits[:n]}.{digits[n:]}"
    elif -6 < n <= 0:
        body = f"0.{'0' * (-n)}{digits}"
    elif k == 1:
        exp_adj = n - 1
        sign_char = "+" if exp_adj >= 0 else "-"
        body = f"{digits}e{sign_char}{abs(exp_adj)}"
    else:
        exp_adj = n - 1
        sign_char = "+" if exp_adj >= 0 else "-"
        body = f"{digits[0]}.{digits[1:]}e{sign_char}{abs(exp_adj)}"
    return f"-{body}" if neg else body


def _canonicalize_value(value: Any, *, _depth: int = 0) -> str:
    if _depth > 64:
        raise ValueError("RFC 8785 JCS nesting depth exceeded 64")
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return _format_es6_number(value)
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError("RFC 8785 JCS rejects unpaired surrogates") from exc
        return json.dumps(value, ensure_ascii=False, allow_nan=False)
    if isinstance(value, (list, tuple)):
        items = ",".join(_canonicalize_value(item, _depth=_depth + 1) for item in value)
        return f"[{items}]"
    if isinstance(value, Mapping):
        entries: list[tuple[bytes, str, Any]] = []
        for k, v in value.items():
            if not isinstance(k, str):
                raise TypeError(f"RFC 8785 JCS requires string object keys, got {type(k).__name__}")
            try:
                utf16_key = k.encode("utf-16-be")
            except UnicodeEncodeError as exc:
                raise ValueError("RFC 8785 JCS rejects unpaired surrogates in keys") from exc
            entries.append((utf16_key, k, v))
        entries.sort(key=lambda item: item[0])
        parts = [
            f"{_canonicalize_value(k, _depth=_depth + 1)}:{_canonicalize_value(v, _depth=_depth + 1)}"
            for _, k, v in entries
        ]
        return "{" + ",".join(parts) + "}"
    raise TypeError(f"Unsupported type for RFC 8785 JCS: {type(value).__name__}")


def canonicalize_jcs(value: Any) -> str:
    """Serialize `value` deterministically using RFC 8785 JSON Canonicalization Scheme."""
    return _canonicalize_value(value, _depth=0)


def compute_local_l2_plan_hash64(fields: Mapping[str, Any]) -> str:
    """Compute the 64-char lowercase SHA-256 planHash64 over the exact 9 canonical fields."""
    if not isinstance(fields, Mapping):
        raise TypeError("fields must be a mapping")
    missing = [name for name in LOCAL_L2_HASH_FIELDS if name not in fields]
    if missing:
        raise ValueError(f"Missing required planHash64 fields: {missing}")
    canonical_doc = {name: fields[name] for name in LOCAL_L2_HASH_FIELDS}
    canonical_bytes = canonicalize_jcs(canonical_doc).encode("utf-8")
    return hashlib.sha256(canonical_bytes).hexdigest()


def verify_plan_hash64(expected_hash64: str, actual_hash64: str) -> bool:
    """Constant-time validation of full 64-char lowercase hex planHash64."""
    if not isinstance(expected_hash64, str) or not isinstance(actual_hash64, str):
        return False
    if not _HEX64_RE.fullmatch(expected_hash64) or not _HEX64_RE.fullmatch(actual_hash64):
        return False
    return hmac.compare_digest(expected_hash64, actual_hash64)
