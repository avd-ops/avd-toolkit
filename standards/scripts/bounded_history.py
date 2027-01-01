#!/usr/bin/env python3
"""Bounded historical release-zip downloader and verifier for pins.yml (pure stdlib).

Replaces unbounded `gh release list --limit 200` download loops with explicit caps on release
count, per-archive bytes, aggregate bytes, and elapsed seconds, reporting incomplete auxiliary
coverage explicitly (avd-ops/docs/sot-claim-verification-spec.md section 3.4).

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""
import argparse
import json
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "bundle"))
import build_site

DEFAULT_MAX_RELEASES = 10
DEFAULT_MAX_ARCHIVE_BYTES = 10 * 1024 * 1024
DEFAULT_MAX_TOTAL_BYTES = 50 * 1024 * 1024
DEFAULT_MAX_ELAPSED_SECONDS = 120
EXPECTED_OIDC_ISSUER = "https://token.actions.githubusercontent.com"
ALLOWED_FALLBACK_REPOS = frozenset({"avd-ops/avd-assess"})
SUBPROCESS_TIMEOUT_SECONDS = 60

# Strict (repo -> tag prefix, asset template, signer workflow filename) bindings.
REPO_RELEASE_SPECS = {
    "avd-ops/avd-toolkit": {
        "tag_prefix": "standards/v",
        "asset_template": "avd-toolkit-standards-{version}.zip",
        "signer_workflow": "release-standards.yml",
    },
    "avd-ops/avd-assess": {
        "tag_prefix": "v",
        "asset_template": "avd-assess-{version}.zip",
        "signer_workflow": "release.yml",
    },
}
SEMVER_PART_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")


def _parse_release_tag(tag_name, tag_prefix="v"):
    """Parse a release tag strictly matching `tag_prefix` + MAJOR.MINOR.PATCH."""
    s = str(tag_name)
    if not s.startswith(tag_prefix):
        return None
    ver = s[len(tag_prefix):]
    m = SEMVER_PART_RE.match(ver)
    if not m:
        return None
    return ver, (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def _semver_key(tag_name, tag_prefix="v"):
    parsed = _parse_release_tag(tag_name, tag_prefix=tag_prefix)
    return parsed[1] if parsed is not None else None


def select_bounded_releases(releases, max_releases=DEFAULT_MAX_RELEASES, tag_prefix="v"):
    """Return (selected_newest_first, skipped_older) filtered to valid tagged SemVer releases."""
    valid = []
    seen_versions = set()
    for r in releases:
        tag = r.get("tagName", "")
        parsed = _parse_release_tag(tag, tag_prefix=tag_prefix)
        if parsed is None:
            continue
        ver, key = parsed
        if ver in seen_versions:
            raise ValueError(f"duplicate version {ver} for tag prefix {tag_prefix!r}")
        seen_versions.add(ver)
        valid.append((key, ver, r))
    valid.sort(key=lambda trio: trio[0], reverse=True)
    ordered = [r for _, _, r in valid]
    if max_releases <= 0:
        return [], ordered
    return ordered[:max_releases], ordered[max_releases:]


def fetch_bounded_history(
    releases,
    downloader,
    verifier,
    extractor,
    max_releases=DEFAULT_MAX_RELEASES,
    max_archive_bytes=DEFAULT_MAX_ARCHIVE_BYTES,
    max_total_bytes=DEFAULT_MAX_TOTAL_BYTES,
    max_elapsed_seconds=DEFAULT_MAX_ELAPSED_SECONDS,
    tag_prefix="v",
    source_repo=None,
    size_inspector=None,
    clock=time.monotonic,
):
    """Download, verify, and extract historical releases within explicit count/byte/time caps.

    Always processes newest-first so the latest previous release is prioritized. Returns a
    coverage report dict with complete=True only when every valid release was scanned.
    """
    selected, skipped_by_count = select_bounded_releases(
        releases, max_releases=max_releases, tag_prefix=tag_prefix,
    )
    start = clock()
    scanned = []
    skipped = [_parse_release_tag(r["tagName"], tag_prefix=tag_prefix)[0] for r in skipped_by_count]
    total_bytes = 0
    reason = "max_releases" if skipped_by_count else None

    for idx, rel in enumerate(selected):
        tag = rel["tagName"]
        version = _parse_release_tag(tag, tag_prefix=tag_prefix)[0]
        elapsed = clock() - start
        if elapsed >= max_elapsed_seconds:
            reason = "max_elapsed_seconds"
            skipped.extend(_parse_release_tag(r["tagName"], tag_prefix=tag_prefix)[0] for r in selected[idx:])
            break
        if size_inspector is not None:
            est_bytes = size_inspector(tag, version)
            if est_bytes is not None and est_bytes > max_archive_bytes:
                reason = "max_archive_bytes"
                skipped.extend(_parse_release_tag(r["tagName"], tag_prefix=tag_prefix)[0] for r in selected[idx:])
                break
            if est_bytes is not None and total_bytes + est_bytes > max_total_bytes:
                reason = "max_total_bytes"
                skipped.extend(_parse_release_tag(r["tagName"], tag_prefix=tag_prefix)[0] for r in selected[idx:])
                break
        size_bytes = downloader(tag, version)
        if size_bytes > max_archive_bytes:
            reason = "max_archive_bytes"
            skipped.extend(_parse_release_tag(r["tagName"], tag_prefix=tag_prefix)[0] for r in selected[idx:])
            break
        if total_bytes + size_bytes > max_total_bytes:
            reason = "max_total_bytes"
            skipped.extend(_parse_release_tag(r["tagName"], tag_prefix=tag_prefix)[0] for r in selected[idx:])
            break
        verifier(tag, version)
        extractor(tag, version)
        total_bytes += size_bytes
        scanned.append((version, rel.get("publishedAt", "")))

    scanned_versions = sorted((v for v, _ in scanned), key=lambda v: tuple(int(x) for x in v.split(".")))
    skipped_versions = sorted(set(skipped), key=lambda v: tuple(int(x) for x in v.split(".")))
    out = {
        "schema": "avd-assess-history-coverage/v1",
        "complete": reason is None,
        "scannedVersions": scanned_versions,
        "skippedVersions": skipped_versions,
        "totalBytes": total_bytes,
        "elapsedSeconds": round(max(0.0, clock() - start), 3),
        "reason": reason,
        "tagPrefix": tag_prefix,
    }
    if source_repo is not None:
        out["sourceRepo"] = source_repo
    return out


def _run(cmd, timeout=SUBPROCESS_TIMEOUT_SECONDS):
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"command failed ({' '.join(cmd)}): {proc.stderr.strip()}")
    return proc.stdout


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repo", required=True)
    ap.add_argument("--fallback-repo", default="", help="Allowlisted legacy repo used only when --repo has zero matching releases.")
    ap.add_argument("--out", required=True)
    ap.add_argument("--report", required=True)
    ap.add_argument("--max-releases", type=int, default=DEFAULT_MAX_RELEASES)
    ap.add_argument("--max-archive-bytes", type=int, default=DEFAULT_MAX_ARCHIVE_BYTES)
    ap.add_argument("--max-total-bytes", type=int, default=DEFAULT_MAX_TOTAL_BYTES)
    ap.add_argument("--max-elapsed-seconds", type=int, default=DEFAULT_MAX_ELAPSED_SECONDS)
    args = ap.parse_args(argv)

    def _spec_for(repo_slug):
        if repo_slug in REPO_RELEASE_SPECS:
            return REPO_RELEASE_SPECS[repo_slug]
        return REPO_RELEASE_SPECS["avd-ops/avd-assess"]

    if args.fallback_repo and args.fallback_repo not in ALLOWED_FALLBACK_REPOS:
        print(f"RESULT FAIL disallowed --fallback-repo: {args.fallback_repo!r}", file=sys.stderr)
        return 1

    out_dir = Path(args.out)
    zips_dir = out_dir / "zips"
    zips_dir.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + max(1, int(args.max_elapsed_seconds))
    list_limit = str(max(int(args.max_releases) * 2, 20))

    def _remaining_timeout():
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError("bounded_history elapsed deadline exceeded")
        return max(1, min(SUBPROCESS_TIMEOUT_SECONDS, int(rem)))

    active_repo = args.repo
    spec = _spec_for(active_repo)
    raw_list = _run(
        ["gh", "release", "list", "--repo", active_repo, "--exclude-drafts", "--limit", list_limit, "--json", "tagName,publishedAt"],
        timeout=_remaining_timeout(),
    )
    releases = json.loads(raw_list)
    matching = [r for r in releases if _parse_release_tag(r.get("tagName", ""), tag_prefix=spec["tag_prefix"]) is not None]
    if not matching and args.fallback_repo:
        active_repo = args.fallback_repo
        spec = _spec_for(active_repo)
        raw_list = _run(
            ["gh", "release", "list", "--repo", active_repo, "--exclude-drafts", "--limit", list_limit, "--json", "tagName,publishedAt"],
            timeout=_remaining_timeout(),
        )
        releases = json.loads(raw_list)

    tag_prefix = spec["tag_prefix"]
    asset_template = spec["asset_template"]
    signer_wf = spec["signer_workflow"]
    pub_dates = {}
    for r in releases:
        parsed = _parse_release_tag(r.get("tagName", ""), tag_prefix=tag_prefix)
        if parsed is not None:
            pub_dates[parsed[0]] = r.get("publishedAt", "")

    def size_inspector(tag, version):
        asset = asset_template.format(version=version)
        raw_view = _run(
            ["gh", "release", "view", tag, "--repo", active_repo, "--json", "assets"],
            timeout=_remaining_timeout(),
        )
        view_doc = json.loads(raw_view)
        for a in (view_doc.get("assets") or []):
            if a.get("name") == asset and isinstance(a.get("size"), int):
                return a["size"]
        return None

    def download(tag, version):
        asset = asset_template.format(version=version)
        _run(
            ["gh", "release", "download", tag, "--repo", active_repo, "-p", asset, "-D", str(zips_dir)],
            timeout=_remaining_timeout(),
        )
        return (zips_dir / asset).stat().st_size

    def verify(tag, version):
        asset = zips_dir / asset_template.format(version=version)
        _run(
            [
                "gh",
                "attestation",
                "verify",
                str(asset),
                "-R",
                active_repo,
                "--signer-workflow",
                f"{active_repo}/.github/workflows/{signer_wf}",
                "--source-ref",
                f"refs/tags/{tag}",
                "--predicate-type",
                "https://slsa.dev/provenance/v1",
                "--cert-oidc-issuer",
                EXPECTED_OIDC_ISSUER,
                "--deny-self-hosted-runners",
            ],
            timeout=_remaining_timeout(),
        )

    def extract(tag, version):
        asset = zips_dir / asset_template.format(version=version)
        build_site.safe_extract(asset, out_dir / version)

    coverage = fetch_bounded_history(
        releases,
        downloader=download,
        verifier=verify,
        extractor=extract,
        size_inspector=size_inspector,
        max_releases=args.max_releases,
        max_archive_bytes=args.max_archive_bytes,
        max_total_bytes=args.max_total_bytes,
        max_elapsed_seconds=max(1.0, deadline - time.monotonic()),
        tag_prefix=tag_prefix,
        source_repo=active_repo,
    )
    if not coverage["scannedVersions"]:
        print("RESULT FAIL no earlier attested releases scanned; failing closed", file=sys.stderr)
        return 1

    dates = {v: pub_dates.get(v, "") for v in coverage["scannedVersions"]}
    (out_dir / "dates.json").write_text(json.dumps(dates, indent=2) + "\n", encoding="utf-8")
    (out_dir / "previous").write_text(coverage["scannedVersions"][-1], encoding="utf-8")
    report_path = Path(args.report)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(coverage, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    if not coverage["complete"]:
        print(
            f"RESULT WARN incomplete auxiliary history coverage ({coverage['reason']}): "
            f"scanned {len(coverage['scannedVersions'])}, skipped {len(coverage['skippedVersions'])}"
        )
    else:
        print(f"RESULT PASS bounded history scanned {len(coverage['scannedVersions'])} releases ({coverage['totalBytes']} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
