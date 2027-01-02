# Community research project. Use at your own risk. No warranty. Provided as is; not affiliated with the author's employer or Microsoft.
"""CLI entry point for `avd-workbench` (Phase 1 Tier 1 local desktop & F1 tools)."""

from __future__ import annotations

import argparse
import inspect
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

from . import f1 as f1_mod

DEFAULT_WORKBENCH_ROOT = Path(__file__).resolve().parent.parent
def _resolve_default_contracts_dir() -> Path:
    checkout_dir = DEFAULT_WORKBENCH_ROOT / "contracts"
    if (checkout_dir / "cloud-profiles.v1.json").is_file():
        return checkout_dir
    try:
        mcp_dir = DEFAULT_WORKBENCH_ROOT / "mcp_server"
        if mcp_dir.is_dir() and str(mcp_dir) not in sys.path:
            sys.path.insert(0, str(mcp_dir))
        from avd_swarm_mcp import resolve_repo_root

        return resolve_repo_root() / "contracts"
    except Exception:  # noqa: BLE001
        return checkout_dir


DEFAULT_CONTRACTS_DIR = _resolve_default_contracts_dir()
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_PLANE_KEYS = ("azure", "avd", "entra", "intune", "m365", "power-platform")
_CLOUD_IDS = ("commercial", "usgov-gcc", "usgov-gcchigh", "usgov-dod")
_ENTITY_TYPES = ("user", "device", "group", "azure-resource", "pac-environment")


def _default_state_dir() -> Path:
    env_dir = os.environ.get("AVD_WORKBENCH_STATE_DIR", "").strip()
    if env_dir:
        return Path(env_dir)
    return Path.home() / ".avd-workbench"


def _emit(data: Any, *, as_json: bool, text_fallback: str | None = None) -> None:
    if as_json:
        print(json.dumps(data, indent=2, sort_keys=True))
    elif text_fallback is not None:
        print(text_fallback)
    else:
        print(json.dumps(data, indent=2, sort_keys=True))


def _emit_error(message: str, *, as_json: bool, code: str = "cli-error") -> None:
    if as_json:
        print(json.dumps({"error": code, "message": message}, sort_keys=True), file=sys.stderr)
    else:
        print(f"Error: {message}", file=sys.stderr)


def _call_with_accepted_kwargs(fn: Any, *args: Any, **kwargs: Any) -> Any:
    sig = inspect.signature(fn)
    params = sig.parameters
    if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return fn(*args, **kwargs)
    filtered = {k: v for k, v in kwargs.items() if k in params}
    return fn(*args, **filtered)


def _resolve_profile(store: Any, profile_id: str | None) -> dict[str, Any]:
    if profile_id:
        prof = store.get_profile(profile_id)
        if prof is None:
            raise ValueError(f"Profile {profile_id!r} not found")
        return prof
    prof = store.get_active_profile()
    if prof is None:
        raise ValueError("No active tenant profile; create and activate a profile first")
    return prof


def _build_fabric(store: Any, contracts_dir: Path) -> Any:
    from . import adapters as adapters_mod
    from . import auth as auth_mod

    broker = auth_mod.AzCliTokenBroker(store, contracts_dir=contracts_dir)
    return adapters_mod.WorkbenchAdapterFabric(
        token_broker=broker,
        contracts_dir=contracts_dir,
        profile_store=store,
    )


def _executor_for_state(
    state_dir: Path,
    contracts_dir: Path,
    store: Any,
    fabric: Any,
    *,
    loopback_port: int = 49152,
) -> Any:
    from . import audit as audit_mod
    from . import executor as executor_mod

    audit_log = audit_mod.AuditLog(state_dir / "audit.jsonl")
    from . import witness as witness_mod

    sig = inspect.signature(executor_mod.LocalL2Executor.__init__)
    kwargs: dict[str, Any] = {
        "profile_store": store,
        "f1_builder": f1_mod.build_f1_backup,
        "loopback_origin": f"http://127.0.0.1:{int(loopback_port)}",
    }
    if "state_dir" in sig.parameters or any(
        p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
    ):
        kwargs["state_dir"] = state_dir
    if "witness_store" in sig.parameters or any(
        p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
    ):
        kwargs["witness_store"] = witness_mod.WitnessStore(state_dir)
    return executor_mod.LocalL2Executor(fabric, audit_log, **kwargs)


_build_executor = _executor_for_state


def _consumed_jtis_path(state_dir: Path) -> Path:
    return state_dir / "consumed_jtis.json"


def _load_consumed_jtis(state_dir: Path) -> set[str]:
    p = _consumed_jtis_path(state_dir)
    if not p.is_file():
        return set()
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(data, list):
            return {str(x) for x in data if isinstance(x, str)}
    except (OSError, json.JSONDecodeError):
        pass
    return set()


def _record_consumed_jti(state_dir: Path, jti: str) -> None:
    jtis = _load_consumed_jtis(state_dir)
    jtis.add(jti)
    state_dir.mkdir(parents=True, exist_ok=True)
    p = _consumed_jtis_path(state_dir)
    p.write_text(json.dumps(sorted(jtis), indent=2) + "\n", encoding="utf-8")
    if os.name != "nt":
        os.chmod(p, 0o600)


def _plan_store_path(state_dir: Path, plan_hash64: str) -> Path:
    return state_dir / "plans" / f"{plan_hash64}.json"


def _persist_pending_plan(state_dir: Path, plan: dict[str, Any]) -> Path:
    plan_hash = str(plan["planHash64"])
    plans_dir = state_dir / "plans"
    plans_dir.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        os.chmod(plans_dir, 0o700)
    out_path = _plan_store_path(state_dir, plan_hash)
    out_path.write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if os.name != "nt":
        os.chmod(out_path, 0o600)
    return out_path


def _cmd_serve(args: argparse.Namespace) -> int:
    buddy_dir = DEFAULT_WORKBENCH_ROOT / "buddy"
    if str(buddy_dir) not in sys.path:
        sys.path.insert(0, str(buddy_dir))
    import local_bridge  # type: ignore[import-not-found]

    refuse_fn = getattr(local_bridge, "refuse_multisession_host", None)
    if callable(refuse_fn):
        refuse_fn()

    port = int(args.port)
    if port < 0 or port > 65535:
        _emit_error("Port must be in 0..65535", as_json=args.json)
        return 2

    httpd, bridge = _call_with_accepted_kwargs(
        local_bridge.start_loopback_server,
        port=port,
        vault_dir=args.vault,
        switch_file=args.switch_file,
        byo_llm_enabled=args.enable_byo_llm,
        state_dir=args.state_dir,
        contracts_dir=args.contracts_dir,
    )

    url = bridge.fragment_url()
    if args.json:
        _emit({"listening": True, "port": httpd.server_address[1], "url": url}, as_json=True)
    else:
        print(f"AVD Workbench Tier 1 listening on {url}", file=sys.stderr)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


def _cmd_profile(args: argparse.Namespace) -> int:
    from . import profiles as profiles_mod

    store = profiles_mod.ProfileStore(args.state_dir, contracts_dir=args.contracts_dir)
    sub = args.profile_cmd

    if sub == "list":
        rows = store.list_profiles()
        lines = [
            f"{p['profileId']}\t{p['cloud']}\tactive={p.get('active', False)}\t{p['label']}"
            for p in rows
        ]
        _emit({"profiles": rows}, as_json=args.json, text_fallback="\n".join(lines) if lines else "No profiles.")
        return 0

    if sub == "create":
        pid = (args.profile_id or args.profile_id_pos or "").strip()
        if not pid:
            _emit_error("profile create requires a profile ID (--profile-id or positional)", as_json=args.json)
            return 2
        planes = [p.strip() for p in args.planes.split(",") if p.strip()] if args.planes else list(_PLANE_KEYS)
        cloud = args.cloud
        badge = args.badge_color_token or f"--wb-cloud-{cloud}"
        profile_doc: dict[str, Any] = {
            "profileId": pid,
            "label": args.label or pid,
            "cloud": cloud,
            "badgeColorToken": badge,
            "authMode": args.auth_mode,
            "publicClientId": args.public_client_id,
            "enabledPlanes": planes,
            "aiMode": args.ai_mode,
            "active": bool(args.activate),
        }
        saved = store.save_profile(profile_doc)
        if args.activate:
            saved = store.activate_profile(pid)
        _emit(saved, as_json=args.json, text_fallback=f"Saved profile {saved['profileId']} ({saved['cloud']})")
        return 0

    if sub == "activate":
        pid = (args.profile_id or args.profile_id_pos or "").strip()
        if not pid:
            _emit_error("profile activate requires a profile ID", as_json=args.json)
            return 2
        activated = store.activate_profile(pid)
        _emit(
            activated,
            as_json=args.json,
            text_fallback=f"Activated profile {activated['profileId']} ({activated['cloud']})",
        )
        return 0

    if sub == "delete":
        pid = (args.profile_id or args.profile_id_pos or "").strip()
        if not pid:
            _emit_error("profile delete requires a profile ID", as_json=args.json)
            return 2
        deleted = store.delete_profile(pid)
        if not deleted:
            _emit_error(f"Profile {pid!r} not found", as_json=args.json, code="not-found")
            return 1
        _emit({"deleted": True, "profileId": pid}, as_json=args.json, text_fallback=f"Deleted profile {pid}")
        return 0

    _emit_error(f"Unknown profile subcommand: {sub}", as_json=args.json)
    return 2


def _cmd_posture(args: argparse.Namespace) -> int:
    from . import profiles as profiles_mod

    store = profiles_mod.ProfileStore(args.state_dir, contracts_dir=args.contracts_dir)
    profile = _resolve_profile(store, args.profile)
    fabric = _build_fabric(store, args.contracts_dir)
    result = fabric.posture(profile)
    _emit(result, as_json=args.json)
    return 0


def _cmd_search(args: argparse.Namespace) -> int:
    from . import profiles as profiles_mod

    store = profiles_mod.ProfileStore(args.state_dir, contracts_dir=args.contracts_dir)
    profile = _resolve_profile(store, args.profile)
    fabric = _build_fabric(store, args.contracts_dir)
    if args.plane:
        items = fabric.adapters[args.plane].search(profile, args.query, (), 4.0)
        result = {"items": items, "planeStatus": {args.plane: "ok"}}
    else:
        result = fabric.search_all(profile, args.query)
    _emit(result, as_json=args.json)
    return 0


def _cmd_entity(args: argparse.Namespace) -> int:
    from . import profiles as profiles_mod

    store = profiles_mod.ProfileStore(args.state_dir, contracts_dir=args.contracts_dir)
    profile = _resolve_profile(store, args.profile)
    fabric = _build_fabric(store, args.contracts_dir)
    result = fabric.get_entity_360(
        profile,
        {"entityType": args.entity_type, "opaqueRef": args.opaque_ref},
    )
    _emit(result, as_json=args.json)
    return 0


def _cmd_propose(args: argparse.Namespace) -> int:
    from . import action_catalog
    from . import profiles as profiles_mod

    action_id = args.action.strip()
    try:
        action_catalog.get_action_definition(action_id)
    except action_catalog.ExcludedActionError as exc:
        _emit_error(str(exc), as_json=args.json, code="excluded-action")
        return 2

    try:
        params = json.loads(args.params_json or "{}")
    except json.JSONDecodeError as exc:
        _emit_error(f"Invalid --params-json: {exc}", as_json=args.json)
        return 2
    if not isinstance(params, dict):
        _emit_error("--params-json must decode to a JSON object", as_json=args.json)
        return 2

    store = profiles_mod.ProfileStore(args.state_dir, contracts_dir=args.contracts_dir)
    profile = _resolve_profile(store, args.profile)
    fabric = _build_fabric(store, args.contracts_dir)
    executor = _build_executor(
        args.state_dir,
        args.contracts_dir,
        store,
        fabric,
        loopback_port=args.loopback_port,
    )

    target_ref: dict[str, Any] = {
        "entityType": args.entity_type,
        "opaqueRef": args.target,
        "displayLabel": args.label or args.target,
    }
    if args.target.startswith("/"):
        target_ref["resourcePath"] = args.target

    plan = executor.propose_plan(
        profile,
        action_id=action_id,
        target_ref=target_ref,
        params=params,
    )
    if isinstance(plan, dict) and "planHash64" in plan:
        _persist_pending_plan(args.state_dir, plan)
    _emit(plan, as_json=args.json)
    return 0


def _cmd_execute(args: argparse.Namespace) -> int:
    from . import action_catalog
    from . import profiles as profiles_mod

    plan_hash = args.plan_hash.strip().lower()
    if not _HEX64_RE.fullmatch(plan_hash):
        _emit_error("--plan-hash must be exactly 64 lowercase hex characters", as_json=args.json)
        return 2

    if args.plan_file is not None:
        plan_path = Path(args.plan_file)
    else:
        plan_path = _plan_store_path(args.state_dir, plan_hash)

    if not plan_path.is_file():
        _emit_error(f"Plan file not found for hash {plan_hash}: {plan_path}", as_json=args.json, code="plan-not-found")
        return 1

    try:
        plan = json.loads(plan_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        _emit_error(f"Failed to read plan file: {exc}", as_json=args.json)
        return 2
    if not isinstance(plan, dict):
        _emit_error("Plan file must contain a JSON object", as_json=args.json)
        return 2

    action_id = str(plan.get("actionId") or "")
    if action_catalog.is_excluded_action(action_id):
        _emit_error(
            f"Refusing excluded or unknown actionId {action_id!r} (403; use F1 CLI backup)",
            as_json=args.json,
            code="excluded-action",
        )
        return 2

    store = profiles_mod.ProfileStore(args.state_dir, contracts_dir=args.contracts_dir)
    profile = _resolve_profile(store, None)
    fabric = _build_fabric(store, args.contracts_dir)
    executor = _executor_for_state(args.state_dir, args.contracts_dir, store, fabric)

    jti = str(plan.get("jti") or "")
    if jti and not hasattr(executor, "_jti_store_path") and jti in _load_consumed_jtis(args.state_dir):
        raise ValueError(f"Plan jti {jti!r} has already been used (replay refused)")

    confirm_val = args.confirm_text if args.confirm_text else None
    witness_override = None
    if getattr(args, "witness_override", ""):
        witness_override = {
            "witnessId": str(args.witness_override).strip(),
            "planHash64": plan_hash,
            "reason": str(getattr(args, "override_reason", "") or "").strip(),
        }
    result = executor.execute_plan(
        plan,
        active_profile=profile,
        confirm_input=confirm_val,
        operator_confirmed=True,
        expected_plan_hash64=plan_hash,
        witness_override=witness_override,
    )
    if jti and not hasattr(executor, "_jti_store_path"):
        _record_consumed_jti(args.state_dir, jti)
    _emit(result, as_json=args.json)
    return 0


def _cmd_audit(args: argparse.Namespace) -> int:
    from . import audit as audit_mod

    audit_log = audit_mod.AuditLog(args.state_dir / "audit.jsonl")
    entries = audit_log.read_entries(limit=int(args.limit))
    lines = [
        f"{e.get('recordedAtUtc') or e.get('executedAtUtc', '')}\t{e.get('entryType', 'execution')}\t{e.get('actionId', '')}\t{e.get('verifyStatus', '')}"
        for e in entries
    ]
    _emit({"entries": entries, "count": len(entries)}, as_json=args.json, text_fallback="\n".join(lines) if lines else "No audit entries.")
    return 0


def _cmd_witness(args: argparse.Namespace) -> int:
    from . import audit as audit_mod
    from . import profiles as profiles_mod
    from . import witness as witness_mod

    plan_hash = str(args.plan_hash or "").strip().lower()
    if not _HEX64_RE.fullmatch(plan_hash):
        _emit_error("planHash64 must be exactly 64 lowercase hexadecimal characters", as_json=args.json, code="invalid-hash")
        return 2
    plan_path = args.plan_file if args.plan_file is not None else (args.state_dir / "plans" / f"{plan_hash}.json")
    if not plan_path.is_file():
        _emit_error(f"Plan file not found for hash {plan_hash}: {plan_path}", as_json=args.json, code="plan-not-found")
        return 1
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    store = profiles_mod.ProfileStore(args.state_dir, contracts_dir=args.contracts_dir)
    profile = store.get_active_profile()
    provider = str(args.provider or "deterministic").strip().lower()
    adapter: Any = None
    if provider == "local-ollama":
        adapter = witness_mod.LocalOllamaWitnessAdapter(args.ollama_url, args.model or "llama3.1")
    elif provider == "byo-cloud":
        adapter = witness_mod.ByoCloudWitnessAdapter(
            args.endpoint_url or "",
            args.model or "cross-family-witness",
            session_opt_in=bool(args.byo_opt_in),
            cloud=str(profile["cloud"]) if profile else "commercial",
        )
    elif provider == "external-cli":
        if not args.cli_bin:
            raise ValueError("--cli-bin is required when --provider external-cli")
        adapter = witness_mod.ExternalCliWitnessAdapter([args.cli_bin], args.model or "external-cli")
    gate = witness_mod.WitnessGate(adapter=adapter, contracts_dir=args.contracts_dir)
    verdict = gate.evaluate_plan(
        plan,
        active_profile=profile,
        proposer_model_family=args.proposer_model or None,
    )
    if profile is not None:
        wstore = witness_mod.WitnessStore(args.state_dir)
        wstore.save_verdict(str(profile["profileId"]), verdict)
    audit_log = audit_mod.AuditLog(args.state_dir / "audit.jsonl")
    audit_log.append_witness_verdict(verdict)
    _emit(verdict, as_json=args.json, text_fallback=f"{verdict['verdict']} ({verdict['modelFamily']}) {verdict['witnessId']}")
    return 0 if verdict["verdict"] in ("approve", "warn") else 2


def _cmd_federation(args: argparse.Namespace) -> int:
    from . import mcp_federation as fed_mod
    from . import profiles as profiles_mod

    store = profiles_mod.ProfileStore(args.state_dir, contracts_dir=args.contracts_dir)
    profile = store.get_active_profile()
    cloud = args.cloud or (str(profile["cloud"]) if profile else "commercial")
    opt_in = bool(profile.get("itAdminsMcpOptIn")) if profile else False
    enabled = bool(profile.get("federationEnabled")) if profile else False
    gw = fed_mod.UpstreamMcpGateway(enabled=enabled)
    if args.fed_cmd == "check":
        if not args.server:
            raise ValueError("--server is required for federation check")
        spec = gw.catalog.get(args.server)
        if spec is None:
            raise ValueError(f"Unknown upstream MCP server: {args.server!r}")
        ver = args.version or spec.pinned_version
        fed_mod.validate_pinned_version(spec, ver)
        out = {"ok": True, "serverId": spec.server_id, "pinnedVersion": ver, "cloudSupported": cloud in spec.clouds}
        _emit(out, as_json=args.json, text_fallback=f"{spec.server_id}=={ver} cloudSupported={cloud in spec.clouds}")
        return 0
    catalog = gw.describe_catalog(cloud, it_admins_opt_in=opt_in)
    lines = [f"{s['serverId']}\t{s['pinnedVersion']}\t{s['status']}\t{','.join(s['planes'])}" for s in catalog["servers"]]
    _emit(catalog, as_json=args.json, text_fallback="\n".join(lines))
    return 0


def _cmd_utcm(args: argparse.Namespace) -> int:
    from . import profiles as profiles_mod

    store = profiles_mod.ProfileStore(args.state_dir, contracts_dir=args.contracts_dir)
    profile = _resolve_profile(store, args.profile) if args.profile else store.get_active_profile()
    if profile is None:
        profile = {"profileId": "ad-hoc", "cloud": args.cloud or "commercial"}
    elif args.cloud:
        profile = {**profile, "cloud": args.cloud}
    fabric = _build_fabric(store, args.contracts_dir)
    res = fabric.collect_utcm_drifts(profile, top=int(args.top))
    _emit(res, as_json=args.json, text_fallback=f"UTCM ({res['cloud']}): status={res['status']} activeCount={res['activeCount']}")
    return 0


def _cmd_clickops(args: argparse.Namespace) -> int:
    from . import audit as audit_mod
    from . import clickops as clickops_mod
    from . import profiles as profiles_mod
    from . import witness as witness_mod

    sub = args.clickops_cmd
    if sub == "list":
        runbooks = clickops_mod.list_clickops_runbooks(plane=args.plane)
        cloud = args.cloud or "commercial"
        payload = {
            "cloud": cloud,
            "catalogHash": clickops_mod.CLICKOPS_CATALOG_HASH,
            "runbooks": [
                {
                    **rb,
                    "pinnedOrigin": rb["allowedOriginsByCloud"][cloud][0],
                }
                for rb in runbooks
            ],
        }
        lines = [f"{r['runbookId']}\t{r['plane']}\t{r['riskTier']}\t{r['allowedOriginsByCloud'][cloud][0]}" for r in runbooks]
        _emit(payload, as_json=args.json, text_fallback="\n".join(lines))
        return 0

    if sub == "inspect":
        rb = clickops_mod.get_clickops_runbook(args.runbook)
        cloud = args.cloud or "commercial"
        out = {
            **rb,
            "pinnedOrigin": rb["allowedOriginsByCloud"][cloud][0],
        }
        text = "\n".join([
            f"{rb['runbookId']} ({rb['riskTier']}, apiGap={rb['apiGap']}, recheck={rb['apiRecheckAfter']})",
            f"Origin ({cloud}): {out['pinnedOrigin']}",
            f"SHA-256: {rb['runbookSha256']}",
            "Manual fallback:",
            *[f"  {idx + 1}. {step}" for idx, step in enumerate(rb["manualFallbackSteps"])],
        ])
        _emit(out, as_json=args.json, text_fallback=text)
        return 0

    store = profiles_mod.ProfileStore(args.state_dir, contracts_dir=args.contracts_dir)
    profile = _resolve_profile(store, args.profile) if args.profile else store.get_active_profile()
    if profile is None:
        raise ValueError("No active tenant profile; create/activate a profile first.")
    audit_log = audit_mod.AuditLog(args.state_dir / "audit" / "local-l2.jsonl")
    witness_store = witness_mod.WitnessStore(args.state_dir)
    runner = clickops_mod.ClickOpsRunner(
        runtime_tier="local",
        audit_log=audit_log,
        witness_store=witness_store,
    )

    if sub == "preview":
        params = json.loads(args.params_json or "{}")
        if not isinstance(params, dict):
            raise ValueError("--params-json must decode to a JSON object")
        res = runner.preview(args.runbook, profile, args.target, params)
        _emit(res, as_json=args.json, text_fallback=f"Previewed {args.runbook} planHash64={res['plan']['planHash64']}")
        return 0

    if sub == "commit":
        override = None
        if args.witness_override:
            override = {"witnessId": args.witness_override, "reason": args.override_reason}
        res = runner.commit(
            args.preview_token,
            args.confirm_text,
            profile,
            witness_override=override,
        )
        _emit(res, as_json=args.json, text_fallback=f"Committed {res['runbook']['runbookId']} verified={res['verified']}")
        return 0

    raise ValueError(f"Unsupported clickops subcommand: {sub!r}")


def _cmd_f1(args: argparse.Namespace) -> int:
    try:
        params = json.loads(args.params_json or "{}")
    except json.JSONDecodeError as exc:
        _emit_error(f"Invalid --params-json: {exc}", as_json=args.json)
        return 2
    if not isinstance(params, dict):
        _emit_error("--params-json must decode to a JSON object", as_json=args.json)
        return 2

    snippet = f1_mod.build_f1_backup(
        args.action,
        args.cloud,
        args.target,
        params=params,
        contracts_dir=args.contracts_dir,
    )
    out = {"actionId": args.action, "cloud": args.cloud, **snippet}
    _emit(out, as_json=args.json, text_fallback=snippet["command"])
    return 0


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="Emit machine-readable JSON output.")
    common.add_argument("--state-dir", type=Path, default=argparse.SUPPRESS, help="State directory for profiles/plans/audit.")
    common.add_argument("--contracts-dir", type=Path, default=argparse.SUPPRESS, help="Path to contracts directory.")

    parser = argparse.ArgumentParser(
        prog="avd-workbench",
        description="AVD Workbench Phase 1 Tier 1 CLI (zero-LLM-commit local control plane).",
        parents=[common],
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", parents=[common], help="Launch Tier 1 loopback bridge server.")
    p_serve.add_argument("--port", type=int, default=0, help="Loopback TCP port (default: 0 random port).")
    p_serve.add_argument("--vault", type=Path, default=None, help="Optional confined vault directory.")
    p_serve.add_argument("--switch-file", type=Path, default=None, help="Optional kill-switch file.")
    p_serve.add_argument("--enable-byo-llm", action="store_true", help="Opt into BYO-LLM egress checks.")

    p_prof = sub.add_parser("profile", parents=[common], help="Manage single-active tenant profiles.")
    prof_sub = p_prof.add_subparsers(dest="profile_cmd", required=True)
    prof_sub.add_parser("list", parents=[common], help="List configured tenant profiles.")

    p_prof_create = prof_sub.add_parser("create", parents=[common], help="Create or update a tenant profile.")
    p_prof_create.add_argument("profile_id_pos", nargs="?", default="", help="Profile ID.")
    p_prof_create.add_argument("--profile-id", default="", help="Profile ID.")
    p_prof_create.add_argument("--label", default="", help="Display label.")
    p_prof_create.add_argument("--cloud", choices=_CLOUD_IDS, default="commercial", help="Sovereign cloud profile.")
    p_prof_create.add_argument("--badge-color-token", default="", help="UI badge CSS token.")
    p_prof_create.add_argument("--auth-mode", choices=("cli-broker", "byo-public-client"), default="cli-broker")
    p_prof_create.add_argument("--public-client-id", default=None, help="Optional public client UUID.")
    p_prof_create.add_argument("--planes", default="", help="Comma-separated enabled planes.")
    p_prof_create.add_argument("--ai-mode", choices=("deterministic", "local-ollama"), default="deterministic")
    p_prof_create.add_argument("--activate", action="store_true", help="Activate profile immediately.")

    p_prof_act = prof_sub.add_parser("activate", parents=[common], help="Activate a tenant profile.")
    p_prof_act.add_argument("profile_id_pos", nargs="?", default="", help="Profile ID to activate.")
    p_prof_act.add_argument("--profile-id", default="", help="Profile ID to activate.")

    p_prof_del = prof_sub.add_parser("delete", parents=[common], help="Delete a tenant profile.")
    p_prof_del.add_argument("profile_id_pos", nargs="?", default="", help="Profile ID to delete.")
    p_prof_del.add_argument("--profile-id", default="", help="Profile ID to delete.")

    p_posture = sub.add_parser("posture", parents=[common], help="Read 5-plane posture summary.")
    p_posture.add_argument("--profile", default=None, help="Profile ID (defaults to active profile).")

    p_search = sub.add_parser("search", parents=[common], help="Search entities across planes.")
    p_search.add_argument("query", help="Search query string.")
    p_search.add_argument("--plane", choices=_PLANE_KEYS, default=None, help="Restrict search to one plane.")
    p_search.add_argument("--profile", default=None, help="Profile ID (defaults to active profile).")

    p_entity = sub.add_parser("entity", parents=[common], help="Inspect Entity 360 across planes.")
    p_entity.add_argument("entity_type", choices=_ENTITY_TYPES, help="Entity type.")
    p_entity.add_argument("opaque_ref", help="Target opaqueRef / ID.")
    p_entity.add_argument("--profile", default=None, help="Profile ID (defaults to active profile).")

    p_propose = sub.add_parser("propose", parents=[common], help="Draft a non-approvable L2 plan bundle.")
    p_propose.add_argument("--action", required=True, help="Flagship actionId.")
    p_propose.add_argument("--entity-type", required=True, choices=_ENTITY_TYPES, help="Target entity type.")
    p_propose.add_argument("--target", required=True, help="Target opaqueRef or ARM resource ID.")
    p_propose.add_argument("--label", default="", help="Target display label.")
    p_propose.add_argument("--params-json", default="{}", help="JSON object of action parameters.")
    p_propose.add_argument("--profile", default=None, help="Profile ID (defaults to active profile).")
    p_propose.add_argument("--loopback-port", type=int, default=49152, help="Loopback port for handoff URL.")

    p_exec = sub.add_parser("execute", parents=[common], help="Execute a verified local L2 plan.")
    p_exec.add_argument("--plan-hash", required=True, help="Full 64-character lowercase SHA-256 planHash64.")
    p_exec.add_argument("--plan-file", type=Path, default=None, help="Path to plan JSON file.")
    p_exec.add_argument("--confirm-text", default="", help="Typed confirmation text for L2-Standard actions.")
    p_exec.add_argument("--witness-override", default="", help="witnessId to explicitly override a non-deterministic dissent/error.")
    p_exec.add_argument("--override-reason", default="", help="Typed justification (>=8 chars) required with --witness-override.")

    p_wit = sub.add_parser("witness", parents=[common], help="Run cold Cross-Family Witness Gate on a plan.")
    p_wit.add_argument("--plan-hash", required=True, help="Full 64-character lowercase SHA-256 planHash64.")
    p_wit.add_argument("--plan-file", type=Path, default=None, help="Path to plan JSON file.")
    p_wit.add_argument("--provider", choices=("deterministic", "local-ollama", "byo-cloud", "external-cli"), default="deterministic")
    p_wit.add_argument("--model", default="", help="Witness model family name.")
    p_wit.add_argument("--proposer-model", default="", help="Proposer model family name (enforces cross-family).")
    p_wit.add_argument("--ollama-url", default="http://127.0.0.1:11434", help="Loopback Ollama URL.")
    p_wit.add_argument("--endpoint-url", default="", help="BYO cloud witness HTTPS endpoint.")
    p_wit.add_argument("--byo-opt-in", action="store_true", help="Explicit per-session BYO cloud witness opt-in.")
    p_wit.add_argument("--cli-bin", default="", help="Allowlisted external CLI witness binary.")

    p_fed = sub.add_parser("federation", parents=[common], help="Inspect pinned read-only upstream MCP federation catalog.")
    fed_sub = p_fed.add_subparsers(dest="fed_cmd", required=True)
    p_fed_list = fed_sub.add_parser("list", parents=[common], help="List pinned upstream MCP servers.")
    p_fed_list.add_argument("--cloud", choices=_CLOUD_IDS, default=None, help="Cloud profile filter.")
    p_fed_chk = fed_sub.add_parser("check", parents=[common], help="Validate exact version pin for an upstream MCP server.")
    p_fed_chk.add_argument("--server", required=True, help="Upstream MCP server ID.")
    p_fed_chk.add_argument("--version", default="", help="Configured version string to verify.")
    p_fed_chk.add_argument("--cloud", choices=_CLOUD_IDS, default=None, help="Cloud profile filter.")

    p_utcm = sub.add_parser("utcm", parents=[common], help="Read Commercial Graph UTCM configuration drifts.")
    utcm_sub = p_utcm.add_subparsers(dest="utcm_cmd", required=True)
    p_utcm_drifts = utcm_sub.add_parser("drifts", parents=[common], help="List active UTCM configuration drifts.")
    p_utcm_drifts.add_argument("--profile", default=None, help="Profile ID.")
    p_utcm_drifts.add_argument("--cloud", choices=_CLOUD_IDS, default=None, help="Cloud override.")
    p_utcm_drifts.add_argument("--top", type=int, default=25, help="Maximum drift rows (1..25).")

    p_clk = sub.add_parser("clickops", parents=[common], help="Inspect or run HITL-gated apiGap ClickOps runbooks.")
    clk_sub = p_clk.add_subparsers(dest="clickops_cmd", required=True)
    p_clk_list = clk_sub.add_parser("list", parents=[common], help="List cataloged apiGap ClickOps runbooks.")
    p_clk_list.add_argument("--plane", choices=_PLANE_KEYS, default=None, help="Filter by plane.")
    p_clk_list.add_argument("--cloud", choices=_CLOUD_IDS, default=None, help="Cloud profile for pinned origin.")
    p_clk_ins = clk_sub.add_parser("inspect", parents=[common], help="Inspect a ClickOps runbook and manual fallback steps.")
    p_clk_ins.add_argument("--runbook", required=True, help="ClickOps runbookId.")
    p_clk_ins.add_argument("--cloud", choices=_CLOUD_IDS, default=None, help="Cloud profile for pinned origin.")
    p_clk_pre = clk_sub.add_parser("preview", parents=[common], help="Run Stage 1 read-only ClickOps preview.")
    p_clk_pre.add_argument("--runbook", required=True, help="ClickOps runbookId.")
    p_clk_pre.add_argument("--target", required=True, help="Target opaque reference.")
    p_clk_pre.add_argument("--params-json", default="{}", help="JSON object of runbook parameters.")
    p_clk_pre.add_argument("--profile", default=None, help="Profile ID (defaults to active profile).")
    p_clk_com = clk_sub.add_parser("commit", parents=[common], help="Run Stage 2 HITL-confirmed ClickOps commit.")
    p_clk_com.add_argument("--preview-token", required=True, help="Single-use token from preview.")
    p_clk_com.add_argument("--confirm-text", required=True, help="Exact typed confirmation target.")
    p_clk_com.add_argument("--profile", default=None, help="Profile ID (defaults to active profile).")
    p_clk_com.add_argument("--witness-override", default="", help="witnessId for explicit override.")
    p_clk_com.add_argument("--override-reason", default="", help="Typed justification (>=8 chars).")

    p_audit = sub.add_parser("audit", parents=[common], help="Read owner-only JSONL audit entries.")
    p_audit.add_argument("--limit", type=int, default=50, help="Maximum trailing audit entries to show.")

    p_f1 = sub.add_parser("f1", parents=[common], help="Build and validate an F1 Cloud Shell / pwsh 7 backup command.")
    p_f1.add_argument("--action", required=True, help="Flagship or excluded actionId.")
    p_f1.add_argument("--cloud", required=True, choices=_CLOUD_IDS, help="Sovereign cloud profile ID.")
    p_f1.add_argument("--target", required=True, help="Target UUID, slug, or ARM resource ID.")
    p_f1.add_argument("--params-json", default="{}", help="JSON object of action parameters.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not hasattr(args, "json"):
        args.json = False
    if not hasattr(args, "state_dir"):
        args.state_dir = _default_state_dir()
    if not hasattr(args, "contracts_dir"):
        args.contracts_dir = DEFAULT_CONTRACTS_DIR

    dispatch = {
        "serve": _cmd_serve,
        "profile": _cmd_profile,
        "posture": _cmd_posture,
        "search": _cmd_search,
        "entity": _cmd_entity,
        "propose": _cmd_propose,
        "execute": _cmd_execute,
        "witness": _cmd_witness,
        "federation": _cmd_federation,
        "utcm": _cmd_utcm,
        "clickops": _cmd_clickops,
        "audit": _cmd_audit,
        "f1": _cmd_f1,
    }
    handler = dispatch[args.command]
    try:
        return handler(args)
    except Exception as exc:  # noqa: BLE001 - clean CLI error formatting
        status = getattr(exc, "http_status", None)
        code = "excluded-action" if status == 403 else "cli-error"
        _emit_error(str(exc), as_json=bool(args.json), code=code)
        return 2 if isinstance(exc, (ValueError, PermissionError)) or status in (403, 409) else 1


if __name__ == "__main__":
    raise SystemExit(main())
