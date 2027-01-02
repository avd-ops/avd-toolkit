#!/usr/bin/env python3
"""Static Rule 1 import and subprocess guard (ADR 0087).

Deterministic checks, builds, scoring, and generated rule packs under standards/ must
read by explicit ID (ref:, obs:, gap:, dim:) and must NEVER import or invoke search
or LLM-prefill helpers (assess_query, avd_estate_rag, estate_rag,
interrogate_llm_prefill) directly, dynamically, or via subprocess.

Community research project. Use at your own risk. No warranty. Provided as is; not affiliated with the author's employer or Microsoft.
"""
from __future__ import annotations

import ast
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

FORBIDDEN_MODULES = frozenset({
    "assess_query",
    "avd_estate_rag",
    "estate_rag",
    "interrogate_llm_prefill",
})

FORBIDDEN_FILE_TOKENS = (
    "assess_query.py",
    "interrogate_llm_prefill.py",
    "avd_estate_rag",
    "estate_rag",
)

# Only the search/prefill tools themselves and their dedicated unit test files are exempt
# from the import guard. scripts/check_all.py is checked for imports, dynamic imports,
# and its subprocess dispatch list (only allowlisted check/build/audit scripts permitted).
EXEMPT_FILES = frozenset({
    "tools/assess_query.py",
    "tools/interrogate_llm_prefill.py",
    "tests/check_assess_query.py",
    "tests/check_interrogation_cli.py",
    "tests/check_rule1_import_guard.py",
})

CHECK_ALL_ALLOWED_SCRIPT_RE = re.compile(
    r"^(?:tests/check_[a-z0-9_]+\.py|scripts/(?:build|audit|check)_[a-z0-9_]+\.py)$"
)

SUBPROCESS_MOD_FUNCS: dict[str, frozenset[str]] = {
    "subprocess": frozenset({"run", "Popen", "call", "check_call", "check_output"}),
    "os": frozenset({"system", "popen"}),
}

DYNAMIC_IMPORT_MOD_FUNCS: dict[str, frozenset[str]] = {
    "importlib": frozenset({"import_module"}),
    "importlib.util": frozenset({"spec_from_file_location"}),
    "runpy": frozenset({"run_path", "run_module"}),
}


def _matches_forbidden_module(name: str | None) -> str | None:
    if not name:
        return None
    parts = [p for p in name.split(".") if p]
    for part in parts:
        if part in FORBIDDEN_MODULES:
            return part
    return None


def _matches_forbidden_string(val: str) -> str | None:
    if _matches_forbidden_module(val):
        return val
    for tok in FORBIDDEN_FILE_TOKENS:
        if tok in val:
            return tok
    return None


def _full_attr_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _full_attr_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _eval_const_str(
    node: ast.AST,
    const_vars: dict[str, str],
    seen: frozenset[str] = frozenset(),
) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name) and node.id in const_vars and node.id not in seen:
        return const_vars[node.id]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _eval_const_str(node.left, const_vars, seen)
        right = _eval_const_str(node.right, const_vars, seen)
        if left is not None and right is not None:
            return left + right
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        for val in node.values:
            if isinstance(val, ast.Constant) and isinstance(val.value, str):
                parts.append(val.value)
            elif isinstance(val, ast.FormattedValue):
                evaluated = _eval_const_str(val.value, const_vars, seen)
                if evaluated is None:
                    return None
                parts.append(evaluated)
            else:
                return None
        return "".join(parts)
    return None


def _collect_const_str_vars(tree: ast.AST) -> dict[str, str]:
    """Collect simple constant string assignments (folding 'a' + 'b' and variable refs)."""
    raw_exprs: list[tuple[str, ast.AST]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            raw_exprs.append((node.targets[0].id, node.value))
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            raw_exprs.append((node.target.id, node.value))

    const_vars: dict[str, str] = {}
    for _ in range(4):
        progressed = False
        for name, expr in raw_exprs:
            val = _eval_const_str(expr, const_vars, frozenset({name}))
            if val is not None and const_vars.get(name) != val:
                const_vars[name] = val
                progressed = True
        if not progressed:
            break
    return const_vars


def _extract_string_values(node: ast.AST, const_vars: dict[str, str]) -> list[str]:
    strings: list[str] = []
    for sub in ast.walk(node):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            strings.append(sub.value)
        elif isinstance(sub, (ast.BinOp, ast.JoinedStr, ast.Name)):
            folded = _eval_const_str(sub, const_vars)
            if folded is not None:
                strings.append(folded)
    return strings


def _collect_import_aliases(tree: ast.AST) -> tuple[dict[str, str], dict[str, tuple[str, str]]]:
    module_aliases: dict[str, str] = {}
    func_aliases: dict[str, tuple[str, str]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".", 1)[0]
                if alias.asname:
                    module_aliases[local] = alias.name
                else:
                    module_aliases[local] = local
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                local = alias.asname or alias.name
                func_aliases[local] = (node.module, alias.name)
    return module_aliases, func_aliases


def _resolve_call_target(
    func: ast.AST,
    module_aliases: dict[str, str],
    func_aliases: dict[str, tuple[str, str]],
) -> tuple[str | None, str]:
    if isinstance(func, ast.Name):
        if func.id in func_aliases:
            return func_aliases[func.id]
        return (None, func.id)
    if isinstance(func, ast.Attribute):
        owner = _full_attr_name(func.value)
        if owner:
            head, *rest = owner.split(".")
            resolved_head = module_aliases.get(head, head)
            resolved_mod = ".".join([resolved_head, *rest]) if rest else resolved_head
            return (resolved_mod, func.attr)
    return (None, "")


def _check_check_all_scripts(tree: ast.AST, const_vars: dict[str, str], rel_path: str) -> list[str]:
    """Ensure scripts/check_all.py only dispatches allowlisted deterministic/test scripts."""
    violations: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name) and tgt.id == "CHECKS" and isinstance(node.value, ast.List):
                    for item in node.value.elts:
                        if isinstance(item, ast.List) and item.elts:
                            script_val = _eval_const_str(item.elts[0], const_vars)
                            if script_val is None or not CHECK_ALL_ALLOWED_SCRIPT_RE.fullmatch(script_val):
                                violations.append(
                                    f"{rel_path}:{item.lineno}: check_all.py CHECKS entry {script_val!r} "
                                    "must match allowlisted test/build/audit script pattern"
                                )
    return violations


def scan_source(source: str, rel_path: str) -> list[str]:
    """Return Rule 1 violation messages for a single Python source string."""
    if rel_path in EXEMPT_FILES:
        return []
    tree = ast.parse(source, filename=rel_path)
    violations: list[str] = []
    const_vars = _collect_const_str_vars(tree)
    module_aliases, func_aliases = _collect_import_aliases(tree)

    if rel_path == "scripts/check_all.py":
        violations.extend(_check_check_all_scripts(tree, const_vars, rel_path))

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                hit = _matches_forbidden_module(alias.name)
                if hit:
                    violations.append(f"{rel_path}:{node.lineno}: forbidden import {alias.name!r} ({hit})")

        elif isinstance(node, ast.ImportFrom):
            hit = _matches_forbidden_module(node.module)
            if hit:
                violations.append(f"{rel_path}:{node.lineno}: forbidden from-import {node.module!r} ({hit})")
            else:
                for alias in node.names:
                    ah = _matches_forbidden_module(alias.name)
                    if ah:
                        violations.append(
                            f"{rel_path}:{node.lineno}: forbidden from-import name {alias.name!r} ({ah})"
                        )

        elif isinstance(node, ast.Call):
            mod_name, func_name = _resolve_call_target(node.func, module_aliases, func_aliases)
            full_name = f"{mod_name}.{func_name}" if mod_name else func_name

            is_dynamic = (
                (mod_name is None and func_name == "__import__")
                or (mod_name in DYNAMIC_IMPORT_MOD_FUNCS and func_name in DYNAMIC_IMPORT_MOD_FUNCS[mod_name])
            )
            if is_dynamic:
                for s in _extract_string_values(node, const_vars):
                    hit = _matches_forbidden_string(s)
                    if hit:
                        violations.append(
                            f"{rel_path}:{node.lineno}: forbidden dynamic import/run via {full_name}() referencing {s!r}"
                        )

            is_subprocess = mod_name in SUBPROCESS_MOD_FUNCS and func_name in SUBPROCESS_MOD_FUNCS[mod_name]
            if is_subprocess:
                for s in _extract_string_values(node, const_vars):
                    if _matches_forbidden_string(s):
                        if rel_path == "scripts/check_all.py" and CHECK_ALL_ALLOWED_SCRIPT_RE.fullmatch(s):
                            continue
                        violations.append(
                            f"{rel_path}:{node.lineno}: forbidden subprocess call {full_name}() referencing {s!r}"
                        )

    return violations


def scan_tree(root: Path = ROOT) -> tuple[int, list[str]]:
    """Scan all deterministic Python files under standards/ and return (file_count, violations)."""
    scanned = 0
    violations: list[str] = []
    for p in sorted(root.rglob("*.py")):
        if "__pycache__" in p.parts:
            continue
        rel = p.relative_to(root).as_posix()
        if rel in EXEMPT_FILES:
            continue
        scanned += 1
        violations.extend(scan_source(p.read_text(encoding="utf-8"), rel))
    return scanned, violations


def _run_synthetic_tests() -> tuple[list[str], int]:
    errs: list[str] = []
    bad_cases = [
        ("direct_import", "scripts/bad.py", "import assess_query\n"),
        ("dotted_import", "scripts/bad.py", "import tools.interrogate_llm_prefill\n"),
        ("from_import", "scripts/bad.py", "from avd_estate_rag.query import search_knowledge\n"),
        ("relative_from_import", "scripts/bad.py", "from .assess_query import query_sot\n"),
        ("from_tools_import", "scripts/bad.py", "from tools import assess_query\n"),
        ("importlib", "scripts/bad.py", "import importlib\nmod = importlib.import_module('avd_estate_rag')\n"),
        ("importlib_alias", "scripts/bad.py", "import importlib as il\nmod = il.import_module('assess_query')\n"),
        ("from_importlib_alias", "scripts/bad.py", "from importlib import import_module as im\nmod = im('avd_estate_rag')\n"),
        ("dunder_import", "scripts/bad.py", "mod = __import__('interrogate_llm_prefill')\n"),
        (
            "spec_from_file",
            "scripts/bad.py",
            "import importlib.util as ilu\nilu.spec_from_file_location('x', 'tools/assess_query.py')\n",
        ),
        (
            "runpy_path",
            "scripts/bad.py",
            "import runpy\nrunpy.run_path('tools/assess_query.py')\n",
        ),
        (
            "from_runpy_module",
            "scripts/bad.py",
            "from runpy import run_module as rm\nrm('avd_estate_rag')\n",
        ),
        (
            "subprocess_run",
            "scripts/bad.py",
            "import subprocess\nsubprocess.run(['python3', 'tools/assess_query.py', 'q'])\n",
        ),
        (
            "subprocess_alias",
            "scripts/bad.py",
            "import subprocess as sp\nsp.run(['python3', 'tools/assess_query.py'])\n",
        ),
        (
            "from_subprocess_run",
            "scripts/bad.py",
            "from subprocess import run\nrun(['python3', 'tools/interrogate_llm_prefill.py'])\n",
        ),
        (
            "subprocess_module",
            "scripts/bad.py",
            "import subprocess\nsubprocess.Popen(['python3', '-m', 'estate_rag'])\n",
        ),
        (
            "os_system",
            "scripts/bad.py",
            "import os\nos.system('python3 tools/interrogate_llm_prefill.py')\n",
        ),
        (
            "from_os_system",
            "scripts/bad.py",
            "from os import system\nsystem('python3 tools/assess_query.py')\n",
        ),
        (
            "concat_obfuscation",
            "scripts/bad.py",
            "import importlib\nimportlib.import_module('assess_' + 'query')\n",
        ),
        (
            "local_var_obfuscation",
            "scripts/bad.py",
            "import importlib\nm = 'avd_estate_rag'\nimportlib.import_module(m)\n",
        ),
        (
            "local_var_concat_subprocess",
            "scripts/bad.py",
            "from subprocess import call as c\np = 'tools/' + 'assess_query.py'\nc(['python3', p])\n",
        ),
        (
            "check_all_forbidden_tool",
            "scripts/check_all.py",
            "import subprocess, sys\nCHECKS = [['tools/assess_query.py']]\nfor a in CHECKS:\n    subprocess.run([sys.executable, *a])\n",
        ),
        (
            "check_all_direct_subprocess_bypass",
            "scripts/check_all.py",
            "import subprocess, sys\nCHECKS = [['tests/check_method.py']]\nsubprocess.run([sys.executable, 'tools/assess_query.py'])\n",
        ),
    ]
    with tempfile.TemporaryDirectory() as tmp:
        troot = Path(tmp)
        (troot / "scripts").mkdir()
        for label, rel, code in bad_cases:
            p = troot / rel
            p.write_text(code, encoding="utf-8")
            _, found = scan_tree(troot)
            if not found:
                errs.append(f"synthetic negative case {label!r} was NOT caught")
            p.unlink()

        good_code = (
            "import json\n"
            "INCLUDE = ['tools/assess_query.py']\n"
            "def read_by_id(idx, ref_id):\n"
            "    return idx.get(ref_id)\n"
        )
        p_ok = troot / "scripts" / "clean.py"
        p_ok.write_text(good_code, encoding="utf-8")

        good_check_all = (
            "import subprocess, sys\n"
            "CHECKS = [['scripts/build_index.py', '--check'], ['tests/check_assess_query.py']]\n"
            "for a in CHECKS:\n"
            "    subprocess.run([sys.executable, *a])\n"
        )
        p_ca = troot / "scripts" / "check_all.py"
        p_ca.write_text(good_check_all, encoding="utf-8")

        _, found_ok = scan_tree(troot)
        if found_ok:
            errs.append(f"clean deterministic case produced false positives: {found_ok}")

    return errs, len(bad_cases)


def main() -> int:
    scanned, violations = scan_tree(ROOT)
    synth_errs, bad_count = _run_synthetic_tests()
    all_errs = violations + synth_errs
    if all_errs:
        for e in all_errs:
            print(f"ERROR: {e}")
        print(f"RESULT FAIL ({len(all_errs)} Rule 1 import guard error(s))")
        return 1
    print(
        f"RESULT PASS (Rule 1 static import guard: {scanned} deterministic .py files clean, "
        f"{bad_count} negative + 2 clean synthetic cases verified)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
