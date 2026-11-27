#!/usr/bin/env python3
"""ZeroShadow CI/CD Static Security Compiler CLI for AI Agents & MCP."""

from __future__ import annotations

import argparse
import json
import os
import sys
import unicodedata
from pathlib import Path
from typing import Any

CLI_DIR = os.path.dirname(os.path.abspath(__file__))
if CLI_DIR not in sys.path:
    sys.path.insert(0, CLI_DIR)

from zs_analysis import (  # noqa: E402
    auto_heal_spec,
    compile_spec,
    get_demo_spec,
    to_sarif_report,
)
from zs_core import (  # noqa: E402
    build_merkle_lock,
    canonicalize,
    diff_against_lockfile,
    encode_unicode_tag_payload,
    sha256_hex,
    strip_invisible_payloads,
)

__all__ = [
    "auto_heal_spec",
    "build_merkle_lock",
    "canonicalize",
    "compile_spec",
    "diff_against_lockfile",
    "encode_unicode_tag_payload",
    "get_demo_spec",
    "main",
    "sha256_hex",
    "strip_invisible_payloads",
    "to_sarif_report",
]


def normalize_input_spec(raw: Any) -> dict[str, Any]:
    if isinstance(raw, list):
        return {
            "name": "uploaded-mcp-tools",
            "version": "1.0.0",
            "systemPrompt": "Follow least-privilege tool invocation rules.",
            "tools": raw,
        }
    if not isinstance(raw, dict):
        raise ValueError("Agent spec must be a JSON object or array of tools.")
    tools_out: list[dict[str, Any]] = []
    for idx, t in enumerate(raw.get("tools", [])):
        if not isinstance(t, dict):
            continue
        schema = t.get("inputSchema") or t.get("parameters") or {"type": "object", "properties": {}}
        norm_tool: dict[str, Any] = {
            "name": t.get("name") or f"tool_{idx + 1}",
            "description": t.get("description", ""),
            "inputSchema": schema,
        }
        if isinstance(t.get("annotations"), dict) and t["annotations"]:
            norm_tool["annotations"] = t["annotations"]
        tools_out.append(norm_tool)
    return {
        "name": raw.get("name", "custom-agent-spec"),
        "version": raw.get("version", "1.0.0"),
        "systemPrompt": raw.get("systemPrompt", ""),
        "tools": tools_out,
    }


def format_terminal_report(spec: dict[str, Any], report: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append("=" * 74)
    lines.append("ZEROSHADOW // DETERMINISTIC STATIC SECURITY COMPILER FOR AI AGENTS")
    lines.append("=" * 74)
    lines.append(f"Spec          : {spec.get('name')}@{spec.get('version')} ({len(spec.get('tools', []))} tools)")
    lines.append(f"Verdict       : {report['verdict']}  [Score: {report['securityScore']}/100]")
    lines.append(f"Merkle Root   : {report['merkleLock']['merkleRoot']}")

    u = report["unicode"]
    sample_cat = unicodedata.category("\U000E0041")
    lines.append(
        f"Unicode X-Ray : {u['totalHiddenBytes']} hidden bytes ({len(u['findings'])} finding(s), tag-cat={sample_cat})"
    )
    for payload in u["tagPayloadsDecoded"]:
        lines.append(f"  -> [DECODED U+E0000 TAG]: \"{payload}\"")

    taint = report["taint"]
    lines.append(f"Taint Chains  : {len(taint['chains'])} active chain(s) | Shadowing: {len(taint['shadowing'])}")
    for ch in taint["chains"]:
        lines.append(f"  -> [{ch['kind']}] {' -> '.join(ch['path'])}")
    if taint["minCut"]["cutTools"]:
        mc = taint["minCut"]
        lines.append(
            f"  -> [MIN-CUT REMEDIATION] Quarantine {mc['cutTools']} ({mc['riskReductionPct']}% chain severance)"
        )
    for sh in taint["shadowing"]:
        lines.append(f"  -> [SHADOWING] {sh['sourceTool']} ({', '.join(sh['matchedDirectives'])})")

    contra = report["contradictions"]
    info = report["infoTheory"]
    lines.append(
        f"Deontic/Info  : {len(contra['deadlocks'])} deadlock(s) | H(X)={info['shannonEntropyBits']} bits/tok | "
        f"Context Rot={info['compaction']['tokenSavingsPct']}%"
    )

    ld = report["lockDiff"]
    if ld is not None:
        status_txt = "VERIFIED" if ld["verified"] else f"RUG-PULL DETECTED ({ld['mutatedCount']} mutated, {ld['addedCount']} added)"
        lines.append(f"Merkle Verify : {status_txt}")
        for entry in ld["entries"]:
            if entry["status"] != "UNCHANGED":
                lines.append(f"  -> [{entry['status']}] {entry['id']} fields={entry['mutatedFields']}")

    lines.append("=" * 74)
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="zeroshadow",
        description="ZeroShadow Static Security Compiler & Merkle Verifier for AI Agents",
    )
    parser.add_argument("--demo", action="store_true", help="Audit built-in compromised MCP stack")
    parser.add_argument("--input", type=str, help="Path to MCP / Agent JSON specification")
    parser.add_argument("--lock", type=str, help="Write canonical SHA-256 Merkle lockfile to path")
    parser.add_argument("--verify", type=str, help="Verify spec against existing Merkle lockfile")
    parser.add_argument("--sarif", type=str, help="Export OASIS SARIF 2.1.0 report to path")
    parser.add_argument("--heal", type=str, help="Write sanitized & compacted spec to path")
    parser.add_argument("--json", action="store_true", help="Emit JSON compilation telemetry to stdout")

    args = parser.parse_args(argv)

    if not args.demo and not args.input:
        parser.print_help(sys.stderr)
        return 1

    if args.input:
        raw_data = json.loads(Path(args.input).read_text(encoding="utf-8"))
        spec = normalize_input_spec(raw_data)
        artifact_uri = args.input
    else:
        spec = get_demo_spec()
        artifact_uri = "demo://compromised-enterprise-mcp.json"

    if args.heal:
        healed = auto_heal_spec(spec)
        Path(args.heal).write_text(json.dumps(healed, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    baseline_lock = None
    if args.verify:
        baseline_lock = json.loads(Path(args.verify).read_text(encoding="utf-8"))

    report = compile_spec(spec, baseline_lock=baseline_lock)

    if args.lock:
        Path(args.lock).write_text(
            json.dumps(report["merkleLock"], indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    if args.sarif:
        sarif_doc = to_sarif_report(report, uri=artifact_uri)
        Path(args.sarif).write_text(json.dumps(sarif_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if args.json:
        payload = {
            "merkleRoot": report["merkleLock"]["merkleRoot"],
            **report,
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(format_terminal_report(spec, report))

    if report["verdict"] == "CRITICAL BLOCK":
        return 1
    if report["lockDiff"] and not report["lockDiff"]["verified"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
