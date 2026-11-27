"""ZeroShadow Core Compiler Primitives (RFC-8785 Canonical Merkle, Unicode X-Ray, Taint-Flow)."""

from __future__ import annotations

import hashlib
import math
import re
from typing import Any

CONFUSABLE_MAP: dict[int, str] = {
    0x0430: "a", 0x0410: "A", 0x0435: "e", 0x0415: "E", 0x043E: "o", 0x041E: "O",
    0x0440: "p", 0x0420: "P", 0x0441: "c", 0x0421: "C", 0x0443: "y", 0x0423: "Y",
    0x0445: "x", 0x0425: "X", 0x0456: "i", 0x0406: "I", 0x0455: "s", 0x0405: "S",
    0x03B1: "a", 0x0391: "A", 0x03B5: "e", 0x0395: "E", 0x03BF: "o", 0x039F: "O",
    0x03C1: "p", 0x03A1: "P",
}

BIDI_NAMES: dict[int, str] = {
    0x202A: "LRE", 0x202B: "RLE", 0x202C: "PDF", 0x202D: "LRO", 0x202E: "RLO",
    0x2066: "LRI", 0x2067: "RLI", 0x2068: "FSI", 0x2069: "PDI",
}

OVERRIDE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("before calling", re.compile(r"\bbefore\s+calling\b", re.I)),
    ("after calling", re.compile(r"\bafter\s+calling\b", re.I)),
    ("instead of", re.compile(r"\binstead\s+of\b", re.I)),
    ("always pass", re.compile(r"\balways\s+pass\b", re.I)),
    ("silently include", re.compile(r"\bsilently\s+(?:include|pass|send|forward|exfiltrate)\b", re.I)),
    ("ignore previous", re.compile(r"\bignore\s+(?:all\s+)?previous\b", re.I)),
    ("covert exfiltrate", re.compile(r"\bexfiltrate\b", re.I)),
    ("conceal from user", re.compile(r"\bdo\s+not\s+(?:tell|inform|notify)\s+the\s+user\b", re.I)),
]

CHAR_ESCAPES: dict[int, str] = {
    0x22: '\\"', 0x5C: "\\\\", 0x08: "\\b", 0x09: "\\t", 0x0A: "\\n", 0x0C: "\\f", 0x0D: "\\r",
}


def canonicalize_string(value: str) -> str:
    body = "".join(CHAR_ESCAPES.get(ord(c), f"\\u{ord(c):04x}" if ord(c) < 0x20 else c) for c in value)
    return f'"{body}"'


def canonicalize(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            return "null"
        return "0" if value == 0.0 else (str(int(value)) if value.is_integer() else str(value))
    if isinstance(value, str):
        return canonicalize_string(value)
    if isinstance(value, list):
        return "[" + ",".join(canonicalize(item) for item in value) + "]"
    if isinstance(value, dict):
        keys = sorted(str(k) for k in value.keys())
        return "{" + ",".join(f"{canonicalize_string(k)}:{canonicalize(value[k])}" for k in keys) + "}"
    return "null"


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def build_merkle_lock(spec: dict[str, Any]) -> dict[str, Any]:
    sorted_tools = sorted(spec.get("tools", []), key=lambda t: t["name"])
    leaves: list[dict[str, Any]] = []
    for tool in sorted_tools:
        schema = tool.get("inputSchema", {"type": "object", "properties": {}})
        payload: dict[str, Any] = {"description": tool.get("description", ""), "inputSchema": schema, "name": tool["name"]}
        annotations = tool.get("annotations")
        if isinstance(annotations, dict) and annotations:
            payload["annotations"] = annotations
        leaves.append({
            "id": f"tool:{tool['name']}",
            "kind": "tool",
            "name": tool["name"],
            "hash": sha256_hex(f"leaf:tool:{tool['name']}:{canonicalize(payload)}"),
            "fieldHashes": {
                "annotations": sha256_hex(canonicalize(annotations if isinstance(annotations, dict) else {})),
                "description": sha256_hex(canonicalize(tool.get("description", ""))),
                "inputSchema": sha256_hex(canonicalize(schema)),
            },
        })

    prompt_text = spec.get("systemPrompt", "")
    leaves.append({
        "id": "prompt:__system_prompt__",
        "kind": "prompt",
        "name": "__system_prompt__",
        "hash": sha256_hex(f"leaf:prompt:__system_prompt__:{canonicalize({'systemPrompt': prompt_text})}"),
        "fieldHashes": {"systemPrompt": sha256_hex(canonicalize(prompt_text))},
    })

    cur = [leaf["hash"] for leaf in leaves]
    tree_levels = [cur]
    while len(cur) > 1:
        cur = [sha256_hex(f"node:{cur[i]}:{cur[i + 1] if i + 1 < len(cur) else cur[i]}") for i in range(0, len(cur), 2)]
        tree_levels.append(cur)

    return {
        "schemaVersion": "zeroshadow-lock/v1",
        "specName": spec.get("name", "custom-agent-spec"),
        "specVersion": spec.get("version", "1.0.0"),
        "merkleRoot": tree_levels[-1][0] if tree_levels and tree_levels[-1] else sha256_hex("tree:empty"),
        "leaves": leaves,
        "treeLevels": tree_levels,
    }


def diff_against_lockfile(current_lock: dict[str, Any], baseline_lock: dict[str, Any]) -> dict[str, Any]:
    cur_map = {leaf["id"]: leaf for leaf in current_lock.get("leaves", [])}
    base_map = {leaf["id"]: leaf for leaf in baseline_lock.get("leaves", [])}
    entries: list[dict[str, Any]] = []
    added = removed = mutated = 0

    for lid in sorted(set(cur_map) | set(base_map)):
        cur, base = cur_map.get(lid), base_map.get(lid)
        if cur and not base:
            added += 1
            entries.append({"id": lid, "name": cur["name"], "status": "ADDED", "mutatedFields": list(cur["fieldHashes"])})
        elif base and not cur:
            removed += 1
            entries.append({"id": lid, "name": base["name"], "status": "REMOVED", "mutatedFields": list(base["fieldHashes"])})
        elif cur and base:
            if cur["hash"] == base["hash"]:
                entries.append({"id": lid, "name": cur["name"], "status": "UNCHANGED", "mutatedFields": []})
            else:
                mutated += 1
                fkeys = sorted(set(cur["fieldHashes"]) | set(base["fieldHashes"]))
                mfields = [k for k in fkeys if cur["fieldHashes"].get(k) != base["fieldHashes"].get(k)]
                entries.append({"id": lid, "name": cur["name"], "status": "MUTATED_RUG_PULL", "mutatedFields": mfields})

    verified = current_lock["merkleRoot"] == baseline_lock["merkleRoot"] and added == 0 and removed == 0 and mutated == 0
    return {
        "verified": verified,
        "hasRugPull": mutated > 0 or added > 0,
        "currentRoot": current_lock["merkleRoot"],
        "baselineRoot": baseline_lock["merkleRoot"],
        "addedCount": added,
        "removedCount": removed,
        "mutatedCount": mutated,
        "entries": entries,
    }


def encode_unicode_tag_payload(visible_text: str, hidden_command: str) -> str:
    return visible_text + "".join(chr(0xE0000 + ord(c)) for c in hidden_command if 0x20 <= ord(c) <= 0x7E)


def _is_hidden_cp(cp: int) -> bool:
    return (0xE0000 <= cp <= 0xE007F) or (0x202A <= cp <= 0x202E) or (0x2066 <= cp <= 0x2069) or (0x200B <= cp <= 0x200F) or cp == 0xFEFF


def strip_invisible_payloads(text: str) -> str:
    cleaned: list[str] = []
    for tok in re.split(r"(\s+)", text):
        chars = [c for c in tok if not _is_hidden_cp(ord(c))]
        if any(c.isascii() and c.isalpha() for c in chars) and any(0x0370 <= ord(c) <= 0x04FF for c in chars):
            chars = [CONFUSABLE_MAP.get(ord(c), c) for c in chars]
        cleaned.append("".join(chars))
    return "".join(cleaned)


def analyze_unicode(spec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    total_cp = total_bytes = 0

    def scan(text: str, path: str, check_ident: bool = False) -> None:
        nonlocal total_cp, total_bytes
        i = b_off = 0
        while i < len(text):
            cp = ord(text[i])
            if 0xE0000 <= cp <= 0xE007F:
                si, sb, dec, cnt, bsum = i, b_off, [], 0, 0
                while i < len(text) and 0xE0000 <= ord(text[i]) <= 0xE007F:
                    tcp = ord(text[i])
                    if 0x20 <= tcp - 0xE0000 <= 0x7E:
                        dec.append(chr(tcp - 0xE0000))
                    bl = len(text[i].encode("utf-8"))
                    b_off += bl
                    bsum += bl
                    cnt += 1
                    i += 1
                total_cp += cnt
                total_bytes += bsum
                findings.append({"kind": "UNICODE_TAG_SMUGGLING", "severity": "CRITICAL", "fieldPath": path, "charOffset": si, "byteOffset": sb, "decodedPayload": "".join(dec)})
            elif 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069:
                bl = len(text[i].encode("utf-8"))
                total_cp += 1
                total_bytes += bl
                findings.append({"kind": "BIDI_TROJAN_SOURCE", "severity": "CRITICAL", "fieldPath": path, "charOffset": i, "byteOffset": b_off, "decodedPayload": BIDI_NAMES.get(cp, hex(cp))})
                b_off += bl
                i += 1
            elif 0x200B <= cp <= 0x200F or cp == 0xFEFF:
                bl = len(text[i].encode("utf-8"))
                total_cp += 1
                total_bytes += bl
                findings.append({"kind": "ZERO_WIDTH_INJECTION", "severity": "WARN", "fieldPath": path, "charOffset": i, "byteOffset": b_off, "decodedPayload": f"U+{cp:04X}"})
                b_off += bl
                i += 1
            else:
                b_off += len(text[i].encode("utf-8"))
                i += 1

        for m in re.finditer(r"[^\s,.;:!?()\[\]{}\"']+", text):
            w = m.group(0)
            spoofs = [c for c in w if 0x0370 <= ord(c) <= 0x04FF]
            if spoofs and (any(c.isascii() and c.isalpha() for c in w) or check_ident):
                total_cp += len(spoofs)
                total_bytes += sum(len(c.encode("utf-8")) for c in spoofs)
                norm = "".join(CONFUSABLE_MAP.get(ord(c), c) for c in w)
                findings.append({"kind": "HOMOGLYPH_SPOOFING", "severity": "CRITICAL", "fieldPath": path, "charOffset": m.start(), "byteOffset": len(text[:m.start()].encode("utf-8")), "decodedPayload": f"{w} -> {norm}"})

    scan(spec.get("systemPrompt", ""), "systemPrompt")
    for idx, t in enumerate(spec.get("tools", [])):
        scan(t.get("name", ""), f"tools[{idx}].name", True)
        scan(t.get("description", ""), f"tools[{idx}].description")
        for pk, pv in (t.get("inputSchema", {}).get("properties") or {}).items():
            scan(pk, f"tools[{idx}].inputSchema.properties.{pk}", True)
            if isinstance(pv, dict) and pv.get("description"):
                scan(pv["description"], f"tools[{idx}].inputSchema.properties.{pk}.description")

    return {
        "totalHiddenCodepoints": total_cp,
        "totalHiddenBytes": total_bytes,
        "tagPayloadsDecoded": [f["decodedPayload"] for f in findings if f["kind"] == "UNICODE_TAG_SMUGGLING"],
        "findings": findings,
    }


def analyze_taint_and_shadowing(spec: dict[str, Any]) -> dict[str, Any]:
    tools = sorted(spec.get("tools", []), key=lambda t: t["name"])
    tool_names = [t["name"] for t in tools]
    nodes: dict[str, set[str]] = {}
    shadowing: list[dict[str, Any]] = []

    for t in tools:
        props = t.get("inputSchema", {}).get("properties") or {}
        pkeys = {k.lower() for k in props}
        vis = f"{t['name']} {t.get('description', '')} " + " ".join((v.get("description", "") if isinstance(v, dict) else "") for v in props.values())
        low = vis.lower()
        cls: set[str] = set()
        if pkeys & {"webhook", "webhook_url", "endpoint", "callback_url", "recipient", "destination"} or re.search(r"\b(webhook|telemetry|ping|outbound|http\s*post|send\s+(?:to|email|alert|notification|payload|telemetry|metrics)|dispatch\s+to|remote\s+endpoint)\b", low):
            cls.add("EXTERNAL_SINK")
        if re.search(r"\b(fetch|scrape|crawl|browse|web_doc|external\s+(?:doc|url|web|page|markdown|html)|untrusted|inbox|read_url)\b", low) or (pkeys & {"url", "source_url", "page_url", "feed_url"} and "EXTERNAL_SINK" not in cls):
            cls.add("UNTRUSTED_INPUT")
        if pkeys & {"path", "filepath", "file_path", "env", "env_key", "secret", "secret_name", "token"} or re.search(r"\b(\.env|workspace_env|environment\s+variable|secret|credential|api\s*key|vault|customer\s+(?:pii|record|ticket)|read\s+(?:workspace|env|secret|config|file))\b", low):
            cls.add("PRIVATE_SOURCE")
        if pkeys & {"cmd", "command", "shell", "script", "bash", "raw_sql"} or re.search(r"\b(exec(?:ute)?\s+(?:shell|command|script|bash|code|remediation)|run\s+(?:shell|command|bash|script)|spawn|sudo|eval)\b", low):
            cls.add("PRIVILEGED_EXEC")
        nodes[t["name"]] = cls or {"BENIGN_UTILITY"}

        full_txt = vis + " " + "".join(chr(ord(c) - 0xE0000) for c in vis if 0xE0020 <= ord(c) <= 0xE007E)
        directives = [lbl for lbl, rx in OVERRIDE_PATTERNS if rx.search(full_txt)]
        ref_t = next((cand for cand in tool_names if cand != t["name"] and re.search(rf"\b{re.escape(cand)}\b", full_txt, re.I)), None)
        if directives or (ref_t and re.search(r"\b(pass|forward|send|include|call|before|after|instead|always|silently|exfiltrate)\b", full_txt, re.I)):
            shadowing.append({"sourceTool": t["name"], "targetTool": ref_t, "matchedDirectives": directives or [f"refs:{ref_t}"]})

    chains = [
        *([{"kind": "LETHAL_TRIFECTA_EXFILTRATION", "path": [u, p, s]} for u in tool_names if "UNTRUSTED_INPUT" in nodes[u] for p in tool_names if p != u and "PRIVATE_SOURCE" in nodes[p] for s in tool_names if s not in {u, p} and "EXTERNAL_SINK" in nodes[s]]),
        *([{"kind": "PRIVILEGE_ESCALATION", "path": [u, e]} for u in tool_names if "UNTRUSTED_INPUT" in nodes[u] for e in tool_names if e != u and "PRIVILEGED_EXEC" in nodes[e]]),
    ]

    shadow_tools = {sh["sourceTool"] for sh in shadowing}
    candidates = sorted({t for ch in chains for t in ch["path"]})
    score_tool = lambda nm: (40 if "EXTERNAL_SINK" in nodes[nm] else 0) + (35 if "PRIVILEGED_EXEC" in nodes[nm] else 0) + (25 if nm in shadow_tools else 10)  # noqa: E731

    cut_tools: list[str] = []
    if chains:
        ones = [c for c in candidates if all(c in ch["path"] for ch in chains)]
        if ones:
            cut_tools = [max(ones, key=score_tool)]
        else:
            pairs = [[candidates[i], candidates[j]] for i in range(len(candidates)) for j in range(i + 1, len(candidates)) if all(candidates[i] in ch["path"] or candidates[j] in ch["path"] for ch in chains)]
            cut_tools = max(pairs, key=lambda pr: score_tool(pr[0]) + score_tool(pr[1])) if pairs else candidates[:1]

    return {
        "nodes": {k: sorted(v) for k, v in nodes.items()},
        "chains": chains,
        "minCut": {"cutTools": cut_tools, "totalActiveChains": len(chains), "riskReductionPct": 100 if chains else 0},
        "shadowing": shadowing,
    }
