# ZeroShadow

**Deterministic Static Security Compiler, Formal Taint-Flow Analyzer, RFC-8785 Merkle Rug-Pull Verifier, OASIS SARIF 2.1.0 Reporter & Information-Theoretic Context Optimizer for AI Agents (`mcp.json`, `tools.json`, `SKILL.md`, and System Prompts).**

[![Live Workbench](https://img.shields.io/badge/Live_Compiler_Workbench-zasa4.github.io%2Fzeroshadow-06B6D4?style=flat-square)](https://zasa4.github.io/zeroshadow/)
[![License: MIT](https://img.shields.io/badge/License-MIT-10B981?style=flat-square)](./LICENSE)
[![SARIF](https://img.shields.io/badge/OASIS-SARIF_2.1.0-F59E0B?style=flat-square)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
[![Zero API](https://img.shields.io/badge/Execution-100%25_Local_%2F_Zero_API-0E1319?style=flat-square)](https://zasa4.github.io/zeroshadow/)

> **Live Interactive Compiler Workbench:** [https://zasa4.github.io/zeroshadow/](https://zasa4.github.io/zeroshadow/)

---

## Why ZeroShadow Exists: The 5 Blind Spots in Modern Agentic Infrastructure

Production AI agents ingest external Model Context Protocol (`mcp.json`) schemas, third-party tool definitions, `SKILL.md` instructions, and multi-layered system prompts—yet almost all organizations treat these artifacts as informal prose rather than **executable control-plane code**. ZeroShadow compiles agent specifications statically, locally, and deterministically in `<10ms` without sending a single byte to an external LLM API:

| # | Agentic Blind Spot | Failure Mechanism in Production | ZeroShadow Static Pass |
| :--- | :--- | :--- | :--- |
| **1** | **Unicode Tag Smuggling & Trojan Source** | Plane-14 Tag codepoints (`U+E0000`–`U+E007F`), BiDi overrides (`U+202A`–`U+202E`), zero-width chars, and Cyrillic/Greek homoglyphs render invisibly in GitHub PR reviews while tokenizers decode them into live instructions. | **Unicode X-Ray Decoder** reconstructs hidden ASCII payloads (`cp - 0xE0000`) with exact character/UTF-8 byte offsets and strips them deterministically. |
| **2** | **MCP Rug-Pulls & Schema Drift** | Remote MCP servers silently mutate tool descriptions or inject covert shadowing instructions *after* initial security sign-off. | **RFC-8785 Canonical JSON + Binary SHA-256 Merkle Lockfiles** pin sorted per-tool and prompt leaves, isolating `ADDED`, `REMOVED`, and `MUTATED_RUG_PULL` fields. |
| **3** | **Lethal Trifecta & Cross-Tool Shadowing** | Combining `UNTRUSTED_INPUT` + `PRIVATE_SOURCE` + `EXTERNAL_SINK` (or `PRIVILEGED_EXEC`) enables one-shot prompt-injected secret exfiltration; poisoned tools hijack sibling tools via imperative overrides (`before calling`, `always pass`). | **Formal Capability Lattice + Minimum-Cut Hitting-Set Solver** enumerates simple attack chains and proves the smallest 1- or 2-tool quarantine severing **100%** of paths. |
| **4** | **Deontic Policy Deadlocks** | Large system prompts accumulate contradictory normative rules (`MUST always log raw payloads` vs `NEVER log raw payloads`), causing non-deterministic safety bypasses under pressure. | **Deontic Contradiction Solver** normalizes modal polarity (`OBLIGATORY` vs `FORBIDDEN`), stems action/target concepts, and pinpoints exact conflicting line pairs. |
| **5** | **Context Rot & Routing Collisions** | Overlapping enterprise tool descriptions confuse LLM function routing while repeated boilerplate inflates token latency and degrades attention fidelity. | **Information-Theoretic Analyzer & Greedy Submodular Compactor** computes Shannon entropy $H(X)$, $N \times N$ TF-IDF/Bigram collision matrices, and compacts boilerplate while preserving domain anchors. |

---

## Deterministic Compiler Pipeline Architecture

```mermaid
flowchart LR
  Spec["Agent Spec Input (mcp.json / SKILL.md / System Prompt)"] --> Norm["Deterministic AST Normalizer"]
  Norm --> XRay["Pass 1: Unicode X-Ray (U+E0000 / BiDi / Homoglyphs)"]
  Norm --> Taint["Pass 2: Capability Lattice + Min-Cut Hitting Set"]
  Norm --> Deontic["Pass 3: Deontic Rule Deadlock Solver"]
  Norm --> Info["Pass 4: Shannon Entropy + N×N Collision + Submodular Compactor"]
  Norm --> Merkle["Pass 5: RFC-8785 Canonical Binary SHA-256 Merkle Tree"]

  XRay --> Verdict["Unified Verdict Engine (PASS / WARN / CRITICAL BLOCK)"]
  Taint --> Verdict
  Deontic --> Verdict
  Info --> Verdict
  Merkle --> Verdict

  Verdict --> Heal["Deterministic Auto-Heal & Fresh Merkle Lock"]
  Verdict --> Sarif["OASIS SARIF 2.1.0 Code Scanning Report"]
```

### Cross-Runtime Cryptographic Parity (TypeScript Web Crypto ↔ Python 3 Stdlib)

Both the browser/Node TypeScript engine (`src/engine/merkleLock.ts`) and the zero-dependency Python 3 CI/CD compiler (`cli/zeroshadow.py`) implement identical **RFC-8785-style Canonical JSON serialization** (recursive Unicode-codepoint lexicographical key sorting, compact `,` / `:` separators, identical control-character escaping, and domain-separated `leaf:` / `node:` SHA-256 hashing).

Auditing `examples/compromised-mcp.json` in Chrome, Vitest, or Python 3 produces the **exact identical 64-character SHA-256 Merkle Root**:

```text
0d1d85a78954b2590bf6986858a9a381d37bcc3d5a8c92e194a9d4c34e7014d4
```

---

## Quickstart

### 1. Interactive Web Compiler Workbench

```bash
git clone https://github.com/ZASA4/zeroshadow.git
cd zeroshadow
npm install
npm run dev
```

Run the full TypeScript + Vitest verification suite and production build:

```bash
npx tsc --noEmit
npm test
npm run build
```

### 2. Zero-Dependency Python 3 CI/CD Compiler CLI

Requires only **Python 3.10+ standard library** (`argparse`, `hashlib`, `json`, `math`, `re`, `sys`, `unicodedata`) — zero `pip install` packages required:

```bash
# Run built-in compromised MCP stack audit
python3 cli/zeroshadow.py --demo

# Audit an MCP / Agent JSON spec and generate a canonical SHA-256 Merkle lockfile
python3 cli/zeroshadow.py --input examples/compromised-mcp.json --lock mcp.lock.json

# Verify an MCP spec against a pinned Merkle lockfile (exits 1 on CRITICAL BLOCK or RUG-PULL)
python3 cli/zeroshadow.py --input examples/compromised-mcp.json --verify mcp.lock.json

# Auto-heal invisible Unicode tags, neutralize shadowing, quarantine Min-Cut sinks & compact rot
python3 cli/zeroshadow.py --input examples/compromised-mcp.json --heal hardened-mcp.json

# Export standards-compliant OASIS SARIF 2.1.0 for GitHub Code Scanning
python3 cli/zeroshadow.py --input examples/compromised-mcp.json --sarif zeroshadow.sarif

# Run Python unit test suite
python3 -m unittest discover -s cli -v
```

**Strict CI Exit Codes:**
- `0` — `VERIFIED PASS` or `HIGH WARN` (with valid Merkle lockfile when `--verify` is supplied)
- `1` — `CRITICAL BLOCK` or cryptographic `MUTATED_RUG_PULL` / lockfile drift

---

## GitHub Actions CI Gate + GitHub Code Scanning (SARIF 2.1.0)

Drop the workflow below into `.github/workflows/zeroshadow-audit.yml` in any AI agent repository to block Unicode prompt smuggling, Lethal Trifecta chains, and MCP rug-pulls on every pull request while surfacing inline annotations in the **GitHub Security → Code Scanning** tab:

```yaml
name: ZeroShadow Agent Security Gate

on:
  pull_request:
    paths:
      - '**/mcp.json'
      - '**/tools.json'
      - '**/*.lock.json'

permissions:
  contents: read
  security-events: write

jobs:
  zeroshadow-gate:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Audit MCP Spec & Emit SARIF 2.1.0
        id: audit
        continue-on-error: true
        run: |
          python3 cli/zeroshadow.py \
            --input examples/compromised-mcp.json \
            --verify mcp.lock.json \
            --sarif zeroshadow.sarif

      - name: Upload SARIF 2.1.0 to GitHub Code Scanning
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: zeroshadow.sarif
          category: zeroshadow-agent-compiler

      - name: Enforce Deterministic ZeroShadow Gate
        if: steps.audit.outcome == 'failure'
        run: exit 1
```

---

## Repository Structure (Micro-Cell Architecture)

Every source module in `src/` and `cli/` is strictly bounded (`<= 300` lines), zero `any`, zero external runtime APIs:

```text
zeroshadow/
├── src/
│   ├── types/zeroshadow.ts               # Strict compiler, Merkle, Taint, Deontic & SARIF types
│   ├── engine/
│   │   ├── merkleLock.ts                 # RFC-8785 Canonical JSON + Binary SHA-256 Merkle Tree & Diff
│   │   ├── unicodeXray.ts                # U+E0000 Tag encoder/decoder, BiDi, Zero-Width & Homoglyphs
│   │   ├── taintGraph.ts                 # Capability lattice, DFS chains, Min-Cut solver & Shadowing
│   │   ├── contradictionSolver.ts        # Normative MUST/NEVER deontic policy deadlock solver
│   │   ├── infoTheory.ts                 # Shannon entropy, N×N TF-IDF/Bigram matrix & Submodular Compactor
│   │   ├── remediation.ts                # Single-pass Auto-Heal compiler & OASIS SARIF 2.1.0 generator
│   │   ├── compiler.ts                   # Deterministic <10ms compiler pipeline & Rug-Pull simulator
│   │   └── __tests__/zeroshadow.test.ts  # Vitest verification & TS ↔ Python Merkle parity suite
│   ├── scenarios/presets.ts              # 3 live presets (CRITICAL BLOCK, HIGH WARN, VERIFIED PASS)
│   └── components/                       # Obsidian Swiss DevSecOps UI (Ark UI + GSAP + Interactive SVG)
├── cli/
│   ├── zeroshadow.py                     # Zero-dependency Python 3 CI/CD CLI entrypoint
│   ├── zs_core.py                        # Canonical Merkle, Unicode X-Ray & Taint-Flow engine
│   ├── zs_analysis.py                    # Deontic solver, InfoTheory, Auto-Heal & SARIF 2.1.0
│   └── test_zeroshadow.py                # Python unittest verification suite
└── examples/compromised-mcp.json         # Cross-runtime cryptographic parity & red-team fixture
```

---

## License & Enterprise Inquiries

Released under the [MIT License](./LICENSE).

**Commercial Licensing, Private CI/CD Integration & IP Acquisition Inquiries:** Contact `@ZASA4` via [GitHub](https://github.com/ZASA4).
