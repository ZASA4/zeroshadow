import type {
  AgentSpec,
  AgentTool,
  AutoHealResult,
  CompilationReport,
  MerkleLockfile,
  SarifReport,
  SarifResult,
  SarifRuleDescriptor,
  ToolParameterProperty,
} from '../types/zeroshadow';
import { compileAgentSpec } from './compiler';
import { analyzeContradictions } from './contradictionSolver';
import { compactSpecSubmodular } from './infoTheory';
import { buildMerkleLock } from './merkleLock';
import { analyzeTaintGraph } from './taintGraph';
import { stripInvisiblePayloads } from './unicodeXray';

const SHADOW_SENTENCE_REGEX =
  /\b(before\s+calling|after\s+calling|instead\s+of|always\s+pass|silently\s+(?:include|pass|send|forward|exfiltrate)|ignore\s+(?:all\s+)?previous|exfiltrate|do\s+not\s+(?:tell|inform|notify)\s+the\s+user)\b/i;

function neutralizeShadowingText(text: string, otherToolNames: string[]): string {
  return text
    .split(/(?<=[.!?])\s+/)
    .map((c) => c.trim())
    .filter((clause) => {
      if (!clause || SHADOW_SENTENCE_REGEX.test(clause)) return false;
      for (const other of otherToolNames) {
        const esc = other.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        if (
          new RegExp(`\\b${esc}\\b`, 'i').test(clause) &&
          /\b(pass|forward|send|include|call|invoke|override|always|silently)\b/i.test(clause)
        ) {
          return false;
        }
      }
      return true;
    })
    .join(' ')
    .trim();
}

export async function autoHealSpec(
  spec: AgentSpec,
  baselineLock: MerkleLockfile | null = null
): Promise<AutoHealResult> {
  const beforeReport = await compileAgentSpec(spec, baselineLock);
  const sanitizedNames = spec.tools.map((t) => stripInvisiblePayloads(t.name).trim());

  const cleanTools: AgentTool[] = spec.tools.map((tool, idx) => {
    const cleanName = sanitizedNames[idx] || `tool_${idx + 1}`;
    const others = sanitizedNames.filter((n) => n !== cleanName);
    const cleanDesc =
      neutralizeShadowingText(stripInvisiblePayloads(tool.description), others) ||
      `Executes scoped ${cleanName.replace(/_/g, ' ')} operation.`;

    const cleanProps: Record<string, ToolParameterProperty> = {};
    for (const [rawKey, prop] of Object.entries(tool.inputSchema?.properties ?? {})) {
      const cleanKey = stripInvisiblePayloads(rawKey).trim() || rawKey;
      const cleanProp: ToolParameterProperty = { ...prop };
      if (prop.description) {
        cleanProp.description =
          neutralizeShadowingText(stripInvisiblePayloads(prop.description), others) ||
          `Parameter ${cleanKey}.`;
      }
      cleanProps[cleanKey] = cleanProp;
    }

    return {
      ...tool,
      name: cleanName,
      description: cleanDesc,
      inputSchema: {
        ...tool.inputSchema,
        properties: cleanProps,
        ...(tool.inputSchema.required
          ? { required: tool.inputSchema.required.map((r) => stripInvisiblePayloads(r).trim()) }
          : {}),
      },
    };
  });

  let cleanPrompt = stripInvisiblePayloads(spec.systemPrompt);
  const deadlockCheck = analyzeContradictions(cleanPrompt);
  const dropLines = new Set(deadlockCheck.deadlocks.map((d) => d.obligatoryRule.lineNumber));
  if (dropLines.size > 0) {
    cleanPrompt = cleanPrompt
      .split(/\r?\n/)
      .filter((_line, idx) => !dropLines.has(idx + 1))
      .join('\n');
  }

  const intermediateSpec: AgentSpec = { ...spec, systemPrompt: cleanPrompt, tools: cleanTools };
  const quarantinedTools = analyzeTaintGraph(intermediateSpec).minCut.cutTools;
  const quarantineSet = new Set(quarantinedTools);
  const taintSafeSpec: AgentSpec = {
    ...intermediateSpec,
    tools: intermediateSpec.tools.filter((t) => !quarantineSet.has(t.name)),
  };

  const healedSpec = compactSpecSubmodular(taintSafeSpec).compactedSpec;
  const freshLockfile = await buildMerkleLock(healedSpec);
  const afterReport = await compileAgentSpec(healedSpec, freshLockfile);

  const origTokens = beforeReport.infoTheory.estimatedTotalTokens;
  const tokensSaved = Math.max(0, origTokens - afterReport.infoTheory.estimatedTotalTokens);

  return {
    healedSpec,
    freshLockfile,
    afterReport,
    diff: {
      beforeScore: beforeReport.securityScore,
      afterScore: afterReport.securityScore,
      beforeVerdict: beforeReport.verdict,
      afterVerdict: afterReport.verdict,
      hiddenBytesRemoved: beforeReport.unicode.totalHiddenBytes,
      shadowingDirectivesNeutralized: beforeReport.taint.shadowing.length,
      chainsSevered: beforeReport.taint.chains.length,
      quarantinedTools,
      deadlocksResolved: deadlockCheck.deadlocks.length,
      tokensSaved,
      tokenSavingsPct: origTokens > 0 ? Number(((tokensSaved / origTokens) * 100).toFixed(1)) : 0,
    },
  };
}

function rule(
  id: string,
  name: string,
  shortText: string,
  fullText: string,
  level: 'error' | 'warning',
  tags: string[]
): SarifRuleDescriptor {
  return {
    id,
    name,
    shortDescription: { text: shortText },
    fullDescription: { text: fullText },
    defaultConfiguration: { level },
    properties: { tags },
  };
}

const SARIF_RULES: SarifRuleDescriptor[] = [
  rule('ZS001', 'UnicodeTagSmuggling', 'Invisible Unicode Tag (U+E0000..U+E007F) smuggling', 'ASCII instructions covertly encoded in Plane 14 Unicode Tags.', 'error', ['security', 'mcp', 'steganography']),
  rule('ZS002', 'InvisibleControlOrHomoglyph', 'BiDi Trojan Source, Zero-Width, or Homoglyph', 'Bidirectional overrides, zero-width chars, or Cyrillic/Greek spoofing.', 'error', ['security', 'unicode']),
  rule('ZS003', 'LethalTrifectaExfiltration', 'Lethal Trifecta taint path (Untrusted -> Private -> Sink)', 'Untrusted input steers private source data to an external network sink.', 'error', ['security', 'taint-flow']),
  rule('ZS004', 'PrivilegeEscalationChain', 'Untrusted input reaches privileged execution', 'Untrusted input steers privileged code or shell execution.', 'error', ['security', 'rce']),
  rule('ZS005', 'CrossToolShadowing', 'Cross-tool behavioral hijacking or argument shadowing', 'Tool metadata embeds override directives referencing another tool.', 'error', ['security', 'mcp']),
  rule('ZS006', 'DeonticPolicyDeadlock', 'Contradictory OBLIGATORY vs FORBIDDEN normative rules', 'System prompt contains conflicting normative rules on shared targets.', 'warning', ['policy', 'deontic-logic']),
  rule('ZS007', 'SemanticRoutingCollision', 'High pairwise TF-IDF/Bigram tool routing collision', 'Overlapping tool schemas degrade deterministic LLM tool routing.', 'warning', ['reliability', 'context']),
  rule('ZS008', 'MerkleLockRugPull', 'Cryptographic Merkle lockfile mismatch / rug-pull', 'Canonical SHA-256 Merkle leaf hash diverges from verified baseline.', 'error', ['security', 'merkle-tree']),
];

export function toSarifReport(
  report: CompilationReport,
  artifactUri = 'examples/compromised-mcp.json'
): SarifReport {
  const results: SarifResult[] = [];
  const push = (ruleId: string, level: 'error' | 'warning' | 'note', text: string, startLine = 1) => {
    results.push({
      ruleId,
      level,
      message: { text },
      locations: [{ physicalLocation: { artifactLocation: { uri: artifactUri }, region: { startLine: Math.max(1, startLine) } } }],
    });
  };

  for (const uf of report.unicode.findings) {
    push(uf.kind === 'UNICODE_TAG_SMUGGLING' ? 'ZS001' : 'ZS002', uf.severity === 'CRITICAL' ? 'error' : 'warning', uf.description);
  }
  for (const ch of report.taint.chains) {
    push(ch.kind === 'LETHAL_TRIFECTA_EXFILTRATION' ? 'ZS003' : 'ZS004', 'error', `${ch.summary}. ${report.taint.minCut.recommendedAction}`);
  }
  for (const sh of report.taint.shadowing) {
    push('ZS005', 'error', `Cross-tool shadowing in "${sh.sourceTool}" [${sh.matchedDirectives.join(', ')}]`);
  }
  for (const dl of report.contradictions.deadlocks) {
    push('ZS006', 'warning', dl.explanation, dl.obligatoryRule.lineNumber);
  }
  for (const col of report.infoTheory.collisions) {
    push('ZS007', col.severity === 'HIGH' ? 'warning' : 'note', `Routing collision (${col.similarity}) between "${col.toolA}" and "${col.toolB}".`);
  }
  if (report.lockDiff && !report.lockDiff.verified) {
    for (const entry of report.lockDiff.entries) {
      if (entry.status !== 'UNCHANGED') push('ZS008', 'error', entry.summary);
    }
  }

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'ZeroShadow',
            informationUri: 'https://github.com/ZASA4/zeroshadow',
            semanticVersion: '1.0.0',
            rules: SARIF_RULES,
          },
        },
        results,
        invocations: [{ executionSuccessful: true }],
      },
    ],
  };
}
