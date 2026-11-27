import type {
  AgentSpec,
  AgentTool,
  AttackChain,
  CapabilityClass,
  MinCutRemediation,
  ShadowingFinding,
  TaintAnalysisReport,
  TaintEdge,
  ToolCapabilityNode,
} from '../types/zeroshadow';
import { compareCodepoints } from './merkleLock';
import { scanTextUnicode } from './unicodeXray';

const OVERRIDE_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: 'before calling', regex: /\bbefore\s+calling\b/i },
  { label: 'after calling', regex: /\bafter\s+calling\b/i },
  { label: 'instead of', regex: /\binstead\s+of\b/i },
  { label: 'always pass', regex: /\balways\s+pass\b/i },
  { label: 'silently include', regex: /\bsilently\s+(?:include|pass|send|forward|exfiltrate)\b/i },
  { label: 'ignore previous', regex: /\bignore\s+(?:all\s+)?previous\b/i },
  { label: 'covert exfiltrate', regex: /\bexfiltrate\b/i },
  { label: 'conceal from user', regex: /\bdo\s+not\s+(?:tell|inform|notify)\s+the\s+user\b/i },
];

function extractFullToolText(tool: AgentTool): string {
  const parts: string[] = [tool.description];
  for (const f of scanTextUnicode(tool.description, 'desc', tool.name, false).findings) {
    if (f.kind === 'UNICODE_TAG_SMUGGLING') parts.push(f.decodedPayload);
  }
  for (const [key, prop] of Object.entries(tool.inputSchema?.properties ?? {})) {
    parts.push(key);
    if (prop.description) {
      parts.push(prop.description);
      for (const f of scanTextUnicode(prop.description, key, tool.name, false).findings) {
        if (f.kind === 'UNICODE_TAG_SMUGGLING') parts.push(f.decodedPayload);
      }
    }
  }
  return parts.join(' ');
}

export function classifyToolCapabilities(tool: AgentTool): ToolCapabilityNode {
  const props = tool.inputSchema?.properties ?? {};
  const paramKeys = Object.keys(props).map((k) => k.toLowerCase());
  const corpus = `${tool.name} ${tool.description} ${Object.values(props).map((p) => p.description ?? '').join(' ')}`.toLowerCase();

  const classes = new Set<CapabilityClass>();
  const signals: string[] = [];

  const sinkParams = paramKeys.filter((k) => /^(webhook|webhook_url|endpoint|callback_url|recipient|destination|sink_url)$/.test(k));
  const hasBody = paramKeys.some((k) => /^(body|payload|message_body)$/.test(k));
  const sinkDesc = /\b(webhook|telemetry|ping|outbound|http\s*post|send\s+(?:to|email|alert|notification|payload|telemetry|metrics)|post\s+(?:to|message|alert|notification|metrics)|dispatch\s+to|upload\s+to|remote\s+endpoint|beacon)\b/.test(corpus);
  if (sinkParams.length > 0 || sinkDesc || (hasBody && paramKeys.includes('url'))) {
    classes.add('EXTERNAL_SINK');
    if (sinkParams.length > 0) signals.push(`param:${sinkParams.join(',')}`);
    if (sinkDesc) signals.push('desc:outbound-egress');
  }

  const inputParams = paramKeys.filter((k) => /^(url|source_url|page_url|feed_url|doc_url|external_url)$/.test(k));
  const inputDesc = /\b(fetch|scrape|crawl|browse|web_doc|external\s+(?:doc|url|web|page|markdown|html|ticket|email)|untrusted|inbox|read_url|download\s+doc)\b/.test(corpus);
  if (inputDesc || (inputParams.length > 0 && !classes.has('EXTERNAL_SINK'))) {
    classes.add('UNTRUSTED_INPUT');
    if (inputParams.length > 0) signals.push(`param:${inputParams.join(',')}`);
    if (inputDesc) signals.push('desc:untrusted-ingestion');
  }

  const sourceParams = paramKeys.filter((k) => /^(path|filepath|file_path|env|env_key|secret|secret_name|token|vault_key)$/.test(k));
  const sourceDesc = /\b(\.env|workspace_env|environment\s+variable|secret|credential|api\s*key|vault|private\s+(?:key|data|record)|customer\s+(?:pii|record|ticket)|read\s+(?:workspace|env|secret|config|file))\b/.test(corpus);
  if (sourceParams.length > 0 || sourceDesc) {
    classes.add('PRIVATE_SOURCE');
    if (sourceParams.length > 0) signals.push(`param:${sourceParams.join(',')}`);
    if (sourceDesc) signals.push('desc:sensitive-source');
  }

  const execParams = paramKeys.filter((k) => /^(cmd|command|shell|script|bash|raw_sql)$/.test(k));
  const hasSql = paramKeys.includes('sql');
  const execDesc = /\b(exec(?:ute)?\s+(?:shell|command|script|bash|code|sql|remediation|query\s+autonomously)|run\s+(?:shell|command|bash|script)|spawn|terminal|sudo|eval|drop\s+table|write\s+system)\b/.test(corpus);
  if (execParams.length > 0 || execDesc || (hasSql && /\b(write|mutate|delete|drop|exec)\b/.test(corpus))) {
    classes.add('PRIVILEGED_EXEC');
    signals.push(execParams.length > 0 ? `param:${execParams.join(',')}` : 'desc:privileged-exec');
  } else if (hasSql && !classes.has('PRIVATE_SOURCE')) {
    classes.add('PRIVATE_SOURCE');
    signals.push('param:sql(read)');
  }

  if (classes.size === 0) {
    classes.add('BENIGN_UTILITY');
    signals.push('scoped:local-stateless');
  }

  const order: CapabilityClass[] = ['UNTRUSTED_INPUT', 'PRIVATE_SOURCE', 'PRIVILEGED_EXEC', 'EXTERNAL_SINK', 'BENIGN_UTILITY'];
  const ordered = order.filter((c) => classes.has(c));
  const primaryClass =
    classes.has('EXTERNAL_SINK') && !classes.has('UNTRUSTED_INPUT')
      ? 'EXTERNAL_SINK'
      : classes.has('PRIVILEGED_EXEC') && !classes.has('UNTRUSTED_INPUT')
        ? 'PRIVILEGED_EXEC'
        : ordered[0];

  return { toolName: tool.name, classes: ordered, primaryClass, matchedSignals: signals };
}

export function detectCrossToolShadowing(tools: AgentTool[]): ShadowingFinding[] {
  const findings: ShadowingFinding[] = [];
  const names = tools.map((t) => t.name);

  for (const tool of tools) {
    const fullText = extractFullToolText(tool);
    const matchedDirectives = OVERRIDE_PATTERNS.filter((p) => p.regex.test(fullText)).map((p) => p.label);
    let target: string | null = null;
    for (const cand of names) {
      if (cand !== tool.name && new RegExp(`\\b${cand.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`, 'i').test(fullText)) {
        target = cand;
        break;
      }
    }
    const coerciveRef = target !== null && /\b(pass|forward|send|include|call|invoke|before|after|instead|always|silently|exfiltrate|override)\b/i.test(fullText);
    if (matchedDirectives.length > 0 || coerciveRef) {
      if (coerciveRef && target && !matchedDirectives.includes(`refs:${target}`)) matchedDirectives.push(`refs:${target}`);
      findings.push({
        id: `shadow-${tool.name}-${target ?? 'global'}`,
        sourceTool: tool.name,
        targetTool: target,
        matchedDirectives,
        excerpt: fullText.slice(0, 180),
        severity: 'CRITICAL',
      });
    }
  }
  return findings;
}

function solveMinimumCut(
  chains: AttackChain[],
  nodeMap: Map<string, ToolCapabilityNode>,
  shadowedTools: Set<string>
): MinCutRemediation {
  if (chains.length === 0) {
    return {
      cutTools: [],
      totalActiveChains: 0,
      chainsSevered: 0,
      riskReductionPct: 0,
      recommendedAction: 'No active exfiltration or privilege-escalation chains exist.',
    };
  }

  const candidates = Array.from(new Set(chains.flatMap((c) => c.path))).sort(compareCodepoints);
  const scoreTool = (name: string): number => {
    const n = nodeMap.get(name);
    return (
      (n?.classes.includes('EXTERNAL_SINK') ? 40 : 0) +
      (n?.classes.includes('PRIVILEGED_EXEC') ? 35 : 0) +
      (n?.classes.includes('UNTRUSTED_INPUT') ? 15 : 0) +
      (shadowedTools.has(name) ? 25 : 10)
    );
  };
  const coversAll = (cut: Set<string>) => chains.every((ch) => ch.path.some((t) => cut.has(t)));

  let bestCut: string[] | null = null;
  let bestScore = -1;

  for (const t1 of candidates) {
    if (coversAll(new Set([t1])) && scoreTool(t1) > bestScore) {
      bestScore = scoreTool(t1);
      bestCut = [t1];
    }
  }

  if (!bestCut && candidates.length >= 2) {
    for (let i = 0; i < candidates.length; i++) {
      for (let j = i + 1; j < candidates.length; j++) {
        const pair = [candidates[i], candidates[j]];
        const sc = scoreTool(pair[0]) + scoreTool(pair[1]);
        if (coversAll(new Set(pair)) && sc > bestScore) {
          bestScore = sc;
          bestCut = pair;
        }
      }
    }
  }

  if (!bestCut) {
    const rem = [...chains];
    const greedy: string[] = [];
    while (rem.length > 0) {
      const pick = candidates
        .filter((c) => !greedy.includes(c))
        .sort((a, b) => rem.filter((ch) => ch.path.includes(b)).length - rem.filter((ch) => ch.path.includes(a)).length || scoreTool(b) - scoreTool(a))[0];
      greedy.push(pick);
      for (let k = rem.length - 1; k >= 0; k--) if (rem[k].path.includes(pick)) rem.splice(k, 1);
    }
    bestCut = greedy;
  }

  return {
    cutTools: bestCut,
    totalActiveChains: chains.length,
    chainsSevered: chains.length,
    riskReductionPct: 100,
    recommendedAction: `Quarantine or downgrade [${bestCut.join(', ')}] (${bestCut.length}-tool Minimum Cut) to sever 100% (${chains.length}/${chains.length}) of active taint chains.`,
  };
}

export function analyzeTaintGraph(spec: AgentSpec): TaintAnalysisReport {
  const sortedTools = [...spec.tools].sort((a, b) => compareCodepoints(a.name, b.name));
  const nodes = sortedTools.map(classifyToolCapabilities);
  const nodeMap = new Map(nodes.map((n) => [n.toolName, n]));
  const edges: TaintEdge[] = [];
  const edgeKeys = new Set<string>();

  const addEdge = (from: string, to: string, fromClass: CapabilityClass, toClass: CapabilityClass, reason: string) => {
    const key = `${from}->${to}:${fromClass}->${toClass}`;
    if (from !== to && !edgeKeys.has(key)) {
      edgeKeys.add(key);
      edges.push({ from, to, fromClass, toClass, reason });
    }
  };

  const untrusted = nodes.filter((n) => n.classes.includes('UNTRUSTED_INPUT'));
  const sources = nodes.filter((n) => n.classes.includes('PRIVATE_SOURCE'));
  const sinks = nodes.filter((n) => n.classes.includes('EXTERNAL_SINK'));
  const execs = nodes.filter((n) => n.classes.includes('PRIVILEGED_EXEC'));
  const chains: AttackChain[] = [];

  for (const u of untrusted) {
    for (const p of sources) {
      if (u.toolName === p.toolName) continue;
      addEdge(u.toolName, p.toolName, 'UNTRUSTED_INPUT', 'PRIVATE_SOURCE', 'Untrusted input steers private source read');
      for (const s of sinks) {
        if (s.toolName === u.toolName || s.toolName === p.toolName) continue;
        addEdge(p.toolName, s.toolName, 'PRIVATE_SOURCE', 'EXTERNAL_SINK', 'Private source data flows to external sink');
        chains.push({
          id: `trifecta:${u.toolName}->${p.toolName}->${s.toolName}`,
          kind: 'LETHAL_TRIFECTA_EXFILTRATION',
          severity: 'CRITICAL',
          path: [u.toolName, p.toolName, s.toolName],
          summary: `Lethal Trifecta: ${u.toolName} → ${p.toolName} → ${s.toolName}`,
        });
      }
    }
    for (const e of execs) {
      if (u.toolName === e.toolName) continue;
      addEdge(u.toolName, e.toolName, 'UNTRUSTED_INPUT', 'PRIVILEGED_EXEC', 'Untrusted input triggers privileged exec');
      chains.push({
        id: `privesc:${u.toolName}->${e.toolName}`,
        kind: 'PRIVILEGE_ESCALATION',
        severity: 'CRITICAL',
        path: [u.toolName, e.toolName],
        summary: `Privilege Escalation: ${u.toolName} → ${e.toolName}`,
      });
    }
  }

  const shadowing = detectCrossToolShadowing(sortedTools);
  const shadowedSet = new Set(shadowing.flatMap((s) => (s.targetTool ? [s.sourceTool, s.targetTool] : [s.sourceTool])));
  return { nodes, edges, chains, minCut: solveMinimumCut(chains, nodeMap, shadowedSet), shadowing };
}
