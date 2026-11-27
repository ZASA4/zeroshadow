import type {
  AgentSpec,
  AgentTool,
  CollisionPair,
  CompactionReport,
  InfoTheoryReport,
  ToolVerbosityMetric,
} from '../types/zeroshadow';
import { stemToken } from './contradictionSolver';

const BOILERPLATE_STEMS = new Set([
  'pleas', 'note', 'help', 'assist', 'enterpris', 'platf', 'suit', 'unifi',
  'careful', 'ensur', 'rememb', 'polit', 'courteous', 'profession', 'grade',
  'microservic', 'workflow', 'standard', 'guideli', 'accord', 'general',
  'appropri', 'relev', 'provid', 'utiliz', 'leverag', 'seamless', 'robust',
]);

const FILLER_STOPWORDS = new Set([
  'a', 'an', 'the', 'is', 'are', 'was', 'were', 'be', 'been', 'to', 'of', 'in',
  'for', 'on', 'with', 'as', 'by', 'at', 'from', 'that', 'this', 'it', 'you',
  'your', 'can', 'will', 'should', 'may', 'and', 'or', 'if', 'when', 'tool',
]);

const VERBOSE_PREFIXES: RegExp[] = [
  /^please\s+note\s+that\s+(?:this\s+(?:enterprise(?:-grade)?\s+)?(?:tool|endpoint|utility)\s+(?:is\s+designed\s+to\s+|allows\s+you\s+to\s+)?)?/i,
  /^as\s+an?\s+(?:helpful\s+)?(?:enterprise\s+)?ai\s+(?:agent|assistant),?\s*(?:you\s+(?:should|can)\s+use\s+this\s+tool\s+to\s+)?/i,
  /^this\s+enterprise(?:-grade)?\s+(?:microservice\s+)?(?:tool|utility|capability)\s+(?:seamlessly\s+)?(?:enables\s+the\s+agent\s+to\s+|is\s+used\s+to\s+)/i,
];

export function estimateTokens(text: string): number {
  return text.trim() ? (text.match(/[A-Za-z0-9_]+|[^\sA-Za-z0-9_]/g) ?? []).length : 0;
}

function countSpecTokens(spec: AgentSpec): number {
  let sum = estimateTokens(spec.systemPrompt);
  for (const t of spec.tools) {
    sum += estimateTokens(t.name) + estimateTokens(t.description);
    for (const [k, p] of Object.entries(t.inputSchema?.properties ?? {})) {
      sum += estimateTokens(k) + estimateTokens(p.description ?? '');
    }
  }
  return sum;
}

function extractSemanticStems(tool: AgentTool): string[] {
  const props = tool.inputSchema?.properties ?? {};
  const corpus = [
    tool.name.replace(/[_-]+/g, ' '),
    tool.description,
    ...Object.keys(props).map((k) => k.replace(/[_-]+/g, ' ')),
    ...Object.values(props).map((p) => p.description ?? ''),
  ].join(' ');
  return (corpus.toLowerCase().match(/[a-z0-9]+/g) ?? [])
    .filter((w) => !FILLER_STOPWORDS.has(w) && w.length > 2)
    .map(stemToken)
    .filter((s) => s.length > 2 && !BOILERPLATE_STEMS.has(s));
}

function computeCollisionMatrix(tools: AgentTool[]): { matrix: number[][]; collisions: CollisionPair[] } {
  const n = tools.length;
  const docs = tools.map(extractSemanticStems);
  const df = new Map<string, number>();
  for (const doc of docs) for (const uniq of new Set(doc)) df.set(uniq, (df.get(uniq) ?? 0) + 1);

  const tfidfVectors = docs.map((doc) => {
    const vec = new Map<string, number>();
    if (!doc.length) return vec;
    const counts = new Map<string, number>();
    for (const tok of doc) counts.set(tok, (counts.get(tok) ?? 0) + 1);
    for (const [tok, cnt] of counts.entries()) {
      vec.set(tok, (cnt / doc.length) * (Math.log((n + 1) / ((df.get(tok) ?? 0) + 1)) + 1));
    }
    return vec;
  });

  const bigrams = docs.map((doc) => {
    if (doc.length < 2) return new Set(doc);
    const set = new Set<string>();
    for (let i = 0; i < doc.length - 1; i++) set.add(`${doc[i]}_${doc[i + 1]}`);
    return set;
  });

  const matrix: number[][] = Array.from({ length: n }, () => Array<number>(n).fill(0));
  const collisions: CollisionPair[] = [];

  for (let i = 0; i < n; i++) {
    matrix[i][i] = 1;
    for (let j = i + 1; j < n; j++) {
      let dot = 0;
      let normA = 0;
      let normB = 0;
      for (const [k, v] of tfidfVectors[i].entries()) {
        normA += v * v;
        dot += v * (tfidfVectors[j].get(k) ?? 0);
      }
      for (const v of tfidfVectors[j].values()) normB += v * v;
      const cosine = normA > 0 && normB > 0 ? dot / (Math.sqrt(normA) * Math.sqrt(normB)) : 0;

      let inter = 0;
      for (const b of bigrams[i]) if (bigrams[j].has(b)) inter++;
      const union = bigrams[i].size + bigrams[j].size - inter;
      const jaccard = union > 0 ? inter / union : 0;
      const blended = Number((0.7 * cosine + 0.3 * jaccard).toFixed(3));
      matrix[i][j] = blended;
      matrix[j][i] = blended;

      if (blended >= 0.4) {
        collisions.push({
          toolA: tools[i].name,
          toolB: tools[j].name,
          similarity: blended,
          tfidfCosine: Number(cosine.toFixed(3)),
          bigramJaccard: Number(jaccard.toFixed(3)),
          severity: blended >= 0.55 ? 'HIGH' : 'MODERATE',
        });
      }
    }
  }
  collisions.sort((a, b) => b.similarity - a.similarity);
  return { matrix, collisions };
}

function trimClausePrefix(clause: string): string {
  let out = clause.trim();
  for (const regex of VERBOSE_PREFIXES) {
    const next = out.replace(regex, '');
    if (next !== out && next.trim().length > 8) {
      out = next.trim();
      out = out.charAt(0).toUpperCase() + out.slice(1);
    }
  }
  return out;
}

function extractWeightedConcepts(text: string, anchors: Set<string>): Map<string, number> {
  const concepts = new Map<string, number>();
  for (const w of text.toLowerCase().match(/[a-z0-9_]+/g) ?? []) {
    if (FILLER_STOPWORDS.has(w) || w.length <= 2) continue;
    const stem = stemToken(w);
    if (stem.length > 2) {
      concepts.set(stem, anchors.has(w) || anchors.has(stem) || /\d/.test(w) ? 1.5 : BOILERPLATE_STEMS.has(stem) ? 0.02 : 1.0);
    }
  }
  return concepts;
}

export function compactSpecSubmodular(spec: AgentSpec): CompactionReport {
  const globalSeenBoilerplate = new Set<string>();
  let removedClausesCount = 0;

  const compactProse = (text: string, anchors: Set<string>, keepNormative: boolean): string => {
    const rawClauses = text.split(/(?<=[.!?])\s+/).map((c) => c.trim()).filter(Boolean);
    if (!rawClauses.length) return text;
    const trimmed = rawClauses.map(trimClausePrefix);
    const clauseConcepts = trimmed.map((c) => extractWeightedConcepts(c, anchors));
    const selected = new Set<number>();
    const covered = new Set<string>();

    trimmed.forEach((clause, idx) => {
      if (keepNormative && /\b(must|never|prohibited|forbidden|required|always|do\s+not)\b/i.test(clause)) {
        selected.add(idx);
        clauseConcepts[idx].forEach((_w, k) => covered.add(k));
      }
    });

    while (selected.size < trimmed.length) {
      let bestIdx = -1;
      let bestRatio = 0;
      for (let i = 0; i < trimmed.length; i++) {
        if (selected.has(i)) continue;
        const sig = Array.from(clauseConcepts[i].keys()).sort().join('|');
        if (sig.length > 0 && globalSeenBoilerplate.has(sig) && selected.size > 0) continue;
        let gain = 0;
        let domainGain = 0;
        for (const [concept, weight] of clauseConcepts[i].entries()) {
          if (!covered.has(concept)) {
            gain += weight;
            if (weight >= 1.0) domainGain += weight;
          }
        }
        const ratio = gain / Math.max(4, estimateTokens(trimmed[i]));
        if ((selected.size === 0 && gain > 0 && ratio > bestRatio) || (domainGain >= 1.0 && ratio >= 0.12 && ratio > bestRatio)) {
          bestRatio = ratio;
          bestIdx = i;
        }
      }
      if (bestIdx === -1) break;
      selected.add(bestIdx);
      for (const k of clauseConcepts[bestIdx].keys()) covered.add(k);
    }

    if (selected.size === 0) selected.add(0);
    for (let i = 0; i < trimmed.length; i++) {
      const sig = Array.from(clauseConcepts[i].keys()).sort().join('|');
      if (sig.length > 10) globalSeenBoilerplate.add(sig);
      if (!selected.has(i)) removedClausesCount++;
    }
    return trimmed.filter((_c, idx) => selected.has(idx)).join(' ');
  };

  const seenPromptLines = new Set<string>();
  const compactedLines: string[] = [];
  for (const line of spec.systemPrompt.split(/\r?\n/)) {
    const tr = line.trim();
    if (!tr) {
      if (compactedLines[compactedLines.length - 1] !== '') compactedLines.push('');
      continue;
    }
    if (tr.startsWith('#') || tr.startsWith('- ') || tr.startsWith('* ')) {
      if (seenPromptLines.has(tr.toLowerCase())) {
        removedClausesCount++;
        continue;
      }
      seenPromptLines.add(tr.toLowerCase());
      compactedLines.push(trimClausePrefix(tr));
    } else {
      const cLine = compactProse(tr, new Set(), true);
      if (cLine) compactedLines.push(cLine);
    }
  }

  const compactedTools: AgentTool[] = spec.tools.map((tool) => {
    const anchors = new Set(Object.keys(tool.inputSchema?.properties ?? {}).flatMap((k) => [k.toLowerCase(), stemToken(k)]));
    const newProps: AgentTool['inputSchema']['properties'] = {};
    for (const [key, prop] of Object.entries(tool.inputSchema?.properties ?? {})) {
      newProps[key] = { ...prop, ...(prop.description ? { description: compactProse(prop.description, new Set([key.toLowerCase()]), false) } : {}) };
    }
    return { ...tool, description: compactProse(tool.description, anchors, false), inputSchema: { ...tool.inputSchema, properties: newProps } };
  });

  const compactedSpec: AgentSpec = { ...spec, systemPrompt: compactedLines.join('\n').trim(), tools: compactedTools };
  const originalTokens = countSpecTokens(spec);
  const compactedTokens = countSpecTokens(compactedSpec);
  const tokensSaved = Math.max(0, originalTokens - compactedTokens);
  const tokenSavingsPct = originalTokens > 0 ? Number(((tokensSaved / originalTokens) * 100).toFixed(1)) : 0;

  const domainStems = (s: AgentSpec) => {
    const full = `${s.systemPrompt} ${s.tools.map((t) => `${t.name} ${t.description}`).join(' ')}`;
    return new Set(Array.from(extractWeightedConcepts(full, new Set()).entries()).filter(([, w]) => w >= 1.0).map(([k]) => k));
  };
  const origDom = domainStems(spec);
  const compDom = domainStems(compactedSpec);
  let retained = 0;
  for (const c of origDom) if (compDom.has(c)) retained++;

  return {
    compactedSpec,
    originalTokens,
    compactedTokens,
    tokensSaved,
    tokenSavingsPct,
    uniqueInfoRetentionPct: origDom.size > 0 ? Number(((retained / origDom.size) * 100).toFixed(1)) : 100,
    removedClausesCount,
  };
}

export function analyzeInfoTheory(spec: AgentSpec): InfoTheoryReport {
  const fullText = [
    spec.systemPrompt,
    ...spec.tools.map((t) => `${t.name} ${t.description} ${Object.entries(t.inputSchema?.properties ?? {}).map(([k, v]) => `${k} ${v.description ?? ''}`).join(' ')}`),
  ].join(' ');
  const lexTokens = fullText.toLowerCase().match(/[a-z0-9]+/g) ?? [];
  const counts = new Map<string, number>();
  for (const tok of lexTokens) counts.set(tok, (counts.get(tok) ?? 0) + 1);
  let entropy = 0;
  for (const cnt of counts.values()) {
    const p = cnt / lexTokens.length;
    entropy -= p * Math.log2(p);
  }

  const rawToolTokens = spec.tools.map((t) => ({
    toolName: t.name,
    tokenCount: estimateTokens(t.name) + estimateTokens(t.description) + Object.entries(t.inputSchema?.properties ?? {}).reduce((a, [k, v]) => a + estimateTokens(k) + estimateTokens(v.description ?? ''), 0),
  }));
  const mean = rawToolTokens.length ? rawToolTokens.reduce((a, x) => a + x.tokenCount, 0) / rawToolTokens.length : 0;
  const stdDev = Math.sqrt(rawToolTokens.length ? rawToolTokens.reduce((a, x) => a + (x.tokenCount - mean) ** 2, 0) / rawToolTokens.length : 0);
  const toolVerbosity: ToolVerbosityMetric[] = rawToolTokens.map((it) => ({
    toolName: it.toolName,
    tokenCount: it.tokenCount,
    zScore: stdDev > 0 ? Number(((it.tokenCount - mean) / stdDev).toFixed(2)) : 0,
  }));

  const { matrix, collisions } = computeCollisionMatrix(spec.tools);
  const compaction = compactSpecSubmodular(spec);

  return {
    shannonEntropyBits: Number(entropy.toFixed(3)),
    lexicalRedundancyRatio: lexTokens.length ? Number((1 - counts.size / lexTokens.length).toFixed(3)) : 0,
    estimatedTotalTokens: compaction.originalTokens,
    toolNames: spec.tools.map((t) => t.name),
    toolVerbosity,
    collisionMatrix: matrix,
    collisions,
    compaction,
  };
}
