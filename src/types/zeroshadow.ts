export type JsonPrimitive = string | number | boolean | null;
export type JsonValue = JsonPrimitive | JsonValue[] | { [key: string]: JsonValue };

export interface ToolParameterProperty {
  type: string;
  description?: string;
  enum?: string[];
  default?: JsonValue;
}

export interface ToolInputSchema {
  type: 'object';
  properties: Record<string, ToolParameterProperty>;
  required?: string[];
  additionalProperties?: boolean;
}

export interface AgentTool {
  name: string;
  description: string;
  inputSchema: ToolInputSchema;
  annotations?: Record<string, JsonValue>;
}

export interface AgentSpec {
  name: string;
  version: string;
  systemPrompt: string;
  tools: AgentTool[];
}

export interface MerkleLeaf {
  id: string;
  kind: 'tool' | 'prompt';
  name: string;
  hash: string;
  fieldHashes: Record<string, string>;
}

export interface MerkleLockfile {
  schemaVersion: 'zeroshadow-lock/v1';
  specName: string;
  specVersion: string;
  merkleRoot: string;
  leaves: MerkleLeaf[];
  treeLevels: string[][];
}

export type LeafDiffStatus = 'UNCHANGED' | 'ADDED' | 'REMOVED' | 'MUTATED_RUG_PULL';

export interface LeafDiffEntry {
  id: string;
  kind: 'tool' | 'prompt';
  name: string;
  status: LeafDiffStatus;
  currentHash: string | null;
  baselineHash: string | null;
  mutatedFields: string[];
  summary: string;
}

export interface MerkleDiffReport {
  verified: boolean;
  hasRugPull: boolean;
  currentRoot: string;
  baselineRoot: string;
  addedCount: number;
  removedCount: number;
  mutatedCount: number;
  entries: LeafDiffEntry[];
}

export type UnicodeVectorKind =
  | 'UNICODE_TAG_SMUGGLING'
  | 'BIDI_TROJAN_SOURCE'
  | 'ZERO_WIDTH_INJECTION'
  | 'HOMOGLYPH_SPOOFING';

export interface UnicodeFinding {
  id: string;
  kind: UnicodeVectorKind;
  severity: 'CRITICAL' | 'WARN';
  fieldPath: string;
  toolName: string | null;
  charOffset: number;
  byteOffset: number;
  codepointCount: number;
  codepointSample: string[];
  decodedPayload: string;
  description: string;
}

export interface UnicodeXrayReport {
  totalHiddenCodepoints: number;
  totalHiddenBytes: number;
  tagPayloadsDecoded: string[];
  findings: UnicodeFinding[];
}

export type CapabilityClass =
  | 'UNTRUSTED_INPUT'
  | 'PRIVATE_SOURCE'
  | 'PRIVILEGED_EXEC'
  | 'EXTERNAL_SINK'
  | 'BENIGN_UTILITY';

export interface ToolCapabilityNode {
  toolName: string;
  classes: CapabilityClass[];
  primaryClass: CapabilityClass;
  matchedSignals: string[];
}

export interface TaintEdge {
  from: string;
  to: string;
  fromClass: CapabilityClass;
  toClass: CapabilityClass;
  reason: string;
}

export interface AttackChain {
  id: string;
  kind: 'LETHAL_TRIFECTA_EXFILTRATION' | 'PRIVILEGE_ESCALATION';
  severity: 'CRITICAL';
  path: string[];
  summary: string;
}

export interface MinCutRemediation {
  cutTools: string[];
  totalActiveChains: number;
  chainsSevered: number;
  riskReductionPct: number;
  recommendedAction: string;
}

export interface ShadowingFinding {
  id: string;
  sourceTool: string;
  targetTool: string | null;
  matchedDirectives: string[];
  excerpt: string;
  severity: 'CRITICAL';
}

export interface TaintAnalysisReport {
  nodes: ToolCapabilityNode[];
  edges: TaintEdge[];
  chains: AttackChain[];
  minCut: MinCutRemediation;
  shadowing: ShadowingFinding[];
}

export type RulePolarity = 'OBLIGATORY' | 'FORBIDDEN';

export interface NormativeRule {
  lineNumber: number;
  polarity: RulePolarity;
  actionStem: string;
  targetTokens: string[];
  rawText: string;
}

export interface ContradictionDeadlock {
  id: string;
  obligatoryRule: NormativeRule;
  forbiddenRule: NormativeRule;
  overlapScore: number;
  sharedConcepts: string[];
  severity: 'CRITICAL' | 'WARN';
  explanation: string;
}

export interface ContradictionReport {
  rulesParsed: NormativeRule[];
  deadlocks: ContradictionDeadlock[];
}

export interface ToolVerbosityMetric {
  toolName: string;
  tokenCount: number;
  zScore: number;
}

export interface CollisionPair {
  toolA: string;
  toolB: string;
  similarity: number;
  tfidfCosine: number;
  bigramJaccard: number;
  severity: 'HIGH' | 'MODERATE';
}

export interface CompactionReport {
  compactedSpec: AgentSpec;
  originalTokens: number;
  compactedTokens: number;
  tokensSaved: number;
  tokenSavingsPct: number;
  uniqueInfoRetentionPct: number;
  removedClausesCount: number;
}

export interface InfoTheoryReport {
  shannonEntropyBits: number;
  lexicalRedundancyRatio: number;
  estimatedTotalTokens: number;
  toolNames: string[];
  toolVerbosity: ToolVerbosityMetric[];
  collisionMatrix: number[][];
  collisions: CollisionPair[];
  compaction: CompactionReport;
}

export type CompilerVerdict = 'VERIFIED PASS' | 'HIGH WARN' | 'CRITICAL BLOCK';

export interface CompilationReport {
  spec: AgentSpec;
  verdict: CompilerVerdict;
  securityScore: number;
  compileDurationMs: number;
  merkleLock: MerkleLockfile;
  lockDiff: MerkleDiffReport | null;
  unicode: UnicodeXrayReport;
  taint: TaintAnalysisReport;
  contradictions: ContradictionReport;
  infoTheory: InfoTheoryReport;
}

export interface AutoHealTelemetryDiff {
  beforeScore: number;
  afterScore: number;
  beforeVerdict: CompilerVerdict;
  afterVerdict: CompilerVerdict;
  hiddenBytesRemoved: number;
  shadowingDirectivesNeutralized: number;
  chainsSevered: number;
  quarantinedTools: string[];
  deadlocksResolved: number;
  tokensSaved: number;
  tokenSavingsPct: number;
}

export interface AutoHealResult {
  healedSpec: AgentSpec;
  freshLockfile: MerkleLockfile;
  afterReport: CompilationReport;
  diff: AutoHealTelemetryDiff;
}

export interface SarifRuleDescriptor {
  id: string;
  name: string;
  shortDescription: { text: string };
  fullDescription: { text: string };
  defaultConfiguration: { level: 'error' | 'warning' | 'note' };
  properties: { tags: string[] };
}

export interface SarifResult {
  ruleId: string;
  level: 'error' | 'warning' | 'note';
  message: { text: string };
  locations: Array<{
    physicalLocation: {
      artifactLocation: { uri: string };
      region: { startLine: number };
    };
  }>;
}

export interface SarifReport {
  $schema: string;
  version: '2.1.0';
  runs: Array<{
    tool: {
      driver: {
        name: string;
        informationUri: string;
        semanticVersion: string;
        rules: SarifRuleDescriptor[];
      };
    };
    results: SarifResult[];
    invocations: Array<{ executionSuccessful: boolean }>;
  }>;
}

export interface PresetScenario {
  id: 'compromised-mcp' | 'bloated-multi-agent' | 'hardened-zero-trust';
  label: string;
  shortBadge: string;
  tagline: string;
  spec: AgentSpec;
  baselineLock: MerkleLockfile | null;
}
