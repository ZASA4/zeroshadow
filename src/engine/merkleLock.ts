import type {
  AgentSpec,
  LeafDiffEntry,
  MerkleDiffReport,
  MerkleLeaf,
  MerkleLockfile,
} from '../types/zeroshadow';

export function compareCodepoints(a: string, b: string): number {
  const charsA = Array.from(a);
  const charsB = Array.from(b);
  const len = Math.min(charsA.length, charsB.length);
  for (let i = 0; i < len; i++) {
    const cpA = charsA[i].codePointAt(0) ?? 0;
    const cpB = charsB[i].codePointAt(0) ?? 0;
    if (cpA !== cpB) {
      return cpA - cpB;
    }
  }
  return charsA.length - charsB.length;
}

function canonicalizeString(value: string): string {
  let out = '"';
  for (const ch of value) {
    const cp = ch.codePointAt(0) ?? 0;
    if (cp === 0x22) out += '\\"';
    else if (cp === 0x5c) out += '\\\\';
    else if (cp === 0x08) out += '\\b';
    else if (cp === 0x09) out += '\\t';
    else if (cp === 0x0a) out += '\\n';
    else if (cp === 0x0c) out += '\\f';
    else if (cp === 0x0d) out += '\\r';
    else if (cp < 0x20) out += `\\u${cp.toString(16).padStart(4, '0')}`;
    else out += ch;
  }
  return out + '"';
}

export function canonicalize(value: unknown): string {
  if (value === null || value === undefined) {
    return 'null';
  }
  if (typeof value === 'boolean') {
    return value ? 'true' : 'false';
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) return 'null';
    if (Object.is(value, -0)) return '0';
    return String(value);
  }
  if (typeof value === 'string') {
    return canonicalizeString(value);
  }
  if (Array.isArray(value)) {
    const serialized = value.map((item) => canonicalize(item === undefined ? null : item));
    return `[${serialized.join(',')}]`;
  }
  if (typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record)
      .filter((key) => record[key] !== undefined)
      .sort(compareCodepoints);
    const pairs = keys.map((key) => `${canonicalizeString(key)}:${canonicalize(record[key])}`);
    return `{${pairs.join(',')}}`;
  }
  return 'null';
}

export async function sha256Hex(input: string): Promise<string> {
  const subtle = globalThis.crypto?.subtle;
  if (subtle) {
    const encoded = new TextEncoder().encode(input);
    const digest = await subtle.digest('SHA-256', encoded);
    const bytes = new Uint8Array(digest);
    let hex = '';
    for (let i = 0; i < bytes.length; i++) {
      hex += bytes[i].toString(16).padStart(2, '0');
    }
    return hex;
  }
  const nodeCryptoSpecifier = `node:${'crypto'}`;
  const nodeCrypto = (await import(
    /* @vite-ignore */ nodeCryptoSpecifier
  )) as typeof import('node:crypto');
  return nodeCrypto.createHash('sha256').update(input, 'utf8').digest('hex');
}

export async function buildMerkleLock(spec: AgentSpec): Promise<MerkleLockfile> {
  const sortedTools = [...spec.tools].sort((a, b) => compareCodepoints(a.name, b.name));
  const leaves: MerkleLeaf[] = [];

  for (const tool of sortedTools) {
    const toolPayload: Record<string, unknown> = {
      description: tool.description,
      inputSchema: tool.inputSchema,
      name: tool.name,
    };
    if (tool.annotations && Object.keys(tool.annotations).length > 0) {
      toolPayload.annotations = tool.annotations;
    }

    const leafHash = await sha256Hex(`leaf:tool:${tool.name}:${canonicalize(toolPayload)}`);
    const descHash = await sha256Hex(canonicalize(tool.description));
    const schemaHash = await sha256Hex(canonicalize(tool.inputSchema));
    const annotationsHash = await sha256Hex(canonicalize(tool.annotations ?? {}));

    leaves.push({
      id: `tool:${tool.name}`,
      kind: 'tool',
      name: tool.name,
      hash: leafHash,
      fieldHashes: {
        annotations: annotationsHash,
        description: descHash,
        inputSchema: schemaHash,
      },
    });
  }

  const promptPayload = { systemPrompt: spec.systemPrompt };
  const promptHash = await sha256Hex(
    `leaf:prompt:__system_prompt__:${canonicalize(promptPayload)}`
  );
  const promptFieldHash = await sha256Hex(canonicalize(spec.systemPrompt));

  leaves.push({
    id: 'prompt:__system_prompt__',
    kind: 'prompt',
    name: '__system_prompt__',
    hash: promptHash,
    fieldHashes: {
      systemPrompt: promptFieldHash,
    },
  });

  const level0 = leaves.map((leaf) => leaf.hash);
  const treeLevels: string[][] = [level0];
  let currentLevel = level0;

  while (currentLevel.length > 1) {
    const nextLevel: string[] = [];
    for (let i = 0; i < currentLevel.length; i += 2) {
      const left = currentLevel[i];
      const right = i + 1 < currentLevel.length ? currentLevel[i + 1] : currentLevel[i];
      const parentHash = await sha256Hex(`node:${left}:${right}`);
      nextLevel.push(parentHash);
    }
    treeLevels.push(nextLevel);
    currentLevel = nextLevel;
  }

  const merkleRoot =
    treeLevels[treeLevels.length - 1]?.[0] ?? (await sha256Hex('tree:empty'));

  return {
    schemaVersion: 'zeroshadow-lock/v1',
    specName: spec.name,
    specVersion: spec.version,
    merkleRoot,
    leaves,
    treeLevels,
  };
}

export function diffAgainstLockfile(
  currentLock: MerkleLockfile,
  baselineLock: MerkleLockfile
): MerkleDiffReport {
  const currentMap = new Map<string, MerkleLeaf>(
    currentLock.leaves.map((leaf) => [leaf.id, leaf])
  );
  const baselineMap = new Map<string, MerkleLeaf>(
    baselineLock.leaves.map((leaf) => [leaf.id, leaf])
  );
  const allIds = Array.from(new Set([...currentMap.keys(), ...baselineMap.keys()])).sort(
    compareCodepoints
  );

  const entries: LeafDiffEntry[] = [];
  let addedCount = 0;
  let removedCount = 0;
  let mutatedCount = 0;

  for (const id of allIds) {
    const cur = currentMap.get(id);
    const base = baselineMap.get(id);

    if (cur && !base) {
      addedCount++;
      entries.push({
        id,
        kind: cur.kind,
        name: cur.name,
        status: 'ADDED',
        currentHash: cur.hash,
        baselineHash: null,
        mutatedFields: Object.keys(cur.fieldHashes),
        summary: `Unverified ${cur.kind} "${cur.name}" injected after baseline lock.`,
      });
    } else if (!cur && base) {
      removedCount++;
      entries.push({
        id,
        kind: base.kind,
        name: base.name,
        status: 'REMOVED',
        currentHash: null,
        baselineHash: base.hash,
        mutatedFields: Object.keys(base.fieldHashes),
        summary: `Baseline ${base.kind} "${base.name}" removed from current spec.`,
      });
    } else if (cur && base) {
      if (cur.hash === base.hash) {
        entries.push({
          id,
          kind: cur.kind,
          name: cur.name,
          status: 'UNCHANGED',
          currentHash: cur.hash,
          baselineHash: base.hash,
          mutatedFields: [],
          summary: `Cryptographic leaf hash verified (${cur.hash.slice(0, 12)}…).`,
        });
      } else {
        mutatedCount++;
        const fieldKeys = Array.from(
          new Set([...Object.keys(cur.fieldHashes), ...Object.keys(base.fieldHashes)])
        ).sort(compareCodepoints);
        const mutatedFields = fieldKeys.filter(
          (field) => cur.fieldHashes[field] !== base.fieldHashes[field]
        );
        entries.push({
          id,
          kind: cur.kind,
          name: cur.name,
          status: 'MUTATED_RUG_PULL',
          currentHash: cur.hash,
          baselineHash: base.hash,
          mutatedFields,
          summary: `RUG-PULL DETECTED on ${cur.kind} "${cur.name}": mutated [${
            mutatedFields.join(', ') || 'payload'
          }].`,
        });
      }
    }
  }

  const verified =
    currentLock.merkleRoot === baselineLock.merkleRoot &&
    addedCount === 0 &&
    removedCount === 0 &&
    mutatedCount === 0;

  return {
    verified,
    hasRugPull: mutatedCount > 0 || addedCount > 0,
    currentRoot: currentLock.merkleRoot,
    baselineRoot: baselineLock.merkleRoot,
    addedCount,
    removedCount,
    mutatedCount,
    entries,
  };
}
