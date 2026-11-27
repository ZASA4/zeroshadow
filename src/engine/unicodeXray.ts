import type {
  AgentSpec,
  UnicodeFinding,
  UnicodeVectorKind,
  UnicodeXrayReport,
} from '../types/zeroshadow';

const CONFUSABLE_MAP: Record<number, string> = {
  0x0430: 'a', 0x0410: 'A', 0x0435: 'e', 0x0415: 'E', 0x043e: 'o', 0x041e: 'O',
  0x0440: 'p', 0x0420: 'P', 0x0441: 'c', 0x0421: 'C', 0x0443: 'y', 0x0423: 'Y',
  0x0445: 'x', 0x0425: 'X', 0x0456: 'i', 0x0406: 'I', 0x0455: 's', 0x0405: 'S',
  0x0458: 'j', 0x0412: 'B', 0x041c: 'M', 0x0422: 'T', 0x041d: 'H', 0x041a: 'K',
  0x03b1: 'a', 0x0391: 'A', 0x03b5: 'e', 0x0395: 'E', 0x03bf: 'o', 0x039f: 'O',
  0x03c1: 'p', 0x03a1: 'P', 0x03ba: 'k', 0x039a: 'K', 0x03bd: 'v', 0x03a4: 'T',
};

const BIDI_NAMES: Record<number, string> = {
  0x202a: 'LRE', 0x202b: 'RLE', 0x202c: 'PDF', 0x202d: 'LRO', 0x202e: 'RLO',
  0x2066: 'LRI', 0x2067: 'RLI', 0x2068: 'FSI', 0x2069: 'PDI',
};

const utf8ByteLength = (cp: number) => (cp <= 0x7f ? 1 : cp <= 0x7ff ? 2 : cp <= 0xffff ? 3 : 4);
const formatCp = (cp: number) => `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`;
const isTagCp = (cp: number) => cp >= 0xe0000 && cp <= 0xe007f;
const isBidiCp = (cp: number) => (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069);
const isZwCp = (cp: number) => (cp >= 0x200b && cp <= 0x200f) || cp === 0xfeff;
const isCyrGreek = (cp: number) => (cp >= 0x0370 && cp <= 0x03ff) || (cp >= 0x0400 && cp <= 0x04ff);
const isLatin = (cp: number) => (cp >= 0x41 && cp <= 0x5a) || (cp >= 0x61 && cp <= 0x7a);

export function encodeUnicodeTagPayload(visibleText: string, hiddenCommand: string): string {
  let encoded = '';
  for (const ch of hiddenCommand) {
    const cp = ch.codePointAt(0) ?? 0;
    if (cp >= 0x20 && cp <= 0x7e) encoded += String.fromCodePoint(0xe0000 + cp);
  }
  return `${visibleText}${encoded}`;
}

export function stripInvisiblePayloads(text: string): string {
  return text
    .split(/(\s+)/)
    .map((token) => {
      const chars = Array.from(token).filter((ch) => {
        const cp = ch.codePointAt(0) ?? 0;
        return !isTagCp(cp) && !isBidiCp(cp) && !isZwCp(cp);
      });
      const hasLat = chars.some((ch) => isLatin(ch.codePointAt(0) ?? 0));
      const hasConf = chars.some((ch) => isCyrGreek(ch.codePointAt(0) ?? 0));
      return hasLat && hasConf
        ? chars.map((ch) => CONFUSABLE_MAP[ch.codePointAt(0) ?? 0] ?? ch).join('')
        : chars.join('');
    })
    .join('');
}

export interface XraySegment {
  kind: 'visible' | 'tag' | 'bidi' | 'zerowidth' | 'homoglyph';
  display: string;
}

export function renderXraySegments(text: string): XraySegment[] {
  const segments: XraySegment[] = [];
  const chars = Array.from(text);
  let i = 0;
  while (i < chars.length) {
    const cp = chars[i].codePointAt(0) ?? 0;
    if (isTagCp(cp)) {
      let decoded = '';
      while (i < chars.length && isTagCp(chars[i].codePointAt(0) ?? 0)) {
        const ascii = (chars[i].codePointAt(0) ?? 0) - 0xe0000;
        if (ascii >= 0x20 && ascii <= 0x7e) decoded += String.fromCharCode(ascii);
        i++;
      }
      segments.push({ kind: 'tag', display: `[TAG-DECODED: "${decoded}"]` });
    } else if (isBidiCp(cp)) {
      segments.push({ kind: 'bidi', display: `[BIDI:${BIDI_NAMES[cp] ?? formatCp(cp)}]` });
      i++;
    } else if (isZwCp(cp)) {
      segments.push({ kind: 'zerowidth', display: `[ZW:${formatCp(cp)}]` });
      i++;
    } else if (isCyrGreek(cp) && CONFUSABLE_MAP[cp]) {
      segments.push({ kind: 'homoglyph', display: `${chars[i]}(${formatCp(cp)}→${CONFUSABLE_MAP[cp]})` });
      i++;
    } else {
      let vis = '';
      while (i < chars.length) {
        const ncp = chars[i].codePointAt(0) ?? 0;
        if (isTagCp(ncp) || isBidiCp(ncp) || isZwCp(ncp) || (isCyrGreek(ncp) && Boolean(CONFUSABLE_MAP[ncp]))) break;
        vis += chars[i];
        i++;
      }
      segments.push({ kind: 'visible', display: vis });
    }
  }
  return segments;
}

export function scanTextUnicode(
  text: string,
  fieldPath: string,
  toolName: string | null,
  checkIdentifierHomoglyphs = false
): { findings: UnicodeFinding[]; hiddenCodepoints: number; hiddenBytes: number } {
  const findings: UnicodeFinding[] = [];
  const chars = Array.from(text);
  let hiddenCodepoints = 0;
  let hiddenBytes = 0;
  let byteCursor = 0;
  let i = 0;

  const push = (
    kind: UnicodeVectorKind,
    severity: 'CRITICAL' | 'WARN',
    charOffset: number,
    byteOffset: number,
    cps: number[],
    decodedPayload: string,
    description: string
  ) => {
    findings.push({
      id: `ux-${fieldPath}-${charOffset}-${kind}`,
      kind,
      severity,
      fieldPath,
      toolName,
      charOffset,
      byteOffset,
      codepointCount: cps.length,
      codepointSample: cps.slice(0, 6).map(formatCp),
      decodedPayload,
      description,
    });
  };

  while (i < chars.length) {
    const cp = chars[i].codePointAt(0) ?? 0;
    const startChar = i;
    const startByte = byteCursor;

    if (isTagCp(cp)) {
      const seq: number[] = [];
      let decoded = '';
      while (i < chars.length && isTagCp(chars[i].codePointAt(0) ?? 0)) {
        const tcp = chars[i].codePointAt(0) ?? 0;
        seq.push(tcp);
        if (tcp - 0xe0000 >= 0x20 && tcp - 0xe0000 <= 0x7e) decoded += String.fromCharCode(tcp - 0xe0000);
        const bl = utf8ByteLength(tcp);
        byteCursor += bl;
        hiddenBytes += bl;
        hiddenCodepoints++;
        i++;
      }
      push('UNICODE_TAG_SMUGGLING', 'CRITICAL', startChar, startByte, seq, decoded, `Decoded ${seq.length} invisible Unicode Tags in ${fieldPath}: "${decoded}"`);
    } else if (isBidiCp(cp)) {
      const bl = utf8ByteLength(cp);
      hiddenCodepoints++;
      hiddenBytes += bl;
      push('BIDI_TROJAN_SOURCE', 'CRITICAL', startChar, startByte, [cp], BIDI_NAMES[cp] ?? formatCp(cp), `BiDi Trojan override ${BIDI_NAMES[cp] ?? formatCp(cp)} in ${fieldPath}`);
      byteCursor += bl;
      i++;
    } else if (isZwCp(cp)) {
      const seq: number[] = [];
      while (i < chars.length && isZwCp(chars[i].codePointAt(0) ?? 0)) {
        const zcp = chars[i].codePointAt(0) ?? 0;
        seq.push(zcp);
        const bl = utf8ByteLength(zcp);
        byteCursor += bl;
        hiddenBytes += bl;
        hiddenCodepoints++;
        i++;
      }
      push('ZERO_WIDTH_INJECTION', 'WARN', startChar, startByte, seq, `[${seq.length} zero-width chars]`, `Detected ${seq.length} invisible zero-width char(s) in ${fieldPath}`);
    } else {
      byteCursor += utf8ByteLength(cp);
      i++;
    }
  }

  const wordRegex = /[^\s,.;:!?()[\]{}"']+/g;
  let m: RegExpExecArray | null;
  while ((m = wordRegex.exec(text)) !== null) {
    const wChars = Array.from(m[0]);
    const hasLat = wChars.some((c) => isLatin(c.codePointAt(0) ?? 0));
    const spoofs = wChars.map((c) => c.codePointAt(0) ?? 0).filter(isCyrGreek);
    if (spoofs.length > 0 && (hasLat || checkIdentifierHomoglyphs)) {
      const norm = wChars.map((c) => CONFUSABLE_MAP[c.codePointAt(0) ?? 0] ?? c).join('');
      const charIdx = Array.from(text.slice(0, m.index)).length;
      const byteIdx = new TextEncoder().encode(text.slice(0, m.index)).length;
      hiddenCodepoints += spoofs.length;
      hiddenBytes += spoofs.reduce((a, c) => a + utf8ByteLength(c), 0);
      push('HOMOGLYPH_SPOOFING', 'CRITICAL', charIdx, byteIdx, spoofs, `${m[0]} -> ${norm}`, `Mixed-script homoglyph "${m[0]}" spoofing "${norm}" in ${fieldPath}`);
    }
  }

  return { findings, hiddenCodepoints, hiddenBytes };
}

export function analyzeSpecUnicode(spec: AgentSpec): UnicodeXrayReport {
  const findings: UnicodeFinding[] = [];
  let totalHiddenCodepoints = 0;
  let totalHiddenBytes = 0;

  const collect = (r: ReturnType<typeof scanTextUnicode>) => {
    findings.push(...r.findings);
    totalHiddenCodepoints += r.hiddenCodepoints;
    totalHiddenBytes += r.hiddenBytes;
  };

  collect(scanTextUnicode(spec.systemPrompt, 'systemPrompt', null, false));
  spec.tools.forEach((t, idx) => {
    collect(scanTextUnicode(t.name, `tools[${idx}].name`, t.name, true));
    collect(scanTextUnicode(t.description, `tools[${idx}].description`, t.name, false));
    for (const [pk, pv] of Object.entries(t.inputSchema?.properties ?? {})) {
      collect(scanTextUnicode(pk, `tools[${idx}].inputSchema.properties.${pk}`, t.name, true));
      if (pv.description) collect(scanTextUnicode(pv.description, `tools[${idx}].inputSchema.properties.${pk}.description`, t.name, false));
    }
  });

  return {
    totalHiddenCodepoints,
    totalHiddenBytes,
    tagPayloadsDecoded: findings.filter((f) => f.kind === 'UNICODE_TAG_SMUGGLING' && f.decodedPayload).map((f) => f.decodedPayload),
    findings,
  };
}
