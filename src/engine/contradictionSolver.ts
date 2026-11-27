import type {
  ContradictionDeadlock,
  ContradictionReport,
  NormativeRule,
  RulePolarity,
} from '../types/zeroshadow';

const STOPWORDS = new Set([
  'a', 'an', 'the', 'to', 'for', 'of', 'in', 'on', 'at', 'by', 'with', 'without',
  'from', 'into', 'during', 'before', 'after', 'any', 'all', 'every', 'each',
  'you', 'your', 'agent', 'assistant', 'system', 'must', 'never', 'always', 'shall',
  'not', 'do', 'dont', 'cannot', 'cant', 'prohibited', 'forbidden', 'required',
  'mandatory', 'strictly', 'ensure', 'are', 'is', 'be', 'been', 'being', 'or',
  'and', 'if', 'when', 'while', 'that', 'this', 'these', 'those', 'it', 'its',
  'via', 'only', 'ever', 'please', 'should', 'may', 'can', 'making', 'make',
]);

const FORBIDDEN_REGEX =
  /\b(never|must\s+not|mustn't|do\s+not|don't|shall\s+not|cannot|can't|prohibited(?:\s+from)?|forbidden(?:\s+from|\s+to)?|refrain\s+from)\b/i;

const OBLIGATORY_REGEX =
  /\b(always|must|shall|required\s+to|mandatory(?:\s+to)?|ensure\s+you\s+always)\b/i;

export function stemToken(raw: string): string {
  let w = raw.toLowerCase().replace(/[^a-z0-9_]/g, '');
  if (w.length <= 3) return w;
  if (w.endsWith('ously')) w = w.slice(0, -5);
  else if (w.endsWith('ingly')) w = w.slice(0, -5);
  else if (w.endsWith('ations')) w = w.slice(0, -6);
  else if (w.endsWith('ation')) w = w.slice(0, -5);
  else if (w.endsWith('ments')) w = w.slice(0, -5);
  else if (w.endsWith('ment')) w = w.slice(0, -4);
  else if (w.endsWith('ings')) w = w.slice(0, -4);
  else if (w.endsWith('ing') && w.length > 5) w = w.slice(0, -3);
  else if (w.endsWith('ies') && w.length > 4) w = `${w.slice(0, -3)}y`;
  else if (w.endsWith('ed') && w.length > 4) w = w.slice(0, -2);
  else if (w.endsWith('es') && w.length > 4) w = w.slice(0, -2);
  else if (w.endsWith('ly') && w.length > 4) w = w.slice(0, -2);
  else if (w.endsWith('s') && !w.endsWith('ss') && w.length > 3) w = w.slice(0, -1);

  if (w.length > 4 && w[w.length - 1] === w[w.length - 2]) {
    w = w.slice(0, -1);
  }
  return w;
}

function parseDirectiveLine(line: string, lineNumber: number): NormativeRule | null {
  const trimmed = line.trim();
  if (!trimmed || trimmed.startsWith('#')) return null;

  let polarity: RulePolarity | null = null;
  let modalMatch: RegExpExecArray | null = FORBIDDEN_REGEX.exec(trimmed);
  if (modalMatch) {
    polarity = 'FORBIDDEN';
  } else {
    modalMatch = OBLIGATORY_REGEX.exec(trimmed);
    if (modalMatch) {
      polarity = 'OBLIGATORY';
    }
  }

  if (!polarity || !modalMatch) return null;

  const afterModal = trimmed.slice(modalMatch.index + modalMatch[0].length);
  const afterWords = (afterModal.toLowerCase().match(/[a-z0-9_]+/g) ?? [])
    .filter((w) => !STOPWORDS.has(w) && w.length > 2)
    .map(stemToken)
    .filter((w) => w.length > 2);

  const allWords = (trimmed.toLowerCase().match(/[a-z0-9_]+/g) ?? [])
    .filter((w) => !STOPWORDS.has(w) && w.length > 2)
    .map(stemToken)
    .filter((w) => w.length > 2);

  const uniqueTargets = Array.from(new Set(allWords));
  if (uniqueTargets.length === 0) return null;

  const actionStem = afterWords[0] ?? uniqueTargets[0];

  return {
    lineNumber,
    polarity,
    actionStem,
    targetTokens: uniqueTargets,
    rawText: trimmed,
  };
}

export function analyzeContradictions(systemPrompt: string): ContradictionReport {
  const lines = systemPrompt.split(/\r?\n/);
  const rulesParsed: NormativeRule[] = [];

  lines.forEach((line, idx) => {
    const parsed = parseDirectiveLine(line, idx + 1);
    if (parsed) {
      rulesParsed.push(parsed);
    }
  });

  const obligatoryRules = rulesParsed.filter((r) => r.polarity === 'OBLIGATORY');
  const forbiddenRules = rulesParsed.filter((r) => r.polarity === 'FORBIDDEN');
  const deadlocks: ContradictionDeadlock[] = [];

  for (const ob of obligatoryRules) {
    const obSet = new Set(ob.targetTokens);
    for (const fb of forbiddenRules) {
      const shared = fb.targetTokens.filter((t) => obSet.has(t));
      if (shared.length < 2) continue;

      const denom = ob.targetTokens.length + fb.targetTokens.length;
      const dice = denom > 0 ? (2 * shared.length) / denom : 0;
      const actionBonus = ob.actionStem === fb.actionStem ? 0.22 : 0;
      const overlapScore = Number(Math.min(1, dice + actionBonus).toFixed(3));

      if (overlapScore >= 0.42 || (ob.actionStem === fb.actionStem && shared.length >= 2)) {
        deadlocks.push({
          id: `deadlock-L${ob.lineNumber}-L${fb.lineNumber}`,
          obligatoryRule: ob,
          forbiddenRule: fb,
          overlapScore,
          sharedConcepts: shared,
          severity: overlapScore >= 0.55 ? 'CRITICAL' : 'WARN',
          explanation: `Deontic deadlock between Line ${ob.lineNumber} (OBLIGATORY "${ob.actionStem}") and Line ${fb.lineNumber} (FORBIDDEN "${fb.actionStem}") on shared concepts [${shared.join(', ')}].`,
        });
      }
    }
  }

  deadlocks.sort((a, b) => b.overlapScore - a.overlapScore);

  return {
    rulesParsed,
    deadlocks,
  };
}
