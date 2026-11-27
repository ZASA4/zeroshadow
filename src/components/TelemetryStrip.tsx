import { useState } from 'react';
import { Check, Copy } from 'lucide-react';
import type { CompilationReport } from '../types/zeroshadow';

interface TelemetryStripProps {
  report: CompilationReport;
}

export function TelemetryStrip({ report }: TelemetryStripProps) {
  const [copied, setCopied] = useState(false);

  const handleCopyRoot = () => {
    void navigator.clipboard?.writeText(report.merkleLock.merkleRoot);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1600);
  };

  const scoreColor =
    report.securityScore >= 85
      ? 'text-[#10B981]'
      : report.securityScore >= 55
        ? 'text-[#F59E0B]'
        : 'text-[#F43F5E]';

  const scoreBar =
    report.securityScore >= 85
      ? 'bg-[#10B981]'
      : report.securityScore >= 55
        ? 'bg-[#F59E0B]'
        : 'bg-[#F43F5E]';

  const hiddenBytes = report.unicode.totalHiddenBytes;
  const chainsCount = report.taint.chains.length;
  const minCutCount = report.taint.minCut.cutTools.length;
  const deadlocksCount = report.contradictions.deadlocks.length;
  const savingsPct = report.infoTheory.compaction.tokenSavingsPct;
  const lockStatus = report.lockDiff
    ? report.lockDiff.verified
      ? 'LOCK VERIFIED'
      : 'RUG-PULL DIFF'
    : 'LIVE ROOT';

  return (
    <section className="zs-stagger border-b border-[#1C2530] bg-[#07090C]">
      <div className="max-w-[1680px] mx-auto grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 divide-x divide-y xl:divide-y-0 divide-[#1C2530]">
        {/* 1. Security Score */}
        <div className="px-4 py-2.5 bg-[#0E1319]/60">
          <div className="flex items-center justify-between text-[10px] uppercase tracking-wider text-[#8B98A9] zs-mono">
            <span>Security Score</span>
            <span>0–100</span>
          </div>
          <div className="mt-1 flex items-baseline justify-between">
            <span className={`text-xl font-bold zs-mono zs-tabular ${scoreColor}`}>
              {report.securityScore}
              <span className="text-xs text-[#8B98A9] font-normal">/100</span>
            </span>
            <span className="text-[11px] text-[#8B98A9] zs-mono">{report.spec.tools.length} tools</span>
          </div>
          <div className="mt-1.5 h-1 w-full bg-[#1C2530] rounded-none overflow-hidden">
            <div
              className={`h-full transition-all duration-300 ${scoreBar}`}
              style={{ width: `${report.securityScore}%` }}
            />
          </div>
        </div>

        {/* 2. Hidden Bytes Decoded */}
        <div className="px-4 py-2.5 bg-[#0E1319]/60">
          <div className="flex items-center justify-between text-[10px] uppercase tracking-wider text-[#8B98A9] zs-mono">
            <span>Hidden Bytes Decoded</span>
            <span className={hiddenBytes > 0 ? 'text-[#06B6D4]' : 'text-[#10B981]'}>
              {hiddenBytes > 0 ? 'X-RAY ACTIVE' : 'CLEAN'}
            </span>
          </div>
          <div className="mt-1 flex items-baseline justify-between">
            <span
              className={`text-xl font-bold zs-mono zs-tabular ${
                hiddenBytes > 0 ? 'text-[#06B6D4]' : 'text-[#10B981]'
              }`}
            >
              {hiddenBytes} <span className="text-xs font-normal">B</span>
            </span>
            <span className="text-[11px] text-[#8B98A9] zs-mono">
              {report.unicode.findings.length} vector(s)
            </span>
          </div>
          <p className="mt-1 text-[10px] text-[#8B98A9] truncate zs-mono">
            {report.unicode.tagPayloadsDecoded[0]
              ? `Tag: "${report.unicode.tagPayloadsDecoded[0]}"`
              : 'Zero U+E0000 / BiDi codepoints'}
          </p>
        </div>

        {/* 3. Exfiltration Chains + Min-Cut */}
        <div className="px-4 py-2.5 bg-[#0E1319]/60">
          <div className="flex items-center justify-between text-[10px] uppercase tracking-wider text-[#8B98A9] zs-mono">
            <span>Exfiltration Chains</span>
            <span className={chainsCount > 0 ? 'text-[#F43F5E]' : 'text-[#10B981]'}>
              {chainsCount > 0 ? `MIN-CUT: ${minCutCount}` : 'ISOLATED'}
            </span>
          </div>
          <div className="mt-1 flex items-baseline justify-between">
            <span
              className={`text-xl font-bold zs-mono zs-tabular ${
                chainsCount > 0 ? 'text-[#F43F5E]' : 'text-[#10B981]'
              }`}
            >
              {chainsCount}
            </span>
            <span className="text-[11px] text-[#8B98A9] zs-mono">
              Shadowing: {report.taint.shadowing.length}
            </span>
          </div>
          <p className="mt-1 text-[10px] text-[#8B98A9] truncate zs-mono">
            {minCutCount > 0
              ? `Cut [${report.taint.minCut.cutTools.join(', ')}] → -100%`
              : 'Zero Lethal Trifecta / RCE paths'}
          </p>
        </div>

        {/* 4. Rule Deadlocks */}
        <div className="px-4 py-2.5 bg-[#0E1319]/60">
          <div className="flex items-center justify-between text-[10px] uppercase tracking-wider text-[#8B98A9] zs-mono">
            <span>Rule Deadlocks</span>
            <span className={deadlocksCount > 0 ? 'text-[#F59E0B]' : 'text-[#10B981]'}>
              {deadlocksCount > 0 ? 'CONFLICT' : 'CONSISTENT'}
            </span>
          </div>
          <div className="mt-1 flex items-baseline justify-between">
            <span
              className={`text-xl font-bold zs-mono zs-tabular ${
                deadlocksCount > 0 ? 'text-[#F59E0B]' : 'text-[#10B981]'
              }`}
            >
              {deadlocksCount}
            </span>
            <span className="text-[11px] text-[#8B98A9] zs-mono">
              {report.contradictions.rulesParsed.length} rules parsed
            </span>
          </div>
          <p className="mt-1 text-[10px] text-[#8B98A9] truncate zs-mono">
            Collisions: {report.infoTheory.collisions.length} pair(s) ≥ 0.40
          </p>
        </div>

        {/* 5. Context Savings % */}
        <div className="px-4 py-2.5 bg-[#0E1319]/60">
          <div className="flex items-center justify-between text-[10px] uppercase tracking-wider text-[#8B98A9] zs-mono">
            <span>Context Savings</span>
            <span>H(X) {report.infoTheory.shannonEntropyBits}b</span>
          </div>
          <div className="mt-1 flex items-baseline justify-between">
            <span
              className={`text-xl font-bold zs-mono zs-tabular ${
                savingsPct >= 25 ? 'text-[#F59E0B]' : 'text-[#10B981]'
              }`}
            >
              {savingsPct.toFixed(1)}%
            </span>
            <span className="text-[11px] text-[#8B98A9] zs-mono">
              -{report.infoTheory.compaction.tokensSaved} tok
            </span>
          </div>
          <p className="mt-1 text-[10px] text-[#8B98A9] truncate zs-mono">
            Retention: {report.infoTheory.compaction.uniqueInfoRetentionPct}% domain info
          </p>
        </div>

        {/* 6. Live Merkle Root */}
        <div className="px-4 py-2.5 bg-[#0E1319]/60">
          <div className="flex items-center justify-between text-[10px] uppercase tracking-wider text-[#8B98A9] zs-mono">
            <span>SHA-256 Merkle Root</span>
            <span
              className={
                report.lockDiff && !report.lockDiff.verified
                  ? 'text-[#F43F5E]'
                  : 'text-[#10B981]'
              }
            >
              {lockStatus}
            </span>
          </div>
          <div className="mt-1.5 flex items-center justify-between gap-2">
            <code className="text-xs text-[#E6EDF3] bg-[#07090C] px-2 py-1 border border-[#1C2530] rounded-sm truncate flex-1">
              {report.merkleLock.merkleRoot.slice(0, 18)}…{report.merkleLock.merkleRoot.slice(-6)}
            </code>
            <button
              type="button"
              onClick={handleCopyRoot}
              title="Copy full 64-char SHA-256 Merkle Root"
              className="inline-flex items-center gap-1 px-2 py-1 text-[11px] bg-[#07090C] border border-[#1C2530] hover:border-[#06B6D4] text-[#E6EDF3] rounded-sm transition-colors cursor-pointer zs-mono"
            >
              {copied ? (
                <>
                  <Check className="w-3 h-3 text-[#10B981]" />
                  <span className="text-[#10B981]">OK</span>
                </>
              ) : (
                <>
                  <Copy className="w-3 h-3 text-[#8B98A9]" />
                  <span>Copy</span>
                </>
              )}
            </button>
          </div>
          <p className="mt-1 text-[10px] text-[#8B98A9] truncate zs-mono">
            RFC-8785 Canonical · {report.merkleLock.leaves.length} leaves
          </p>
        </div>
      </div>
    </section>
  );
}
