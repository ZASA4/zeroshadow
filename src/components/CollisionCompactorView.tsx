import { useState } from 'react';
import { Minimize2, Scale, Sigma } from 'lucide-react';
import type { AgentSpec, ContradictionReport, InfoTheoryReport } from '../types/zeroshadow';

interface CollisionCompactorViewProps {
  infoTheory: InfoTheoryReport;
  contradictions: ContradictionReport;
  onApplyCompaction: (compactedSpec: AgentSpec) => void;
}

export function CollisionCompactorView({
  infoTheory,
  contradictions,
  onApplyCompaction,
}: CollisionCompactorViewProps) {
  const [hoveredPair, setHoveredPair] = useState<{ i: number; j: number } | null>(null);

  const cellStyle = (val: number, isDiag: boolean): string => {
    if (isDiag) return 'bg-[#141B24] text-[#8B98A9] border-[#1C2530]';
    if (val >= 0.55) return 'bg-[#F43F5E]/25 text-[#F43F5E] border-[#F43F5E]/60 font-bold';
    if (val >= 0.4) return 'bg-[#F59E0B]/20 text-[#F59E0B] border-[#F59E0B]/50 font-semibold';
    if (val >= 0.2) return 'bg-[#0E1319] text-[#E6EDF3] border-[#1C2530]';
    return 'bg-[#07090C] text-[#8B98A9] border-[#1C2530]';
  };

  const activePairInfo =
    hoveredPair && hoveredPair.i !== hoveredPair.j
      ? {
          toolA: infoTheory.toolNames[hoveredPair.i],
          toolB: infoTheory.toolNames[hoveredPair.j],
          score: infoTheory.collisionMatrix[hoveredPair.i]?.[hoveredPair.j] ?? 0,
        }
      : null;

  const comp = infoTheory.compaction;

  return (
    <div className="space-y-3.5">
      {/* Top Row: N x N Semantic Collision Heatmap + Entropy / Z-Score Telemetry */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-3">
        <div className="xl:col-span-7 p-3 bg-[#07090C] border border-[#1C2530] rounded-sm space-y-2.5 overflow-x-auto">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-[11px] font-bold uppercase tracking-wider text-[#8B98A9] zs-mono">
              N×N Pairwise Semantic Collision Matrix ({infoTheory.toolNames.length}×
              {infoTheory.toolNames.length})
            </h3>
            <span className="text-[10px] text-[#8B98A9] zs-mono">
              0.70·TF-IDF + 0.30·BigramJaccard (Alert ≥ 0.40)
            </span>
          </div>

          {infoTheory.toolNames.length === 0 ? (
            <p className="text-xs text-[#8B98A9] zs-mono">No tools in current spec.</p>
          ) : (
            <table className="w-full border-collapse text-[11px] zs-mono zs-tabular">
              <thead>
                <tr>
                  <th className="p-1.5 text-left text-[10px] text-[#8B98A9]">Tool</th>
                  {infoTheory.toolNames.map((name, idx) => (
                    <th key={name} className="p-1.5 text-center text-[10px] text-[#8B98A9]" title={name}>
                      T{idx + 1}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {infoTheory.collisionMatrix.map((row, i) => (
                  <tr key={infoTheory.toolNames[i]}>
                    <td
                      className="p-1.5 pr-2 text-[#E6EDF3] truncate max-w-[160px]"
                      title={infoTheory.toolNames[i]}
                    >
                      <span className="text-[#8B98A9] mr-1">T{i + 1}</span>
                      {infoTheory.toolNames[i]}
                    </td>
                    {row.map((val, j) => (
                      <td
                        key={`${i}-${j}`}
                        onMouseEnter={() => setHoveredPair({ i, j })}
                        className={`p-1.5 text-center border transition-colors cursor-default ${cellStyle(
                          val,
                          i === j
                        )}`}
                      >
                        {val.toFixed(2)}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          )}

          <div className="text-[11px] text-[#8B98A9] zs-mono pt-1">
            {activePairInfo ? (
              <span>
                Inspecting <strong className="text-[#E6EDF3]">{activePairInfo.toolA}</strong> ↔{' '}
                <strong className="text-[#E6EDF3]">{activePairInfo.toolB}</strong>: similarity ={' '}
                <strong
                  className={
                    activePairInfo.score >= 0.55
                      ? 'text-[#F43F5E]'
                      : activePairInfo.score >= 0.4
                        ? 'text-[#F59E0B]'
                        : 'text-[#10B981]'
                  }
                >
                  {activePairInfo.score.toFixed(3)}
                </strong>
              </span>
            ) : infoTheory.collisions.length > 0 ? (
              <span className="text-[#F59E0B]">
                {infoTheory.collisions.length} colliding tool pair(s) prone to LLM routing
                confusion (peak: {infoTheory.collisions[0].similarity.toFixed(3)}).
              </span>
            ) : (
              <span className="text-[#10B981]">
                Orthogonal tool subspace verified (all off-diagonal similarities &lt; 0.40).
              </span>
            )}
          </div>
        </div>

        <div className="xl:col-span-5 p-3 bg-[#07090C] border border-[#1C2530] rounded-sm space-y-3">
          <div className="flex items-center gap-1.5 text-[11px] font-bold uppercase tracking-wider text-[#8B98A9] zs-mono">
            <Sigma className="w-3.5 h-3.5 text-[#06B6D4]" />
            <span>Information Theory &amp; Verbosity Z-Scores</span>
          </div>

          <div className="grid grid-cols-3 gap-2">
            <div className="p-2 bg-[#0E1319] border border-[#1C2530] rounded-sm">
              <div className="text-[10px] text-[#8B98A9] zs-mono">Shannon H(X)</div>
              <div className="text-sm font-bold text-[#06B6D4] zs-mono zs-tabular">
                {infoTheory.shannonEntropyBits}b
              </div>
            </div>
            <div className="p-2 bg-[#0E1319] border border-[#1C2530] rounded-sm">
              <div className="text-[10px] text-[#8B98A9] zs-mono">Redundancy</div>
              <div className="text-sm font-bold text-[#E6EDF3] zs-mono zs-tabular">
                {(infoTheory.lexicalRedundancyRatio * 100).toFixed(1)}%
              </div>
            </div>
            <div className="p-2 bg-[#0E1319] border border-[#1C2530] rounded-sm">
              <div className="text-[10px] text-[#8B98A9] zs-mono">Est. Tokens</div>
              <div className="text-sm font-bold text-[#E6EDF3] zs-mono zs-tabular">
                {infoTheory.estimatedTotalTokens}
              </div>
            </div>
          </div>

          <div className="space-y-1.5 max-h-[165px] overflow-y-auto pr-1">
            {infoTheory.toolVerbosity.map((tv) => (
              <div
                key={tv.toolName}
                className="flex items-center justify-between gap-2 text-[11px] py-1 border-b border-[#1C2530]/60 zs-mono"
              >
                <span className="truncate text-[#E6EDF3] max-w-[165px]">{tv.toolName}</span>
                <div className="flex items-center gap-2 shrink-0 zs-tabular">
                  <span className="text-[#8B98A9]">{tv.tokenCount} tok</span>
                  <span
                    className={`px-1.5 py-0.5 text-[10px] rounded-sm border ${
                      Math.abs(tv.zScore) >= 1.2
                        ? 'text-[#F59E0B] border-[#F59E0B]/40 bg-[#F59E0B]/10'
                        : 'text-[#8B98A9] border-[#1C2530] bg-[#0E1319]'
                    }`}
                  >
                    Z={tv.zScore >= 0 ? `+${tv.zScore.toFixed(2)}` : tv.zScore.toFixed(2)}
                  </span>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Submodular Context Compactor */}
      <div className="p-3 bg-[#07090C] border border-[#1C2530] rounded-sm flex flex-wrap items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-xs font-bold text-[#06B6D4] zs-mono">
            <Minimize2 className="w-3.5 h-3.5" />
            <span>GREEDY SUBMODULAR CONTEXT COMPACTOR</span>
          </div>
          <p className="text-xs text-[#E6EDF3] zs-mono zs-tabular">
            Original: <strong>{comp.originalTokens}</strong> tok → Compacted:{' '}
            <strong className="text-[#10B981]">{comp.compactedTokens}</strong> tok (Saves{' '}
            <strong className="text-[#F59E0B]">{comp.tokenSavingsPct}%</strong> /{' '}
            {comp.removedClausesCount} redundant clauses · Retains{' '}
            <strong className="text-[#10B981]">{comp.uniqueInfoRetentionPct}%</strong> unique domain
            stems)
          </p>
        </div>
        <button
          type="button"
          disabled={comp.tokensSaved === 0}
          onClick={() => onApplyCompaction(comp.compactedSpec)}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold bg-[#06B6D4]/20 hover:bg-[#06B6D4]/30 disabled:opacity-40 text-[#06B6D4] border border-[#06B6D4]/50 rounded-sm transition-colors cursor-pointer zs-mono"
        >
          <Minimize2 className="w-3.5 h-3.5" />
          <span>Apply Compactor (-{comp.tokensSaved} tok)</span>
        </button>
      </div>

      {/* Deontic Rule Contradiction & Policy Deadlock Proof Cards */}
      <div className="p-3 bg-[#07090C] border border-[#1C2530] rounded-sm space-y-2.5">
        <div className="flex items-center justify-between">
          <h3 className="text-[11px] font-bold uppercase tracking-wider text-[#8B98A9] inline-flex items-center gap-1.5 zs-mono">
            <Scale className="w-3.5 h-3.5 text-[#F59E0B]" />
            Deontic Policy Deadlocks ({contradictions.deadlocks.length} conflicts /{' '}
            {contradictions.rulesParsed.length} normative directives)
          </h3>
        </div>

        {contradictions.deadlocks.length === 0 ? (
          <p className="text-xs text-[#10B981] zs-mono">
            Zero OBLIGATORY ↔ FORBIDDEN policy deadlocks detected in System Prompt.
          </p>
        ) : (
          <div className="grid grid-cols-1 gap-2.5">
            {contradictions.deadlocks.map((dl) => (
              <div
                key={dl.id}
                className="p-2.5 bg-[#0E1319] border border-[#F59E0B]/40 rounded-sm space-y-1.5 text-xs zs-mono"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-[#F59E0B] font-bold">
                    DEADLOCK // Line {dl.obligatoryRule.lineNumber} vs Line{' '}
                    {dl.forbiddenRule.lineNumber} (Overlap: {(dl.overlapScore * 100).toFixed(0)}%)
                  </span>
                  <span className="text-[10px] text-[#8B98A9]">
                    shared=[{dl.sharedConcepts.join(', ')}]
                  </span>
                </div>
                <div className="text-[11px] text-[#10B981]">
                  + [OBLIGATORY L{dl.obligatoryRule.lineNumber}]: {dl.obligatoryRule.rawText}
                </div>
                <div className="text-[11px] text-[#F43F5E]">
                  - [FORBIDDEN L{dl.forbiddenRule.lineNumber}]: {dl.forbiddenRule.rawText}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
