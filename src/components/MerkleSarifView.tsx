import { useMemo, useState } from 'react';
import { Check, Copy, Download, GitCompare, KeyRound, ShieldAlert, ShieldCheck } from 'lucide-react';
import { toSarifReport } from '../engine/remediation';
import type { CompilationReport, MerkleLockfile } from '../types/zeroshadow';

interface MerkleSarifViewProps {
  report: CompilationReport;
  onPinBaselineLock: (lock: MerkleLockfile) => void;
  onSimulateRugPull: () => void;
  onExportSarif: () => void;
}

export function MerkleSarifView({
  report,
  onPinBaselineLock,
  onSimulateRugPull,
  onExportSarif,
}: MerkleSarifViewProps) {
  const [copiedSarif, setCopiedSarif] = useState(false);

  const sarifJson = useMemo(
    () => JSON.stringify(toSarifReport(report, `${report.spec.name}.json`), null, 2),
    [report]
  );

  const handleCopySarif = () => {
    void navigator.clipboard?.writeText(sarifJson);
    setCopiedSarif(true);
    window.setTimeout(() => setCopiedSarif(false), 1600);
  };

  const lock = report.merkleLock;
  const diff = report.lockDiff;

  return (
    <div className="space-y-3.5">
      {/* Binary Merkle Root & Baseline Controls */}
      <div className="p-3 bg-[#07090C] border border-[#1C2530] rounded-sm space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-xs font-bold text-[#E6EDF3] zs-mono">
            <KeyRound className="w-3.5 h-3.5 text-[#06B6D4]" />
            <span>RFC-8785 CANONICAL BINARY MERKLE TREE ({lock.schemaVersion})</span>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              onClick={() => onPinBaselineLock(lock)}
              className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] bg-[#10B981]/15 hover:bg-[#10B981]/25 text-[#10B981] border border-[#10B981]/40 rounded-sm cursor-pointer zs-mono"
            >
              <ShieldCheck className="w-3 h-3" />
              <span>Pin Current Spec as Baseline</span>
            </button>
            <button
              type="button"
              onClick={onSimulateRugPull}
              className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] bg-[#F43F5E]/15 hover:bg-[#F43F5E]/25 text-[#F43F5E] border border-[#F43F5E]/40 rounded-sm cursor-pointer zs-mono"
            >
              <ShieldAlert className="w-3 h-3" />
              <span>Simulate Rug-Pull</span>
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-2 text-xs zs-mono">
          <div className="p-2 bg-[#0E1319] border border-[#1C2530] rounded-sm">
            <div className="text-[10px] text-[#8B98A9]">CURRENT MERKLE ROOT (SHA-256)</div>
            <div className="mt-0.5 text-[#06B6D4] break-all font-semibold">{lock.merkleRoot}</div>
          </div>
          <div className="p-2 bg-[#0E1319] border border-[#1C2530] rounded-sm">
            <div className="text-[10px] text-[#8B98A9]">BASELINE LOCKFILE MERKLE ROOT</div>
            <div
              className={`mt-0.5 break-all font-semibold ${
                !diff
                  ? 'text-[#8B98A9]'
                  : diff.verified
                    ? 'text-[#10B981]'
                    : 'text-[#F43F5E]'
              }`}
            >
              {diff ? diff.baselineRoot : 'No baseline lock pinned — click "Pin Current Spec"'}
            </div>
          </div>
        </div>

        {/* Tree Levels Compact Readout */}
        <div className="p-2 bg-[#0E1319] border border-[#1C2530] rounded-sm space-y-1 text-[11px] zs-mono">
          <div className="text-[10px] text-[#8B98A9]">
            MERKLE TREE TOPOLOGY ({lock.treeLevels.length} levels)
          </div>
          {lock.treeLevels.map((lvl, idx) => (
            <div key={idx} className="flex flex-wrap items-center gap-1.5">
              <span className="text-[#8B98A9] w-20 shrink-0">
                {idx === 0
                  ? 'L0 Leaves:'
                  : idx === lock.treeLevels.length - 1
                    ? `L${idx} Root:`
                    : `L${idx} Nodes:`}
              </span>
              {lvl.map((h, hIdx) => (
                <span
                  key={`${idx}-${hIdx}`}
                  className="px-1.5 py-0.5 bg-[#07090C] border border-[#1C2530] rounded-sm text-[#E6EDF3]"
                >
                  {h.slice(0, 10)}…
                </span>
              ))}
            </div>
          ))}
        </div>
      </div>

      {/* Rug-Pull Diff Verifier Table */}
      <div className="bg-[#07090C] border border-[#1C2530] rounded-sm overflow-x-auto">
        <div className="px-3 py-2 border-b border-[#1C2530] bg-[#0B0F14] flex items-center justify-between text-[11px] zs-mono">
          <span className="inline-flex items-center gap-1.5 font-bold uppercase tracking-wider text-[#8B98A9]">
            <GitCompare className="w-3.5 h-3.5 text-[#06B6D4]" />
            Per-Leaf Cryptographic Diff Verifier
          </span>
          {diff && (
            <span
              className={`font-bold ${diff.verified ? 'text-[#10B981]' : 'text-[#F43F5E]'}`}
            >
              {diff.verified
                ? '100% LEAF INTEGRITY VERIFIED'
                : `TAMPER ALERT: ${diff.mutatedCount} MUTATED · ${diff.addedCount} ADDED · ${diff.removedCount} REMOVED`}
            </span>
          )}
        </div>

        <table className="w-full text-left border-collapse text-xs zs-mono">
          <thead>
            <tr className="border-b border-[#1C2530] text-[10px] text-[#8B98A9] uppercase">
              <th className="py-2 px-3">Leaf ID</th>
              <th className="py-2 px-3">Status</th>
              <th className="py-2 px-3">Current SHA-256</th>
              <th className="py-2 px-3">Diagnostic Summary</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#1C2530]">
            {diff
              ? diff.entries.map((entry) => {
                  const isTampered = entry.status !== 'UNCHANGED';
                  return (
                    <tr
                      key={entry.id}
                      className={isTampered ? 'bg-[#F43F5E]/10' : 'hover:bg-[#0E1319]'}
                    >
                      <td className="py-2 px-3 text-[#E6EDF3] font-medium">{entry.id}</td>
                      <td className="py-2 px-3">
                        <span
                          className={`px-1.5 py-0.5 text-[10px] font-bold rounded-sm border ${
                            isTampered
                              ? 'bg-[#F43F5E]/20 text-[#F43F5E] border-[#F43F5E]/50'
                              : 'bg-[#10B981]/15 text-[#10B981] border-[#10B981]/40'
                          }`}
                        >
                          {entry.status}
                        </span>
                      </td>
                      <td className="py-2 px-3 text-[#8B98A9]">
                        {entry.currentHash ? `${entry.currentHash.slice(0, 16)}…` : '—'}
                      </td>
                      <td
                        className={`py-2 px-3 ${
                          isTampered ? 'text-[#F43F5E] font-semibold' : 'text-[#8B98A9]'
                        }`}
                      >
                        {entry.summary}
                      </td>
                    </tr>
                  );
                })
              : lock.leaves.map((leaf) => (
                  <tr key={leaf.id} className="hover:bg-[#0E1319]">
                    <td className="py-2 px-3 text-[#E6EDF3]">{leaf.id}</td>
                    <td className="py-2 px-3 text-[#06B6D4]">COMPUTED</td>
                    <td className="py-2 px-3 text-[#8B98A9]">{leaf.hash.slice(0, 16)}…</td>
                    <td className="py-2 px-3 text-[#8B98A9]">
                      Fields hashed: [{Object.keys(leaf.fieldHashes).join(', ')}]
                    </td>
                  </tr>
                ))}
          </tbody>
        </table>
      </div>

      {/* Live OASIS SARIF 2.1.0 Preview */}
      <div className="bg-[#07090C] border border-[#1C2530] rounded-sm overflow-hidden">
        <div className="px-3 py-2 border-b border-[#1C2530] bg-[#0B0F14] flex flex-wrap items-center justify-between gap-2 text-[11px] zs-mono">
          <span className="font-bold uppercase tracking-wider text-[#8B98A9]">
            OASIS SARIF 2.1.0 Code Scanning Log Preview
          </span>
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={handleCopySarif}
              className="inline-flex items-center gap-1 px-2 py-1 text-[10px] bg-[#0E1319] hover:bg-[#151E28] text-[#E6EDF3] border border-[#1C2530] rounded-sm cursor-pointer"
            >
              {copiedSarif ? (
                <>
                  <Check className="w-3 h-3 text-[#10B981]" />
                  <span className="text-[#10B981]">Copied</span>
                </>
              ) : (
                <>
                  <Copy className="w-3 h-3 text-[#8B98A9]" />
                  <span>Copy SARIF</span>
                </>
              )}
            </button>
            <button
              type="button"
              onClick={onExportSarif}
              className="inline-flex items-center gap-1 px-2 py-1 text-[10px] bg-[#06B6D4]/20 hover:bg-[#06B6D4]/30 text-[#06B6D4] border border-[#06B6D4]/50 rounded-sm cursor-pointer"
            >
              <Download className="w-3 h-3" />
              <span>Download .sarif</span>
            </button>
          </div>
        </div>
        <pre className="p-3 text-[11px] leading-relaxed text-[#E6EDF3] max-h-[215px] overflow-auto zs-mono">
          {sarifJson}
        </pre>
      </div>
    </div>
  );
}
