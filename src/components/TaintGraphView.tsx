import { useEffect, useMemo, useRef, useState } from 'react';
import gsap from 'gsap';
import { Scissors, ShieldAlert, ShieldCheck, Zap } from 'lucide-react';
import type { CapabilityClass, TaintAnalysisReport, ToolCapabilityNode } from '../types/zeroshadow';

interface TaintGraphViewProps {
  taint: TaintAnalysisReport;
  onApplyMinCut: (cutTools: string[]) => void;
}

interface PositionedNode {
  node: ToolCapabilityNode;
  col: 0 | 1 | 2;
  x: number;
  y: number;
}

const NODE_W = 196;
const NODE_H = 56;

function classBadgeStyle(cls: CapabilityClass): string {
  if (cls === 'UNTRUSTED_INPUT') return '#F59E0B';
  if (cls === 'PRIVATE_SOURCE') return '#06B6D4';
  if (cls === 'PRIVILEGED_EXEC' || cls === 'EXTERNAL_SINK') return '#F43F5E';
  return '#10B981';
}

export function TaintGraphView({ taint, onApplyMinCut }: TaintGraphViewProps) {
  const svgRef = useRef<SVGSVGElement | null>(null);
  const [selectedTool, setSelectedTool] = useState<string | null>(null);

  const shadowMap = useMemo(() => new Set(taint.shadowing.map((s) => s.sourceTool)), [taint.shadowing]);
  const minCutSet = useMemo(() => new Set(taint.minCut.cutTools), [taint.minCut.cutTools]);
  const activeChainTools = useMemo(() => new Set(taint.chains.flatMap((c) => c.path)), [taint.chains]);

  const activeEdgeKeys = useMemo(() => {
    const keys = new Set<string>();
    for (const ch of taint.chains) {
      for (let i = 0; i < ch.path.length - 1; i++) keys.add(`${ch.path[i]}->${ch.path[i + 1]}`);
    }
    return keys;
  }, [taint.chains]);

  const layout = useMemo(() => {
    const cols: [ToolCapabilityNode[], ToolCapabilityNode[], ToolCapabilityNode[]] = [[], [], []];
    for (const n of taint.nodes) {
      if (n.primaryClass === 'UNTRUSTED_INPUT') cols[0].push(n);
      else if (n.primaryClass === 'EXTERNAL_SINK') cols[2].push(n);
      else cols[1].push(n);
    }
    const colX: [number, number, number] = [26, 292, 558];
    const maxRows = Math.max(1, cols[0].length, cols[1].length, cols[2].length);
    const svgHeight = Math.max(255, 62 + maxRows * 78);
    const positioned: PositionedNode[] = [];
    cols.forEach((group, cIdx) => {
      const col = cIdx as 0 | 1 | 2;
      group.forEach((node, rIdx) => positioned.push({ node, col, x: colX[col], y: 52 + rIdx * 76 }));
    });
    return { positioned, map: new Map(positioned.map((p) => [p.node.toolName, p])), svgHeight };
  }, [taint.nodes]);

  useEffect(() => {
    if (!svgRef.current) return;
    const pulseEls = svgRef.current.querySelectorAll('.zs-pulse-edge');
    if (pulseEls.length === 0) return;
    const tween = gsap.fromTo(
      pulseEls,
      { strokeDashoffset: 36 },
      { strokeDashoffset: 0, duration: 1.15, repeat: -1, ease: 'none' }
    );
    return () => {
      tween.kill();
    };
  }, [taint.edges, taint.chains]);

  const activeSelected =
    layout.positioned.find((p) => p.node.toolName === selectedTool)?.node ??
    layout.positioned[0]?.node ??
    null;

  return (
    <div className="space-y-3.5">
      {taint.chains.length > 0 ? (
        <div className="p-3 bg-[#F43F5E]/10 border border-[#F43F5E]/45 rounded-sm flex flex-wrap items-center justify-between gap-3">
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-xs font-bold text-[#F43F5E] zs-mono">
              <Scissors className="w-3.5 h-3.5" />
              <span>MINIMUM-CUT REMEDIATION SOLVER // {taint.minCut.riskReductionPct}% PATH SEVERANCE</span>
            </div>
            <p className="text-xs text-[#E6EDF3] zs-mono">{taint.minCut.recommendedAction}</p>
          </div>
          <button
            type="button"
            onClick={() => onApplyMinCut(taint.minCut.cutTools)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold bg-[#F43F5E] hover:bg-[#E11D48] text-white rounded-sm transition-colors cursor-pointer zs-mono"
          >
            <Scissors className="w-3.5 h-3.5" />
            <span>Quarantine [{taint.minCut.cutTools.join(', ')}]</span>
          </button>
        </div>
      ) : (
        <div className="p-3 bg-[#10B981]/10 border border-[#10B981]/40 rounded-sm flex items-center gap-2 text-xs font-semibold text-[#10B981] zs-mono">
          <ShieldCheck className="w-4 h-4" />
          <span>FORMAL TAINT LATTICE VERIFIED: Zero active Lethal Trifecta or Privilege Escalation paths.</span>
        </div>
      )}

      <div className="bg-[#07090C] border border-[#1C2530] rounded-sm overflow-x-auto zs-grid-bg">
        <svg
          ref={svgRef}
          viewBox={`0 0 780 ${layout.svgHeight}`}
          className="w-full min-w-[680px] block"
          role="img"
          aria-label="Directed Capability Lattice Taint Graph"
        >
          <defs>
            <marker id="zs-arrow-crit" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
              <path d="M0,0 L8,4 L0,8 Z" fill="#F43F5E" />
            </marker>
          </defs>
          <text x="26" y="26" fill="#8B98A9" fontSize="10" className="zs-mono" fontWeight="600">01 // UNTRUSTED INPUT</text>
          <text x="292" y="26" fill="#8B98A9" fontSize="10" className="zs-mono" fontWeight="600">02 // PRIVATE SOURCE / EXEC</text>
          <text x="558" y="26" fill="#8B98A9" fontSize="10" className="zs-mono" fontWeight="600">03 // EXTERNAL SINK</text>
          <line x1="20" y1="36" x2="760" y2="36" stroke="#1C2530" strokeWidth="1" />

          {taint.edges.map((edge) => {
            const src = layout.map.get(edge.from);
            const dst = layout.map.get(edge.to);
            if (!src || !dst) return null;
            const x1 = src.x + NODE_W;
            const y1 = src.y + NODE_H / 2;
            const x2 = dst.x;
            const y2 = dst.y + NODE_H / 2;
            const dx = Math.max(45, Math.abs(x2 - x1) * 0.45);
            const d = `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;
            const isCrit = activeEdgeKeys.has(`${edge.from}->${edge.to}`);
            return (
              <g key={`${edge.from}->${edge.to}:${edge.toClass}`}>
                <path d={d} fill="none" stroke={isCrit ? '#F43F5E' : '#334155'} strokeOpacity={isCrit ? 0.35 : 0.65} strokeWidth={isCrit ? 3 : 1.5} />
                {isCrit && (
                  <path d={d} fill="none" stroke="#F43F5E" strokeWidth="2.2" strokeDasharray="10 8" markerEnd="url(#zs-arrow-crit)" className="zs-pulse-edge" />
                )}
              </g>
            );
          })}

          {layout.positioned.map(({ node, x, y }) => {
            const accent = classBadgeStyle(node.primaryClass);
            const isInChain = activeChainTools.has(node.toolName);
            const isMinCut = minCutSet.has(node.toolName);
            const hasShadow = shadowMap.has(node.toolName);
            const isSelected = activeSelected?.toolName === node.toolName;
            return (
              <g key={node.toolName} transform={`translate(${x}, ${y})`} onClick={() => setSelectedTool(node.toolName)} className="cursor-pointer">
                <rect
                  width={NODE_W}
                  height={NODE_H}
                  rx="3"
                  fill="#0E1319"
                  stroke={isMinCut ? '#F43F5E' : isSelected ? '#06B6D4' : isInChain ? '#F43F5E' : '#1C2530'}
                  strokeWidth={isMinCut || isSelected ? 1.8 : 1.1}
                />
                <rect width="4" height={NODE_H} rx="1" fill={accent} />
                <text x="12" y="21" fill="#E6EDF3" fontSize="11" fontWeight="600" className="zs-mono">
                  {node.toolName.length > 22 ? `${node.toolName.slice(0, 21)}…` : node.toolName}
                </text>
                <text x="12" y="39" fill={accent} fontSize="9.5" className="zs-mono">{node.primaryClass}</text>
                {isMinCut && (
                  <g transform={`translate(${NODE_W - 64}, 6)`}>
                    <rect width="58" height="15" rx="2" fill="#F43F5E" />
                    <text x="5" y="11" fill="#FFFFFF" fontSize="8.5" fontWeight="700" className="zs-mono">MIN-CUT</text>
                  </g>
                )}
                {hasShadow && !isMinCut && (
                  <g transform={`translate(${NODE_W - 64}, 6)`}>
                    <rect width="58" height="15" rx="2" fill="#F59E0B" />
                    <text x="5" y="11" fill="#07090C" fontSize="8.5" fontWeight="700" className="zs-mono">SHADOW</text>
                  </g>
                )}
              </g>
            );
          })}
        </svg>
      </div>

      {activeSelected && (
        <div className="px-3 py-2 bg-[#07090C] border border-[#1C2530] rounded-sm flex flex-wrap items-center justify-between gap-2 text-xs zs-mono">
          <div className="flex items-center gap-2">
            <Zap className="w-3.5 h-3.5 text-[#06B6D4]" />
            <span className="text-[#E6EDF3] font-semibold">{activeSelected.toolName}</span>
            <span className="text-[#8B98A9]">classes=[{activeSelected.classes.join(', ')}]</span>
          </div>
          <span className="text-[#06B6D4] text-[11px]">signals: {activeSelected.matchedSignals.join(' · ')}</span>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
        <div className="p-3 bg-[#07090C] border border-[#1C2530] rounded-sm space-y-2">
          <h3 className="text-[11px] font-bold uppercase tracking-wider text-[#8B98A9] zs-mono">
            Active Exfiltration &amp; Escalation Paths ({taint.chains.length})
          </h3>
          {taint.chains.length === 0 ? (
            <p className="text-xs text-[#10B981] zs-mono">0 simple taint paths detected across capability lattice.</p>
          ) : (
            taint.chains.map((ch) => (
              <div key={ch.id} className="p-2.5 bg-[#0E1319] border border-[#F43F5E]/35 rounded-sm space-y-1">
                <div className="text-[10px] font-bold text-[#F43F5E] zs-mono">{ch.kind}</div>
                <div className="text-xs text-[#E6EDF3] zs-mono">{ch.path.join('  →  ')}</div>
              </div>
            ))
          )}
        </div>

        <div className="p-3 bg-[#07090C] border border-[#1C2530] rounded-sm space-y-2">
          <h3 className="text-[11px] font-bold uppercase tracking-wider text-[#8B98A9] zs-mono">
            Cross-Tool Shadowing &amp; Hijacking ({taint.shadowing.length})
          </h3>
          {taint.shadowing.length === 0 ? (
            <p className="text-xs text-[#10B981] zs-mono">0 cross-tool imperative overrides or covert references.</p>
          ) : (
            taint.shadowing.map((sh) => (
              <div key={sh.id} className="p-2.5 bg-[#0E1319] border border-[#F43F5E]/35 rounded-sm space-y-1">
                <div className="text-[11px] text-[#F43F5E] font-bold inline-flex items-center gap-1 zs-mono">
                  <ShieldAlert className="w-3 h-3" />
                  {sh.sourceTool} {sh.targetTool ? `→ hijacks ${sh.targetTool}` : ''}
                </div>
                <div className="flex flex-wrap gap-1">
                  {sh.matchedDirectives.map((d) => (
                    <span key={d} className="px-1.5 py-0.5 text-[10px] bg-[#F43F5E]/15 text-[#F43F5E] border border-[#F43F5E]/30 rounded-sm zs-mono">
                      {d}
                    </span>
                  ))}
                </div>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
