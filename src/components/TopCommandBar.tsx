import { useEffect, useRef } from 'react';
import { Tooltip } from '@ark-ui/react/tooltip';
import gsap from 'gsap';
import {
  Download,
  FileCode2,
  Lock,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  TriangleAlert,
} from 'lucide-react';
import type { CompilerVerdict, PresetScenario } from '../types/zeroshadow';

interface TopCommandBarProps {
  presets: PresetScenario[];
  activePresetId: string;
  verdict: CompilerVerdict;
  compileDurationMs: number;
  onSelectPreset: (preset: PresetScenario) => void;
  onAutoHeal: () => void;
  onSimulateRugPull: () => void;
  onExportSarif: () => void;
  onExportMerkleLock: () => void;
}

function ActionButtonWithTooltip(props: {
  label: string;
  tooltip: string;
  onClick: () => void;
  variant: 'heal' | 'danger' | 'neutral';
  icon: React.ReactNode;
}) {
  const styles =
    props.variant === 'heal'
      ? 'bg-[#10B981]/15 text-[#10B981] border-[#10B981]/45 hover:bg-[#10B981]/25'
      : props.variant === 'danger'
        ? 'bg-[#F43F5E]/12 text-[#F43F5E] border-[#F43F5E]/40 hover:bg-[#F43F5E]/22'
        : 'bg-[#0E1319] text-[#E6EDF3] border-[#1C2530] hover:border-[#2E3D4F] hover:bg-[#131A22]';

  return (
    <Tooltip.Root openDelay={180} closeDelay={60}>
      <Tooltip.Trigger asChild>
        <button
          type="button"
          onClick={props.onClick}
          className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium border rounded-sm transition-colors cursor-pointer zs-mono ${styles}`}
        >
          {props.icon}
          <span>{props.label}</span>
        </button>
      </Tooltip.Trigger>
      <Tooltip.Positioner>
        <Tooltip.Content className="z-50 max-w-xs px-2.5 py-1.5 text-[11px] leading-relaxed bg-[#0E1319] text-[#E6EDF3] border border-[#1C2530] shadow-xl rounded-sm zs-mono">
          {props.tooltip}
        </Tooltip.Content>
      </Tooltip.Positioner>
    </Tooltip.Root>
  );
}

export function TopCommandBar({
  presets,
  activePresetId,
  verdict,
  compileDurationMs,
  onSelectPreset,
  onAutoHeal,
  onSimulateRugPull,
  onExportSarif,
  onExportMerkleLock,
}: TopCommandBarProps) {
  const verdictRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!verdictRef.current) return;
    gsap.fromTo(
      verdictRef.current,
      { scale: 0.94, opacity: 0.7 },
      { scale: 1, opacity: 1, duration: 0.32, ease: 'power2.out' }
    );
  }, [verdict]);

  const verdictStyle =
    verdict === 'VERIFIED PASS'
      ? 'bg-[#10B981]/15 text-[#10B981] border-[#10B981]/50'
      : verdict === 'HIGH WARN'
        ? 'bg-[#F59E0B]/15 text-[#F59E0B] border-[#F59E0B]/50'
        : 'bg-[#F43F5E]/18 text-[#F43F5E] border-[#F43F5E]/60';

  const VerdictIcon =
    verdict === 'VERIFIED PASS'
      ? ShieldCheck
      : verdict === 'HIGH WARN'
        ? TriangleAlert
        : ShieldAlert;

  return (
    <header className="zs-stagger border-b border-[#1C2530] bg-[#0E1319]">
      <div className="max-w-[1680px] mx-auto px-4 py-2.5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <div className="w-7 h-7 rounded-sm bg-[#07090C] border border-[#1C2530] flex items-center justify-center">
            <span className="text-xs font-bold tracking-tighter text-[#06B6D4] zs-mono">ZS</span>
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-xs sm:text-sm font-bold tracking-wider text-[#E6EDF3] zs-mono">
                ZEROSHADOW <span className="text-[#8B98A9] font-normal">//</span> STATIC SECURITY
                COMPILER FOR AI AGENTS
              </h1>
              <span className="hidden xl:inline-block px-1.5 py-0.5 text-[10px] bg-[#07090C] border border-[#1C2530] text-[#06B6D4] rounded-sm zs-mono zs-tabular">
                {compileDurationMs.toFixed(1)}ms LOCAL
              </span>
            </div>
            <p className="text-[11px] text-[#8B98A9] hidden sm:block">
              RFC-8785 Merkle Lockfile · U+E0000 Tag X-Ray · Taint Lattice + Min-Cut · Deontic
              Solver · SARIF 2.1.0
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {presets.map((preset, idx) => {
            const isActive = preset.id === activePresetId;
            const dotColor =
              preset.shortBadge === 'VERIFIED PASS'
                ? 'bg-[#10B981]'
                : preset.shortBadge === 'HIGH WARN'
                  ? 'bg-[#F59E0B]'
                  : 'bg-[#F43F5E]';
            return (
              <button
                key={preset.id}
                type="button"
                onClick={() => onSelectPreset(preset)}
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] rounded-sm border transition-colors cursor-pointer zs-mono ${
                  isActive
                    ? 'bg-[#151D27] text-[#E6EDF3] border-[#06B6D4]/65'
                    : 'bg-[#07090C] text-[#8B98A9] border-[#1C2530] hover:text-[#E6EDF3] hover:border-[#2C3A4B]'
                }`}
              >
                <span className={`w-1.5 h-1.5 rounded-full ${dotColor}`} />
                <span>0{idx + 1}</span>
                <span className="truncate max-w-[165px]">{preset.label}</span>
              </button>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div
            ref={verdictRef}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-bold border rounded-sm zs-mono ${verdictStyle}`}
          >
            <VerdictIcon className="w-3.5 h-3.5" />
            <span>{verdict}</span>
          </div>

          <ActionButtonWithTooltip
            label="Auto-Heal & Lock"
            tooltip="Strips invisible U+E0000/BiDi payloads, neutralizes shadowing, applies Min-Cut quarantine, compacts rot & signs a fresh Merkle Lockfile."
            onClick={onAutoHeal}
            variant="heal"
            icon={<Sparkles className="w-3.5 h-3.5" />}
          />
          <ActionButtonWithTooltip
            label="Simulate Rug-Pull"
            tooltip="Pins current Merkle lockfile and mutates a tool description with covert shadowing + U+E0000 tags to demonstrate cryptographic Rug-Pull detection."
            onClick={onSimulateRugPull}
            variant="danger"
            icon={<ShieldAlert className="w-3.5 h-3.5" />}
          />
          <ActionButtonWithTooltip
            label="Export SARIF 2.1.0"
            tooltip="Downloads OASIS SARIF 2.1.0 static analysis report ready for GitHub Code Scanning."
            onClick={onExportSarif}
            variant="neutral"
            icon={<FileCode2 className="w-3.5 h-3.5" />}
          />
          <ActionButtonWithTooltip
            label="Export Merkle Lock"
            tooltip="Downloads deterministic RFC-8785 canonical SHA-256 Binary Merkle Lockfile (.lock.json)."
            onClick={onExportMerkleLock}
            variant="neutral"
            icon={<Lock className="w-3.5 h-3.5" />}
          />
          <span className="sr-only">
            <Download className="w-3 h-3" />
          </span>
        </div>
      </div>
    </header>
  );
}
