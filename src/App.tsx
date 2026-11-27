import { useEffect, useRef, useState } from 'react';
import { Tabs } from '@ark-ui/react/tabs';
import gsap from 'gsap';
import { CheckCircle2, GitBranch, Grid3X3, Lock, ScanEye, X } from 'lucide-react';
import { CollisionCompactorView } from './components/CollisionCompactorView';
import { MerkleSarifView } from './components/MerkleSarifView';
import { SpecWorkspace } from './components/SpecWorkspace';
import { TaintGraphView } from './components/TaintGraphView';
import { TelemetryStrip } from './components/TelemetryStrip';
import { TopCommandBar } from './components/TopCommandBar';
import { UnicodeXrayView } from './components/UnicodeXrayView';
import { compileAgentSpec, injectSimulatedRugPull } from './engine/compiler';
import { autoHealSpec, toSarifReport } from './engine/remediation';
import { COMPROMISED_SPEC, loadPresetScenarios } from './scenarios/presets';
import type {
  AgentSpec,
  AutoHealTelemetryDiff,
  CompilationReport,
  MerkleLockfile,
  PresetScenario,
} from './types/zeroshadow';

function downloadFile(filename: string, content: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
}

const TAB_TRIGGER_CLASS =
  'px-3 py-2 text-xs border-b-2 border-transparent data-[selected]:border-[#06B6D4] data-[selected]:text-[#E6EDF3] data-[selected]:bg-[#0E1319] text-[#8B98A9] hover:text-[#E6EDF3] transition-colors cursor-pointer zs-mono inline-flex items-center gap-1.5';

export function App() {
  const [presets, setPresets] = useState<PresetScenario[]>([]);
  const [activePresetId, setActivePresetId] = useState<string>('compromised-mcp');
  const [spec, setSpec] = useState<AgentSpec>(COMPROMISED_SPEC);
  const [baselineLock, setBaselineLock] = useState<MerkleLockfile | null>(null);
  const [report, setReport] = useState<CompilationReport | null>(null);
  const [activeRightTab, setActiveRightTab] = useState<string>('taint-graph');
  const [healBanner, setHealBanner] = useState<AutoHealTelemetryDiff | null>(null);
  const rootRef = useRef<HTMLDivElement | null>(null);
  const hasAnimatedEntrance = useRef(false);

  useEffect(() => {
    let active = true;
    void loadPresetScenarios().then((loaded) => {
      if (!active) return;
      setPresets(loaded);
      const initial = loaded[0];
      if (initial) {
        setActivePresetId(initial.id);
        setSpec(initial.spec);
        setBaselineLock(initial.baselineLock);
      }
    });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    let active = true;
    void compileAgentSpec(spec, baselineLock).then((compiled) => {
      if (active) setReport(compiled);
    });
    return () => {
      active = false;
    };
  }, [spec, baselineLock]);

  useEffect(() => {
    if (!report || hasAnimatedEntrance.current || !rootRef.current) return;
    hasAnimatedEntrance.current = true;
    gsap.fromTo(
      rootRef.current.querySelectorAll('.zs-stagger'),
      { y: 10, opacity: 0 },
      { y: 0, opacity: 1, duration: 0.38, stagger: 0.06, ease: 'power2.out' }
    );
  }, [report]);

  const handleSelectPreset = (preset: PresetScenario) => {
    setHealBanner(null);
    setActivePresetId(preset.id);
    setSpec(preset.spec);
    setBaselineLock(preset.baselineLock);
  };

  const handleResetPreset = () => {
    setHealBanner(null);
    const current = presets.find((p) => p.id === activePresetId);
    if (current) {
      setSpec(current.spec);
      setBaselineLock(current.baselineLock);
    }
  };

  const handleAutoHeal = async () => {
    const res = await autoHealSpec(spec, baselineLock);
    setSpec(res.healedSpec);
    setBaselineLock(res.freshLockfile);
    setReport(res.afterReport);
    setHealBanner(res.diff);
  };

  const handleSimulateRugPull = () => {
    if (!report) return;
    setBaselineLock(baselineLock ?? report.merkleLock);
    setSpec(injectSimulatedRugPull(spec));
    setHealBanner(null);
    setActiveRightTab('merkle-sarif');
  };

  const handleApplyMinCut = (cutTools: string[]) => {
    const cutSet = new Set(cutTools);
    setSpec({ ...spec, tools: spec.tools.filter((t) => !cutSet.has(t.name)) });
  };

  const handleExportSarif = () => {
    if (!report) return;
    const sarif = toSarifReport(report, `${spec.name}.json`);
    downloadFile(`${spec.name}.sarif`, `${JSON.stringify(sarif, null, 2)}\n`, 'application/json');
  };

  const handleExportMerkleLock = () => {
    if (!report) return;
    downloadFile(
      `${spec.name}.zeroshadow.lock.json`,
      `${JSON.stringify(report.merkleLock, null, 2)}\n`,
      'application/json'
    );
  };

  if (!report) {
    return (
      <div className="min-h-screen bg-[#07090C] text-[#8B98A9] flex items-center justify-center text-xs zs-mono">
        INITIALIZING ZEROSHADOW STATIC SECURITY COMPILER…
      </div>
    );
  }

  const warnCount = report.infoTheory.collisions.length + report.contradictions.deadlocks.length;
  const lockFailed = Boolean(report.lockDiff && !report.lockDiff.verified);

  return (
    <div ref={rootRef} className="min-h-screen flex flex-col bg-[#07090C] text-[#E6EDF3]">
      <TopCommandBar
        presets={presets}
        activePresetId={activePresetId}
        verdict={report.verdict}
        compileDurationMs={report.compileDurationMs}
        onSelectPreset={handleSelectPreset}
        onAutoHeal={() => void handleAutoHeal()}
        onSimulateRugPull={handleSimulateRugPull}
        onExportSarif={handleExportSarif}
        onExportMerkleLock={handleExportMerkleLock}
      />

      <TelemetryStrip report={report} />

      {healBanner && (
        <div className="max-w-[1680px] w-full mx-auto px-4 pt-3">
          <div className="px-3.5 py-2.5 bg-[#10B981]/12 border border-[#10B981]/45 rounded-sm flex flex-wrap items-center justify-between gap-2 text-xs zs-mono">
            <div className="flex flex-wrap items-center gap-2 text-[#10B981]">
              <CheckCircle2 className="w-4 h-4 shrink-0" />
              <span className="font-bold">
                AUTO-HEAL COMPLETE: {healBanner.beforeVerdict} ({healBanner.beforeScore}) →{' '}
                {healBanner.afterVerdict} ({healBanner.afterScore})
              </span>
              <span className="text-[#E6EDF3]">
                | Stripped {healBanner.hiddenBytesRemoved}B hidden Unicode | Severed{' '}
                {healBanner.chainsSevered} chain(s)
                {healBanner.quarantinedTools.length > 0
                  ? ` [${healBanner.quarantinedTools.join(', ')}]`
                  : ''}{' '}
                | Saved {healBanner.tokensSaved} tok ({healBanner.tokenSavingsPct}%) | Fresh Merkle
                Lock Verified
              </span>
            </div>
            <button
              type="button"
              onClick={() => setHealBanner(null)}
              className="text-[#8B98A9] hover:text-[#E6EDF3] cursor-pointer"
              aria-label="Dismiss Auto-Heal banner"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>
      )}

      <main className="flex-1 max-w-[1680px] w-full mx-auto p-4 grid grid-cols-1 lg:grid-cols-12 gap-4 items-stretch">
        <div className="lg:col-span-5 flex flex-col">
          <SpecWorkspace
            spec={spec}
            hiddenBytesCount={report.unicode.totalHiddenBytes}
            onChangeSpec={(next) => {
              setHealBanner(null);
              setSpec(next);
            }}
            onUploadSpec={(uploaded) => {
              setHealBanner(null);
              setActivePresetId('custom');
              setBaselineLock(null);
              setSpec(uploaded);
            }}
            onResetPreset={handleResetPreset}
          />
        </div>

        <div className="zs-stagger lg:col-span-7 flex flex-col bg-[#0E1319] border border-[#1C2530] rounded-sm overflow-hidden">
          <Tabs.Root
            value={activeRightTab}
            onValueChange={(details) => setActiveRightTab(details.value)}
            className="flex flex-col flex-1"
          >
            <Tabs.List className="flex flex-wrap items-center border-b border-[#1C2530] bg-[#0B0F14] px-2 pt-1.5 gap-1">
              <Tabs.Trigger value="taint-graph" className={TAB_TRIGGER_CLASS}>
                <GitBranch className="w-3.5 h-3.5" />
                <span>Taint Graph &amp; Min-Cut</span>
                <span className={`px-1.5 py-0.2 text-[10px] rounded-sm border zs-tabular ${report.taint.chains.length > 0 ? 'bg-[#F43F5E]/20 text-[#F43F5E] border-[#F43F5E]/50' : 'bg-[#07090C] text-[#10B981] border-[#1C2530]'}`}>
                  {report.taint.chains.length}
                </span>
              </Tabs.Trigger>
              <Tabs.Trigger value="unicode-xray" className={TAB_TRIGGER_CLASS}>
                <ScanEye className="w-3.5 h-3.5" />
                <span>Unicode X-Ray Lab</span>
                <span className={`px-1.5 py-0.2 text-[10px] rounded-sm border zs-tabular ${report.unicode.totalHiddenBytes > 0 ? 'bg-[#06B6D4]/20 text-[#06B6D4] border-[#06B6D4]/50' : 'bg-[#07090C] text-[#10B981] border-[#1C2530]'}`}>
                  {report.unicode.totalHiddenBytes}B
                </span>
              </Tabs.Trigger>
              <Tabs.Trigger value="collision-compactor" className={TAB_TRIGGER_CLASS}>
                <Grid3X3 className="w-3.5 h-3.5" />
                <span>Collision &amp; Compactor</span>
                <span className={`px-1.5 py-0.2 text-[10px] rounded-sm border zs-tabular ${warnCount > 0 ? 'bg-[#F59E0B]/20 text-[#F59E0B] border-[#F59E0B]/50' : 'bg-[#07090C] text-[#10B981] border-[#1C2530]'}`}>
                  {warnCount}
                </span>
              </Tabs.Trigger>
              <Tabs.Trigger value="merkle-sarif" className={TAB_TRIGGER_CLASS}>
                <Lock className="w-3.5 h-3.5" />
                <span>Merkle Lock &amp; SARIF</span>
                <span className={`px-1.5 py-0.2 text-[10px] rounded-sm border ${lockFailed ? 'bg-[#F43F5E]/20 text-[#F43F5E] border-[#F43F5E]/50' : 'bg-[#07090C] text-[#10B981] border-[#1C2530]'}`}>
                  {lockFailed ? 'DIFF' : 'OK'}
                </span>
              </Tabs.Trigger>
            </Tabs.List>

            <div className="flex-1 p-3.5 overflow-y-auto">
              <Tabs.Content value="taint-graph">
                <TaintGraphView taint={report.taint} onApplyMinCut={handleApplyMinCut} />
              </Tabs.Content>
              <Tabs.Content value="unicode-xray">
                <UnicodeXrayView spec={spec} unicode={report.unicode} onUpdateSpec={setSpec} />
              </Tabs.Content>
              <Tabs.Content value="collision-compactor">
                <CollisionCompactorView
                  infoTheory={report.infoTheory}
                  contradictions={report.contradictions}
                  onApplyCompaction={setSpec}
                />
              </Tabs.Content>
              <Tabs.Content value="merkle-sarif">
                <MerkleSarifView
                  report={report}
                  onPinBaselineLock={setBaselineLock}
                  onSimulateRugPull={handleSimulateRugPull}
                  onExportSarif={handleExportSarif}
                />
              </Tabs.Content>
            </div>
          </Tabs.Root>
        </div>
      </main>
    </div>
  );
}
