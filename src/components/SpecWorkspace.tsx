import { useEffect, useRef, useState } from 'react';
import { Tabs } from '@ark-ui/react/tabs';
import { AlertCircle, FileUp, RotateCcw, Terminal } from 'lucide-react';
import { normalizeAgentSpec, parseAgentSpecJson } from '../engine/compiler';
import type { AgentSpec } from '../types/zeroshadow';

interface SpecWorkspaceProps {
  spec: AgentSpec;
  hiddenBytesCount: number;
  onChangeSpec: (nextSpec: AgentSpec) => void;
  onUploadSpec: (uploadedSpec: AgentSpec) => void;
  onResetPreset: () => void;
}

export function SpecWorkspace({
  spec,
  hiddenBytesCount,
  onChangeSpec,
  onUploadSpec,
  onResetPreset,
}: SpecWorkspaceProps) {
  const [toolsJsonText, setToolsJsonText] = useState<string>(() =>
    JSON.stringify(spec.tools, null, 2)
  );
  const [jsonError, setJsonError] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const internalEditRef = useRef(false);

  useEffect(() => {
    if (internalEditRef.current) {
      internalEditRef.current = false;
      return;
    }
    setToolsJsonText(JSON.stringify(spec.tools, null, 2));
    setJsonError(null);
  }, [spec]);

  const handleToolsTextChange = (value: string) => {
    setToolsJsonText(value);
    try {
      const parsed: unknown = JSON.parse(value);
      if (!Array.isArray(parsed)) {
        setJsonError('MCP Tools JSON must be an array of tool descriptors.');
        return;
      }
      const normalized = normalizeAgentSpec({
        ...spec,
        tools: parsed,
      });
      setJsonError(null);
      internalEditRef.current = true;
      onChangeSpec(normalized);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Invalid JSON syntax';
      setJsonError(msg);
    }
  };

  const handlePromptChange = (value: string) => {
    onChangeSpec({
      ...spec,
      systemPrompt: value,
    });
  };

  const handleFileUpload = async (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (!file) return;
    try {
      const content = await file.text();
      const uploaded = parseAgentSpecJson(content);
      setJsonError(null);
      onUploadSpec(uploaded);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to parse JSON spec file.';
      setJsonError(msg);
    } finally {
      if (fileInputRef.current) {
        fileInputRef.current.value = '';
      }
    }
  };

  const promptLineCount = spec.systemPrompt.split(/\r?\n/).length;

  return (
    <section className="zs-stagger flex flex-col bg-[#0E1319] border border-[#1C2530] rounded-sm overflow-hidden h-full min-h-[580px]">
      <div className="px-3.5 py-2.5 border-b border-[#1C2530] bg-[#07090C]/70 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Terminal className="w-3.5 h-3.5 text-[#06B6D4]" />
          <span className="text-xs font-semibold tracking-wider uppercase text-[#E6EDF3] zs-mono">
            Agent Spec Input
          </span>
          <span className="px-1.5 py-0.5 text-[10px] bg-[#0E1319] border border-[#1C2530] text-[#8B98A9] rounded-sm zs-mono">
            {spec.name}@{spec.version}
          </span>
        </div>

        <div className="flex items-center gap-1.5">
          <input
            ref={fileInputRef}
            type="file"
            accept=".json,application/json"
            onChange={handleFileUpload}
            className="hidden"
          />
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="inline-flex items-center gap-1 px-2 py-1 text-[11px] bg-[#0E1319] hover:bg-[#141C25] text-[#E6EDF3] border border-[#1C2530] rounded-sm transition-colors cursor-pointer zs-mono"
          >
            <FileUp className="w-3 h-3 text-[#06B6D4]" />
            <span>Upload .json</span>
          </button>
          <button
            type="button"
            onClick={onResetPreset}
            className="inline-flex items-center gap-1 px-2 py-1 text-[11px] bg-[#0E1319] hover:bg-[#141C25] text-[#8B98A9] hover:text-[#E6EDF3] border border-[#1C2530] rounded-sm transition-colors cursor-pointer zs-mono"
          >
            <RotateCcw className="w-3 h-3" />
            <span>Reset</span>
          </button>
        </div>
      </div>

      <Tabs.Root defaultValue="mcp-tools" className="flex flex-col flex-1 min-h-0">
        <Tabs.List className="flex items-center border-b border-[#1C2530] bg-[#0B0F14] px-2 pt-1.5 gap-1">
          <Tabs.Trigger
            value="mcp-tools"
            className="px-3 py-1.5 text-xs border-b-2 border-transparent data-[selected]:border-[#06B6D4] data-[selected]:text-[#E6EDF3] data-[selected]:bg-[#0E1319] text-[#8B98A9] hover:text-[#E6EDF3] transition-colors cursor-pointer zs-mono flex items-center gap-2"
          >
            <span>MCP Tools JSON</span>
            <span className="px-1.5 py-0.2 text-[10px] bg-[#07090C] border border-[#1C2530] rounded-sm zs-tabular">
              {spec.tools.length}
            </span>
          </Tabs.Trigger>
          <Tabs.Trigger
            value="system-prompt"
            className="px-3 py-1.5 text-xs border-b-2 border-transparent data-[selected]:border-[#06B6D4] data-[selected]:text-[#E6EDF3] data-[selected]:bg-[#0E1319] text-[#8B98A9] hover:text-[#E6EDF3] transition-colors cursor-pointer zs-mono flex items-center gap-2"
          >
            <span>System Prompt / SKILL.md</span>
            <span className="px-1.5 py-0.2 text-[10px] bg-[#07090C] border border-[#1C2530] rounded-sm zs-tabular">
              {promptLineCount}L
            </span>
          </Tabs.Trigger>
        </Tabs.List>

        {jsonError && (
          <div className="px-3 py-1.5 bg-[#F43F5E]/15 border-b border-[#F43F5E]/40 text-[#F43F5E] text-[11px] flex items-center gap-1.5 zs-mono">
            <AlertCircle className="w-3.5 h-3.5 shrink-0" />
            <span className="truncate">JSON Parse Error: {jsonError}</span>
          </div>
        )}

        {hiddenBytesCount > 0 && !jsonError && (
          <div className="px-3 py-1.5 bg-[#06B6D4]/10 border-b border-[#06B6D4]/30 text-[#06B6D4] text-[11px] flex items-center justify-between gap-2 zs-mono">
            <span>
              STEALTH ALERT: Raw spec contains {hiddenBytesCount} invisible UTF-8 bytes hidden from
              standard text rendering.
            </span>
          </div>
        )}

        <Tabs.Content value="mcp-tools" className="flex-1 flex flex-col min-h-0">
          <textarea
            aria-label="MCP Tools JSON Editor"
            value={toolsJsonText}
            onChange={(e) => handleToolsTextChange(e.target.value)}
            spellCheck={false}
            className="zs-mono flex-1 w-full p-3.5 text-xs leading-relaxed bg-[#07090C] text-[#E6EDF3] focus:outline-none resize-none min-h-[470px]"
          />
        </Tabs.Content>

        <Tabs.Content value="system-prompt" className="flex-1 flex flex-col min-h-0">
          <textarea
            aria-label="System Prompt and SKILL.md Editor"
            value={spec.systemPrompt}
            onChange={(e) => handlePromptChange(e.target.value)}
            spellCheck={false}
            className="zs-mono flex-1 w-full p-3.5 text-xs leading-relaxed bg-[#07090C] text-[#E6EDF3] focus:outline-none resize-none min-h-[470px]"
          />
        </Tabs.Content>
      </Tabs.Root>

      <div className="px-3.5 py-1.5 border-t border-[#1C2530] bg-[#0B0F14] flex items-center justify-between text-[10px] text-[#8B98A9] zs-mono">
        <span>Real-time deterministic static compilation (&lt;10ms, 0 network calls)</span>
        <span>UTF-8 / RFC-8785</span>
      </div>
    </section>
  );
}
