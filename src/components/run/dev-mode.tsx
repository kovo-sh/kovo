// Localhost inspect dev mode: on ONLY when this page's origin serves `/api/inspect/capabilities` with the exact
// `kovo inspect serve` contract. Normal `kovo serve` has no such route (404), so every control below stays hidden
// there; there is no env flag, query param or user toggle that turns it on. The probe runs once per page load.
import { useEffect, useState } from 'react'
import {
  inspectOverlay,
  inspectRunTimeline,
  inspectRunWhy,
  inspectSessionTurn,
  probeInspectDevMode,
} from '../../actions-inspect.ts'
import type { InspectDevMode, InspectRead } from '../../actions-inspect.ts'
import { Section, Tag } from './display.tsx'
import { cn, runBtn, RW } from './tw.ts'

const PENDING: InspectDevMode = {
  kind: 'off',
  reason: 'pending',
  detail: 'probing /api/inspect/capabilities',
}
let probe: Promise<InspectDevMode> | null = null

/** Current inspect dev mode (starts `off`/`pending`; never `on` during SSR). */
export function useInspectDevMode(): InspectDevMode {
  const [mode, setMode] = useState<InspectDevMode>(PENDING)
  useEffect(() => {
    let live = true
    probe ??= probeInspectDevMode(window.location.origin)
    void probe.then(m => {
      if (live) setMode(m)
    })
    return () => {
      live = false
    }
  }, [])
  return mode
}

/** Subtle header indicator; renders nothing unless dev mode is on. */
export function InspectDevBadge() {
  const mode = useInspectDevMode()
  if (mode.kind !== 'on') return null
  const ov = inspectOverlay(mode)
  const overlayNote =
    ov.kind === 'ok' && ov.overlay.kind === 'overlay'
      ? `in-memory overlay ${ov.overlay.path} (${ov.overlay.keys.length} paths)`
      : 'no overlay'
  return (
    <Tag
      tone="warn"
      className="flex-none"
      title={`kovo inspect serve · read-only · ${mode.capabilities.host} · ${overlayNote}`}
    >
      <span data-testid="inspect-dev-badge">
        Inspect{ov.kind === 'ok' && ov.overlay.kind === 'overlay' ? ' · overlay' : ''}
      </span>
    </Tag>
  )
}

const readText = (r: InspectRead): string => {
  switch (r.kind) {
    case 'ok':
      return JSON.stringify(r.body, null, 2)
    case 'missing':
      return `${r.path} → ${r.status}\n${JSON.stringify(r.body, null, 2)}`
    case 'error':
      return `${r.path} → ${r.status ?? 'network error'}: ${r.message}`
    case 'disabled':
      return `Inspect dev mode is off (${r.reason}).`
  }
}

type Query = 'timeline' | 'why' | 'turn' | 'overlay'

/** Read-only, unclipped inspect views for one worker; renders nothing unless dev mode is on. */
export function InspectDevPanel({
  runId,
  sessionId,
  turns,
}: {
  runId: string
  sessionId: string | null
  turns: number
}) {
  const mode = useInspectDevMode()
  const [turn, setTurn] = useState(1)
  const [out, setOut] = useState<{ q: Query; text: string } | null>(null)
  if (mode.kind !== 'on') return null
  const run = (q: Query, read: () => Promise<InspectRead>) => {
    setOut({ q, text: 'Loading…' })
    void read().then(r => setOut({ q, text: readText(r) }))
  }
  const showOverlay = () => {
    const ov = inspectOverlay(mode)
    setOut({
      q: 'overlay',
      text:
        ov.kind === 'ok'
          ? JSON.stringify(ov.overlay, null, 2)
          : `Inspect dev mode is off (${ov.reason}).`,
    })
  }
  const btn = (q: Query, label: string, onClick: () => void, disabled = false) => (
    <button
      type="button"
      className={runBtn({ variant: out?.q === q ? 'default' : 'ghost', size: 'xs' })}
      disabled={disabled}
      onClick={onClick}
    >
      {label}
    </button>
  )
  return (
    <Section title="Inspect (read-only)" right={mode.capabilities.host}>
      <div className="mb-2 flex flex-wrap items-center gap-1.5" data-testid="inspect-dev-panel">
        {btn('timeline', 'Timeline', () => run('timeline', () => inspectRunTimeline(mode, runId)))}
        {btn('why', 'Why', () => run('why', () => inspectRunWhy(mode, runId)))}
        {btn('overlay', 'Overlay', showOverlay)}
        <input
          type="number"
          min={1}
          max={Math.max(1, turns)}
          value={turn}
          aria-label="Turn number"
          className={cn(RW.fieldInput, 'h-6 w-16')}
          onChange={e => setTurn(Math.max(1, Math.trunc(Number(e.target.value)) || 1))}
        />
        {btn(
          'turn',
          'Turn',
          () => {
            if (sessionId) run('turn', () => inspectSessionTurn(mode, sessionId, turn))
          },
          sessionId === null,
        )}
      </div>
      {out && (
        <pre className={cn(RW.pre, 'whitespace-pre-wrap break-words text-[11.5px] leading-[17px]')}>
          {out.text}
        </pre>
      )}
    </Section>
  )
}
