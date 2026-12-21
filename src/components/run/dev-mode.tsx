// Inspect dev mode: on ONLY when this page's own origin answers `GET /api/inspect/capabilities` with the
// `kovo inspect serve` contract (`devMode: true`, `mode: 'inspect-serve'`, `readOnly: true`). `kovo inspect serve`
// serves this React UI on that same origin (`scripts/lib/inspect-ui-host.ts`); normal `kovo serve` has no such route
// (404), so every control below stays hidden there. There is no env flag, query param or toggle; one probe per load.
// Reads are plain same-origin `fetch` GETs of the unclipped `/api/inspect/*` routes; nothing here writes.
import { useEffect, useState } from 'react'
import { Section, Tag } from './display.tsx'
import { cn, runBtn, RW } from './tw.ts'

type InspectOverlayInfo = { kind: 'none' } | { kind: 'overlay'; path: string; keys: string[] }
type InspectDevMode =
  | { kind: 'off'; detail: string }
  | { kind: 'on'; host: string; overlay: InspectOverlayInfo }

const PENDING: InspectDevMode = { kind: 'off', detail: 'probing /api/inspect/capabilities' }
let probe: Promise<InspectDevMode> | null = null
const isObject = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

/** The exact `kovo inspect serve` capabilities contract, else `off` (fail closed). */
function modeOf(body: unknown): InspectDevMode {
  if (
    !isObject(body) ||
    body.devMode !== true ||
    body.mode !== 'inspect-serve' ||
    body.readOnly !== true ||
    typeof body.host !== 'string'
  )
    return { kind: 'off', detail: 'not a kovo inspect serve capabilities contract' }
  const ov = body.overlay
  if (isObject(ov) && ov.kind === 'none')
    return { kind: 'on', host: body.host, overlay: { kind: 'none' } }
  if (
    isObject(ov) &&
    ov.kind === 'overlay' &&
    typeof ov.path === 'string' &&
    Array.isArray(ov.keys) &&
    ov.keys.every(k => typeof k === 'string')
  )
    return {
      kind: 'on',
      host: body.host,
      overlay: { kind: 'overlay', path: ov.path, keys: ov.keys },
    }
  return { kind: 'off', detail: 'capabilities overlay is malformed' }
}

async function probeInspectDevMode(): Promise<InspectDevMode> {
  try {
    const res = await fetch('/api/inspect/capabilities', {
      headers: { accept: 'application/json' },
    })
    // Always drain the body: an unread response keeps the fetch in flight, so the page never reaches network idle.
    const text = await res.text()
    if (!res.ok) return { kind: 'off', detail: `/api/inspect/capabilities returned ${res.status}` }
    return modeOf(JSON.parse(text))
  } catch (error) {
    return { kind: 'off', detail: error instanceof Error ? error.message : String(error) }
  }
}

/** Current inspect dev mode: `off` during SSR and until the same-origin probe proves `kovo inspect serve`. */
function useInspectDevMode(): InspectDevMode {
  const [mode, setMode] = useState<InspectDevMode>(PENDING)
  useEffect(() => {
    let live = true
    probe ??= probeInspectDevMode()
    void probe.then(m => live && setMode(m))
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
  const overlay =
    mode.overlay.kind === 'overlay'
      ? `overlay ${mode.overlay.path} (${mode.overlay.keys.length} keys)`
      : 'no overlay'
  return (
    <Tag
      tone="warn"
      className="flex-none"
      title={`kovo inspect serve · read-only · ${mode.host} · ${overlay}`}
    >
      <span data-testid="inspect-dev-badge">
        Inspect{mode.overlay.kind === 'overlay' ? ' · overlay' : ''}
      </span>
    </Tag>
  )
}

async function readInspect(path: string): Promise<string> {
  try {
    const res = await fetch(path, { headers: { accept: 'application/json' } })
    return `GET ${path} → ${res.status}\n${JSON.stringify(await res.json(), null, 2)}`
  } catch (error) {
    return `GET ${path} failed: ${error instanceof Error ? error.message : String(error)}`
  }
}

const pathOf = (...segments: string[]) =>
  `/api/inspect/${segments.map(encodeURIComponent).join('/')}`
type Query = 'turn' | 'why' | 'timeline' | 'overlay'

/** Unclipped session turns, counterfactual `why`, timeline and overlay for one worker; hidden unless dev mode is on. */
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
  const show = (q: Query, path: string) => {
    setOut({ q, text: `GET ${path} …` })
    void readInspect(path).then(text => setOut({ q, text }))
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
    <Section title="Inspect (read-only)" right={mode.host}>
      <div className="mb-2 flex flex-wrap items-center gap-1.5" data-testid="inspect-dev-panel">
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
          () => sessionId && show('turn', pathOf('sessions', sessionId, 'turns', String(turn))),
          sessionId === null,
        )}
        {btn('why', 'Why', () => show('why', pathOf('runs', runId, 'why')))}
        {btn('timeline', 'Timeline', () => show('timeline', pathOf('runs', runId, 'timeline')))}
        {btn('overlay', 'Overlay', () =>
          setOut({ q: 'overlay', text: JSON.stringify(mode.overlay, null, 2) }),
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
