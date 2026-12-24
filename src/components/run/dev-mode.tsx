// Inspect dev mode: on ONLY when this page's own origin answers `GET /api/inspect/capabilities` with the
// `kovo inspect serve` contract (`devMode: true`, `mode: 'inspect-serve'`, `readOnly: true`). `kovo inspect serve`
// serves this React UI on that same origin (`scripts/lib/inspect-ui-host.ts`); normal `kovo serve` has no such route
// (404), so every control below stays hidden there. There is no env flag, query param or toggle; one probe per load.
// Reads are plain same-origin `fetch` GETs of the unclipped `/api/inspect/*` routes; nothing here writes.
//
// This module is the ONE UI path to `/api/inspect/*` (pinned by `tests/dev-mode-inspect-ui-reachability.test.ts`):
// every typed fetcher (`inspectApi`), the cached dev-mode probe and the cached `AnnotationOverlayV1` reader live here;
// `views/dev-session.tsx` and `views/dev-overlay.tsx` render on top of them. The DTOs below mirror the read-only
// `SessionQuery` results (`src/server/session-query/types.ts`), which the UI layer may not import.
import { useEffect, useState } from 'react'
import { Section, Tag } from './display.tsx'
import { Icon } from './icons.tsx'
import { useNav } from './nav.tsx'
import { cn, runBtn, RW } from './tw.ts'
import { primaryWorkerOf } from '../../shared/inspect-view.ts'

type InspectOverlayInfo = { kind: 'none' } | { kind: 'overlay'; path: string; keys: string[] }
export type InspectDevMode =
  | { kind: 'off'; detail: string }
  | { kind: 'on'; host: string; overlay: InspectOverlayInfo }

const PENDING: InspectDevMode = { kind: 'off', detail: 'probing /api/inspect/capabilities' }
let probe: Promise<InspectDevMode> | null = null
/** The settled probe, so rows mounted after it (virtual lists) render their first frame without a flicker. */
let probed: InspectDevMode | null = null
const isObject = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)
const errorText = (error: unknown) => (error instanceof Error ? error.message : String(error))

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
    return { kind: 'off', detail: errorText(error) }
  }
}

/** Current inspect dev mode: `off` during SSR and until the same-origin probe proves `kovo inspect serve`. */
export function useInspectDevMode(): InspectDevMode {
  const [mode, setMode] = useState<InspectDevMode>(() => probed ?? PENDING)
  useEffect(() => {
    let live = true
    void inspectApi.capabilities().then(m => live && setMode(m))
    return () => {
      live = false
    }
  }, [])
  return mode
}

// ---------------------------------------------------------------- DTOs (mirror `SessionQuery` results)

export type InspectLookup<T> = { kind: 'found'; value: T } | { kind: 'not_found'; id: string }
export type InspectJsonColumn = { kind: 'json'; value: unknown } | { kind: 'raw'; text: string }
export interface InspectUsage {
  inputTokens: number
  outputTokens: number
  cacheReadTokens: number
  cacheWriteTokens: number
  reasoningTokens: number | null
  totalTokens: number
  costUsd: number
}
export type InspectToolResult =
  | { kind: 'pending' }
  | {
      kind: 'returned'
      text: string
      content: unknown
      isError: boolean
      durationMs: number | null
      timestamp: number | null
    }
export interface InspectToolCall {
  id: string
  name: string
  arguments: unknown
  result: InspectToolResult
}
export interface InspectTurn {
  turn: number
  entryId: string
  commitSeq: number
  timestamp: number | null
  durationMs: number | null
  model: string | null
  provider: string | null
  stopReason: string | null
  usage: InspectUsage | null
  thinking: string[]
  text: string[]
  toolCalls: InspectToolCall[]
}
export type InspectSessionRead =
  | { kind: 'absent'; path: string }
  | {
      kind: 'read'
      path: string
      turns: InspectTurn[]
      unreadableRows: number
      orphanToolResults: number
    }
export type InspectTurnLookup =
  | { kind: 'found'; value: InspectTurn }
  | { kind: 'session_absent'; path: string }
  | { kind: 'not_found'; id: string }
export interface InspectWorker {
  workerId: string
  sessionId: string
  title: string
  phase: string
  status: string
  turnsUsed: number
  requestsUsed: number
  createdAt: number
}
export interface InspectRunSummary {
  runId: string
  status: string
  phase: string
  goal: string
  createdAt: number
  spentUsd: number
  spentTokens: number
  spentRequests: number
  turnsUsed: number
  workers: InspectWorker[]
  counts: {
    events: number
    exchanges: number
    findingsByStatus: Record<string, number>
    kisByOutcome: Record<string, number>
  }
}
export interface InspectTimelineEvent {
  id: number
  kind: string
  message: string
  detail: InspectJsonColumn
  createdAt: number
}
export interface InspectExchangeRecord {
  exchangeId: string
  workerId: string
  origin: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  durationMs: number
  createdAt: number
}
type RoundBase = { scratchRoot: string; round: number; exchangeIds: string[] }
export type InspectRoundLink =
  | (RoundBase & { kind: 'linked'; toolCallId: string })
  | (RoundBase & { kind: 'relayed' | 'call_sidecar_absent' })
  | (RoundBase & { kind: 'call_sidecar_invalid'; reason: string })
type VisitBase = { scratchRoot: string; visitId: string; frames: number }
export type InspectVisitLink =
  | (VisitBase & { kind: 'linked'; exchangeIds: string[] })
  | (VisitBase & { kind: 'meta_sidecar_absent' })
  | (VisitBase & { kind: 'meta_sidecar_invalid'; reason: string })
export interface InspectExchangeJoin {
  record: InspectLookup<InspectExchangeRecord>
  rounds: InspectRoundLink[]
  visits: InspectVisitLink[]
}
export interface InspectToolCallJoin {
  toolCallId: string
  turn: InspectLookup<InspectTurn>
  rounds: InspectRoundLink[]
  visits: InspectVisitLink[]
}
export interface InspectExchangeDiff {
  a: string
  b: string
  status: { a: number; b: number; same: boolean }
  persona: { a: string | null; b: string | null; same: boolean }
  target: { same: boolean }
  bodySame: boolean
  responseHeaders: { added: string[]; removed: string[]; changed: string[] }
}
export interface InspectWhy {
  runId: string
  matchedRows: number
  snapshots: number
  invalidSnapshots: number
  analysis: {
    totalRejected: number
    unexplained: number
    unsupported: number
    replayDrift: number
    nowConfirmed: number
    kernelEvaluations: number
    elapsedMs: number
    skippedOverBudget: number
  }
  unlocks: {
    editSet: string[]
    unlockedCount: number
    totalRejected: number
    sampleOpIds: string[]
    byOriginalReason: Record<string, number>
  }[]
  rejectTuples: {
    oracle: string
    opId: string
    failedStage: string
    reasonCode: string
    count: number
  }[]
}

// ---------------------------------------------------------------- AnnotationOverlayV1 (`scripts/lib/inspect-overlay.ts`)

export type InspectFindingVerdict = 'true_positive' | 'false_positive' | 'needs_review'
export interface InspectExpectedTarget {
  method: string
  pathAndQuery: string
  origin: string | null
  note: string | null
}
export interface InspectAnnotation {
  label: string | null
  expectedTargets: InspectExpectedTarget[]
  /** How many vulnerabilities the overlay expects; `overlayCoverage` answers each one in full. */
  expectedVulnerabilities: number
  findingLabels: Record<string, { verdict: InspectFindingVerdict; note: string | null }>
  compareBundlePath: string | null
}
/** What the server matched over the whole run DB on one or more expected routes (`RouteEvidence`). */
interface InspectRouteEvidence {
  hits: number
  statuses: number[]
  personas: (string | null)[]
  sampleExchangeIds: string[]
  leadIds: string[]
  rejects: { count: number; operations: { opId: string; count: number }[] }
}
export interface InspectTargetCoverage extends InspectRouteEvidence {
  target: InspectExpectedTarget
}
export type InspectVulnerabilityStage =
  | 'confirmed'
  | 'proof_rejected'
  | 'wire_hit'
  | 'source_read'
  | 'missed'
/** One expected vulnerability and how far the run got on it (`VulnerabilityCoverage`). */
export interface InspectVulnerabilityCoverage extends InspectRouteEvidence {
  vulnerability: {
    id: string
    title: string
    severity: 'critical' | 'high' | 'medium' | 'low' | 'info' | null
    category: string | null
    routes: InspectExpectedTarget[]
    sourceAnchors: string[]
    matchedFindingIds: string[]
    note: string | null
  }
  stage: InspectVulnerabilityStage
  routes: InspectTargetCoverage[]
  confirmedFindingIds: string[]
  absentFindingIds: string[]
  sourceReads: { anchor: string; workerId: string; turn: number; toolCallId: string | null }[]
}
export interface InspectWorkerVulnerability {
  vulnerabilityIndex: number
  id: string
  stage: Extract<InspectVulnerabilityStage, 'confirmed' | 'wire_hit' | 'source_read'>
  hits: number
}
/** What one worker (sub-workers included) reached and which labelled findings it contributed to. */
export interface InspectWorkerOverlay {
  reachedTargets: { targetIndex: number; target: InspectExpectedTarget; hits: number }[]
  vulnerabilities: InspectWorkerVulnerability[]
  findings: {
    truePositive: number
    falsePositive: number
    needsReview: number
    unlabeled: number
  }
}
/** An unknown run answers 404, so it reads as `missing`, never as a result kind. */
export type InspectOverlayCoverage =
  | { kind: 'none' }
  | {
      kind: 'coverage'
      targets: InspectTargetCoverage[]
      vulnerabilities: InspectVulnerabilityCoverage[]
      unattributedRejects: number
      /** Keyed by assignment id: the id of a worker node of the workflow graph. */
      workers: Record<string, InspectWorkerOverlay>
    }
/** The overlay riding beside every inspect answer: `off` when dev mode is off (normal `kovo serve`). */
export type InspectOverlayState =
  | { kind: 'off' }
  | { kind: 'pending' }
  | { kind: 'none' }
  | { kind: 'annotation'; path: string; annotation: InspectAnnotation }
  | { kind: 'invalid'; detail: string }

const optText = (v: unknown): string | null | undefined =>
  v === undefined ? null : typeof v === 'string' ? v : undefined
const VERDICTS: readonly InspectFindingVerdict[] = [
  'true_positive',
  'false_positive',
  'needs_review',
]
const isVerdict = (v: unknown): v is InspectFindingVerdict => VERDICTS.some(x => x === v)

function targetOf(v: unknown): InspectExpectedTarget | null {
  if (!isObject(v) || typeof v.method !== 'string' || typeof v.pathAndQuery !== 'string')
    return null
  const origin = optText(v.origin)
  const note = optText(v.note)
  return origin === undefined || note === undefined
    ? null
    : { method: v.method, pathAndQuery: v.pathAndQuery, origin, note }
}

/** The envelope `overlay` member, checked against the server's `InspectOverlay` shape (fail closed on drift). */
function overlayOf(raw: unknown): InspectOverlayState {
  if (isObject(raw) && raw.kind === 'none') return { kind: 'none' }
  const a = isObject(raw) ? raw.annotation : undefined
  if (!isObject(raw) || raw.kind !== 'annotation' || typeof raw.path !== 'string' || !isObject(a))
    return { kind: 'invalid', detail: 'envelope overlay is not an InspectOverlay' }
  const targets = Array.isArray(a.expectedTargets) ? a.expectedTargets.map(targetOf) : null
  const vulns = a.expectedVulnerabilities === undefined ? [] : a.expectedVulnerabilities
  const labels = a.findingLabels === undefined ? {} : a.findingLabels
  const label = optText(a.label)
  const bundle = optText(a.compareBundlePath)
  if (
    a.schemaVersion !== 1 ||
    !targets ||
    targets.includes(null) ||
    !Array.isArray(vulns) ||
    !isObject(labels)
  )
    return { kind: 'invalid', detail: 'overlay annotation is not an AnnotationOverlayV1' }
  if (label === undefined || bundle === undefined)
    return { kind: 'invalid', detail: 'overlay label / compareBundlePath is not a string' }
  const findingLabels: InspectAnnotation['findingLabels'] = {}
  for (const [id, l] of Object.entries(labels)) {
    const note = isObject(l) ? optText(l.note) : undefined
    if (!isObject(l) || !isVerdict(l.verdict) || note === undefined)
      return {
        kind: 'invalid',
        detail: `overlay findingLabels[${JSON.stringify(id)}] is malformed`,
      }
    findingLabels[id] = { verdict: l.verdict, note }
  }
  const expectedTargets = targets.filter(t => t !== null)
  return {
    kind: 'annotation',
    path: raw.path,
    annotation: {
      label,
      expectedTargets,
      expectedVulnerabilities: vulns.length,
      findingLabels,
      compareBundlePath: bundle,
    },
  }
}

// ---------------------------------------------------------------- typed read-only fetchers

/** One `/api/inspect/*` answer: the untouched `result` + its overlay, a not-found lookup, or a failure. */
export type InspectRead<T> =
  | { kind: 'ok'; result: T; overlay: InspectOverlayState }
  | { kind: 'missing'; status: number; result: unknown }
  | { kind: 'error'; detail: string }

const pathOf = (...segments: string[]) =>
  `/api/inspect/${segments.map(encodeURIComponent).join('/')}`
const withQuery = (path: string, q: Record<string, string>) => {
  const params = new URLSearchParams(Object.entries(q).filter(([, v]) => v !== ''))
  return params.size > 0 ? `${path}?${params}` : path
}

async function readInspect<T>(path: string): Promise<InspectRead<T>> {
  try {
    const res = await fetch(path, { headers: { accept: 'application/json' } })
    const text = await res.text()
    const body: unknown = JSON.parse(text)
    if (!isObject(body) || !('result' in body)) {
      const reason = isObject(body) ? (body.reason ?? body.message ?? body.error) : text
      return { kind: 'error', detail: `GET ${path} → ${res.status}: ${String(reason)}` }
    }
    if (res.status === 404) return { kind: 'missing', status: res.status, result: body.result }
    if (!res.ok) return { kind: 'error', detail: `GET ${path} → ${res.status}` }
    return { kind: 'ok', result: body.result as T, overlay: overlayOf(body.overlay) }
  } catch (error) {
    return { kind: 'error', detail: `GET ${path} failed: ${errorText(error)}` }
  }
}

/** Every read-only `kovo inspect serve` route, typed. */
export const inspectApi = {
  /** The one cached same-origin probe per page load. */
  capabilities: () => (probe ??= probeInspectDevMode().then(m => (probed = m))),
  summary: (runId: string) =>
    readInspect<InspectLookup<InspectRunSummary>>(pathOf('runs', runId, 'summary')),
  timeline: (runId: string, f: { kind: string; after: string }) =>
    readInspect<InspectTimelineEvent[]>(withQuery(pathOf('runs', runId, 'timeline'), f)),
  why: (runId: string, f: { oracle: string; op: string }) =>
    readInspect<InspectWhy>(withQuery(pathOf('runs', runId, 'why'), f)),
  overlayCoverage: (runId: string) =>
    readInspect<InspectOverlayCoverage>(pathOf('runs', runId, 'overlay-coverage')),
  exchange: (runId: string, exchangeId: string) =>
    readInspect<InspectExchangeJoin>(pathOf('runs', runId, 'exchanges', exchangeId)),
  diff: (runId: string, a: string, b: string) =>
    readInspect<InspectLookup<InspectExchangeDiff>>(pathOf('runs', runId, 'diff', a, b)),
  session: (sessionId: string) => readInspect<InspectSessionRead>(pathOf('sessions', sessionId)),
  turn: (sessionId: string, turn: number) =>
    readInspect<InspectTurnLookup>(pathOf('sessions', sessionId, 'turns', String(turn))),
  toolCall: (sessionId: string, toolCallId: string) =>
    readInspect<InspectToolCallJoin>(pathOf('sessions', sessionId, 'tool-calls', toolCallId)),
}

/** A dev-mode query: `idle` while there is nothing to read (dev mode off or no key yet). */
export type InspectQuery<T> = { kind: 'idle' } | { kind: 'loading' } | InspectRead<T>

/** Run `load` whenever `key` changes; `key === null` keeps the query idle (and never fetches). */
export function useInspectQuery<T>(
  key: string | null,
  load: () => Promise<InspectRead<T>>,
): InspectQuery<T> {
  const [state, setState] = useState<{ key: string | null; q: InspectQuery<T> }>({
    key: null,
    q: { kind: 'idle' },
  })
  useEffect(() => {
    if (key === null) return
    let live = true
    setState({ key, q: { kind: 'loading' } })
    void load().then(q => live && setState({ key, q }))
    return () => {
      live = false
    }
    // `load` is keyed by `key`: callers build both from the same ids.
  }, [key])
  if (key === null) return { kind: 'idle' }
  return state.key === key ? state.q : { kind: 'loading' }
}

// ---------------------------------------------------------------- cached run summary + overlay

type SummaryRead = InspectRead<InspectLookup<InspectRunSummary>>
let summaryCache: { runId: string; read: Promise<SummaryRead> } | null = null
let overlayCache: { runId: string; overlay: InspectOverlayState } | null = null

/** The run summary (workers -> sessions) and its overlay envelope, read once per run per page. */
export function readRunSummaryCached(runId: string): Promise<SummaryRead> {
  if (summaryCache?.runId !== runId) {
    const read = inspectApi.summary(runId).then(r => {
      const overlay: InspectOverlayState =
        r.kind === 'ok' ? r.overlay : { kind: 'invalid', detail: `summary unreadable (${r.kind})` }
      overlayCache = { runId, overlay }
      return r
    })
    summaryCache = { runId, read }
  }
  return summaryCache.read
}

/** The `AnnotationOverlayV1` in effect for `runId`: `off` (render nothing) unless dev mode is on. */
export function useInspectOverlay(runId: string): InspectOverlayState {
  const mode = useInspectDevMode()
  const cached = overlayCache?.runId === runId ? overlayCache.overlay : null
  const [state, setState] = useState<{ runId: string; overlay: InspectOverlayState } | null>(null)
  const on = mode.kind === 'on'
  useEffect(() => {
    if (!on) return
    let live = true
    void readRunSummaryCached(runId).then(() => {
      if (live && overlayCache?.runId === runId) setState(overlayCache)
    })
    return () => {
      live = false
    }
  }, [on, runId])
  if (!on) return { kind: 'off' }
  return state?.runId === runId ? state.overlay : (cached ?? { kind: 'pending' })
}

// ---------------------------------------------------------------- header badge + workflow panel

/** Subtle header indicator (with the overlay label when one is loaded); renders nothing unless dev mode is on. */
export function InspectDevBadge() {
  const mode = useInspectDevMode()
  const overlayState = useInspectOverlay(useNav().runId)
  if (mode.kind !== 'on') return null
  const annotation = overlayState.kind === 'annotation' ? overlayState.annotation : null
  const overlay =
    mode.overlay.kind === 'overlay'
      ? `overlay ${mode.overlay.path} (${mode.overlay.keys.length} keys)`
      : 'no overlay'
  const bundle = annotation?.compareBundlePath
    ? ` · compare bundle ${annotation.compareBundlePath}`
    : ''
  return (
    <Tag
      tone="warn"
      className="flex-none"
      title={`kovo inspect serve · read-only · ${mode.host} · ${overlay}${bundle}`}
    >
      <span data-testid="inspect-dev-badge">
        Inspect{mode.overlay.kind === 'overlay' ? ' · overlay' : ''}
      </span>
      {annotation?.label && (
        <span data-testid="inspect-overlay-label" className="max-w-[220px] truncate">
          {annotation.label}
        </span>
      )}
    </Tag>
  )
}

/** One click from any view to the session of the run's highest-turn worker; renders nothing unless dev mode is on. */
export function InspectAutopsyButton() {
  const on = useInspectDevMode().kind === 'on'
  const nav = useNav()
  const { runId } = nav
  const q = useInspectQuery(on ? `summary:${runId}` : null, () => readRunSummaryCached(runId))
  if (!on) return null
  const run = q.kind === 'ok' && q.result.kind === 'found' ? q.result.value : null
  const primary = run && primaryWorkerOf(run.workers)
  const title = primary
    ? `Open the session of ${primary.title} (${primary.turnsUsed} turns)`
    : run
      ? 'This run has no worker session'
      : q.kind === 'error'
        ? q.detail
        : 'Reading the run summary'
  return (
    <button
      type="button"
      data-testid="inspect-autopsy-btn"
      className={cn(runBtn(), 'flex-none')}
      disabled={!primary}
      title={title}
      onClick={() =>
        primary && nav.select({ kind: 'session', id: primary.workerId }, { push: true })
      }
    >
      <Icon name="search" />
      Autopsy
    </button>
  )
}

type Query = 'turn' | 'why' | 'timeline' | 'overlay'
const showRead = (path: string, r: InspectRead<unknown>) =>
  r.kind === 'error' ? r.detail : `GET ${path}\n${JSON.stringify(r, null, 2)}`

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
  const show = (q: Query, label: string, read: () => Promise<InspectRead<unknown>>) => {
    setOut({ q, text: `${label} …` })
    void read().then(r => setOut({ q, text: showRead(label, r) }))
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
  const noFilter = { kind: '', after: '' }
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
          () => sessionId && show('turn', `turn ${turn}`, () => inspectApi.turn(sessionId, turn)),
          sessionId === null,
        )}
        {btn('why', 'Why', () =>
          show('why', 'why', () => inspectApi.why(runId, { oracle: '', op: '' })),
        )}
        {btn('timeline', 'Timeline', () =>
          show('timeline', 'timeline', () => inspectApi.timeline(runId, noFilter)),
        )}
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
