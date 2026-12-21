/**
 * Cross-artifact joins of the `kovo inspect` query core:
 *
 *   - `toolCallId <-> round <-> exchangeId`: explore round `N` archives its exchanges as `exchanges/r<N>-e<M>.meta.json`
 *     (each citing its `exchangeId`); `exchanges/r<N>.call.json` names the tool call that ran it. Without the call
 *     sidecar the round still resolves to its exchanges (`call_sidecar_absent`); a relayed round (`toolCallId: null`) resolves as `relayed`.
 *   - `visitId <-> exchangeId`: a browser visit is `browser/<visitId>.jsonl`; `browser/<visitId>.meta.json` names its
 *     exchanges. Without the meta sidecar the visit resolves to its frame count only (`meta_sidecar_absent`).
 *   - `visitId -> toolCallId`: derived, never read from the visit sidecar (its writer records no tool call). A visit
 *     belongs to every tool call whose round archived one of the visit's exchange ids (`exchangeIds` shared between
 *     `browser/<visitId>.meta.json` and `exchanges/r<N>-e<M>.meta.json`, round -> call via `r<N>.call.json`).
 *   - Counterfactual `why`: the run's kernel-input snapshots through the UNCHANGED diagnostic analyzer
 *     (`analyzeCounterfactuals` / `rejectTuplesFromSnapshots`), the same calls `scripts/kovo-why.ts` native KIS mode
 *     makes; no oracle logic lives here.
 *
 * A present-but-malformed sidecar is reported as `*_invalid` with its reason, never silently treated as absent.
 */
import { join } from 'node:path'
import type { DatabaseSync } from 'node:sqlite'
import {
  analyzeCounterfactuals,
  rejectTuplesFromSnapshots,
  type CounterfactualStats,
} from '../verify/diagnostics/counterfactual-diff.ts'
import {
  jsonlFrameCount,
  listScratchDir,
  readKisSnapshots,
  readSidecar,
  type SidecarRead,
} from './run-db.ts'
import type {
  ExchangeDiff,
  ExchangeRecord,
  JsonColumn,
  RoundCallSidecar,
  RoundLink,
  ScratchJoins,
  ScratchScope,
  SessionRead,
  ToolCallJoin,
  VisitLink,
  VisitMetaSidecar,
  WhyFilter,
  WhyResult,
} from './types.ts'

const EXCHANGES_SUBDIR = 'exchanges'
const BROWSER_SUBDIR = 'browser'
const ROUND_FILE_SUFFIXES = ['.js', '.call.json'] as const
const ARCHIVE_META_SUFFIX = '.meta.json'
const ARCHIVE_INDEX_SEP = '-e'
const VISIT_FILE_SUFFIX = '.jsonl'

type Rec = Record<string, unknown>
const isRec = (v: unknown): v is Rec => v !== null && typeof v === 'object' && !Array.isArray(v)
const isDecimal = (s: string): boolean => s !== '' && [...s].every(c => c >= '0' && c <= '9')

/**
 * Host-written explore archive file name (`run-artifacts.ts` layout) -> round + archive index: `r<N>.js` (script) and
 * `r<N>.call.json` (call sidecar) carry `index: null`; `r<N>-e<M>.meta.json` carries `index: M`; anything else is `null`.
 */
function roundFileOf(
  name: string,
): { readonly round: number; readonly index: number | null } | null {
  if (!name.startsWith('r')) return null
  for (const suffix of ROUND_FILE_SUFFIXES) {
    const n = name.endsWith(suffix) ? name.slice(1, -suffix.length) : ''
    if (isDecimal(n)) return { round: Number(n), index: null }
  }
  if (!name.endsWith(ARCHIVE_META_SUFFIX)) return null
  const [n = '', m = '', ...rest] = name
    .slice(1, -ARCHIVE_META_SUFFIX.length)
    .split(ARCHIVE_INDEX_SEP)
  return rest.length === 0 && isDecimal(n) && isDecimal(m)
    ? { round: Number(n), index: Number(m) }
    : null
}
const isStringArray = (v: unknown): v is string[] =>
  Array.isArray(v) && v.every(x => typeof x === 'string')

function parseCallSidecar(
  read: Extract<SidecarRead, { kind: 'parsed' }>,
): RoundCallSidecar | string {
  const v = read.value
  if (!isRec(v)) return 'not a JSON object'
  if (v.toolCallId !== null && (typeof v.toolCallId !== 'string' || v.toolCallId === ''))
    return 'toolCallId is neither a non-empty string nor null'
  if (typeof v.sessionId !== 'string' || v.sessionId === '') return 'missing sessionId'
  return { toolCallId: v.toolCallId, sessionId: v.sessionId }
}

function parseVisitMeta(
  read: Extract<SidecarRead, { kind: 'parsed' }>,
  visitId: string,
): VisitMetaSidecar | string {
  const v = read.value
  if (!isRec(v)) return 'not a JSON object'
  if (v.visitId !== visitId) return 'visitId does not match file name'
  if (!isStringArray(v.exchangeIds)) return 'exchangeIds is not a string array'
  return { visitId, exchangeIds: v.exchangeIds }
}

/** Every explore round of one worker scratch root, in round order, keyed by that root. */
function readRounds(scratchRoot: string): { rounds: RoundLink[]; malformedArchiveMetas: number } {
  const dir = join(scratchRoot, EXCHANGES_SUBDIR)
  const archives = new Map<number, Array<{ index: number; exchangeId: string }>>()
  let malformedArchiveMetas = 0
  for (const name of listScratchDir(dir)) {
    const file = roundFileOf(name)
    if (file === null) continue
    const list = archives.get(file.round) ?? []
    archives.set(file.round, list)
    if (file.index === null) continue
    const meta = readSidecar(join(dir, name))
    if (meta.kind === 'parsed' && isRec(meta.value) && typeof meta.value.exchangeId === 'string') {
      list.push({ index: file.index, exchangeId: meta.value.exchangeId })
    } else malformedArchiveMetas += 1
  }
  const rounds = [...archives]
    .sort(([a], [b]) => a - b)
    .map(([round, list]): RoundLink => {
      const exchangeIds = list.sort((a, b) => a.index - b.index).map(e => e.exchangeId)
      const at = { scratchRoot, round, exchangeIds }
      const call = readSidecar(join(dir, `r${round}.call.json`))
      if (call.kind === 'absent') return { kind: 'call_sidecar_absent', ...at }
      if (call.kind === 'malformed')
        return { kind: 'call_sidecar_invalid', ...at, reason: 'malformed JSON' }
      const parsed = parseCallSidecar(call)
      if (typeof parsed === 'string') return { kind: 'call_sidecar_invalid', ...at, reason: parsed }
      return parsed.toolCallId === null
        ? { kind: 'relayed', ...at }
        : { kind: 'linked', scratchRoot, round, toolCallId: parsed.toolCallId, exchangeIds }
    })
  return { rounds, malformedArchiveMetas }
}

/** Every browser visit of one worker scratch root, in visit-id order, keyed by that root. */
function readVisits(scratchRoot: string): VisitLink[] {
  const dir = join(scratchRoot, BROWSER_SUBDIR)
  return listScratchDir(dir)
    .filter(name => name.endsWith(VISIT_FILE_SUFFIX))
    .map((name): VisitLink => {
      const visitId = name.slice(0, -VISIT_FILE_SUFFIX.length)
      const at = { scratchRoot, visitId, frames: jsonlFrameCount(join(dir, name)) }
      const meta = readSidecar(join(dir, `${visitId}.meta.json`))
      if (meta.kind === 'absent') return { kind: 'meta_sidecar_absent', ...at }
      if (meta.kind === 'malformed')
        return { kind: 'meta_sidecar_invalid', ...at, reason: 'malformed JSON' }
      const parsed = parseVisitMeta(meta, visitId)
      return typeof parsed === 'string'
        ? { kind: 'meta_sidecar_invalid', ...at, reason: parsed }
        : { kind: 'linked', ...at, exchangeIds: parsed.exchangeIds }
    })
}

export function readScratchJoins(scope: ScratchScope): ScratchJoins {
  switch (scope.kind) {
    case 'db_only':
      return { rounds: [], visits: [], malformedArchiveMetas: 0 }
    case 'scratch': {
      const perRoot = scope.roots.map(root => ({ ...readRounds(root), visits: readVisits(root) }))
      return {
        rounds: perRoot.flatMap(r => r.rounds),
        visits: perRoot.flatMap(r => r.visits),
        malformedArchiveMetas: perRoot.reduce((n, r) => n + r.malformedArchiveMetas, 0),
      }
    }
  }
}

const visitExchangeIds = (v: VisitLink): readonly string[] =>
  v.kind === 'linked' ? v.exchangeIds : []
const roundToolCallId = (r: RoundLink): string | null => (r.kind === 'linked' ? r.toolCallId : null)

/** Rounds / visits citing one exchange id. */
export function joinsForExchange(
  joins: ScratchJoins,
  exchangeId: string,
): Pick<ScratchJoins, 'rounds' | 'visits'> {
  return {
    rounds: joins.rounds.filter(r => r.exchangeIds.includes(exchangeId)),
    visits: joins.visits.filter(v => visitExchangeIds(v).includes(exchangeId)),
  }
}

/**
 * One tool call resolved to its session turn, the rounds its `r<N>.call.json` sidecars attribute to it, and the visits
 * sharing an exchange id with one of those rounds.
 */
export function joinToolCall(
  session: SessionRead,
  joins: ScratchJoins,
  toolCallId: string,
): ToolCallJoin {
  const rounds = joins.rounds.filter(r => roundToolCallId(r) === toolCallId)
  const roundExchangeIds = new Set(rounds.flatMap(r => r.exchangeIds))
  const turn =
    session.kind === 'read'
      ? session.turns.find(t => t.toolCalls.some(c => c.id === toolCallId))
      : undefined
  return {
    toolCallId,
    turn:
      turn === undefined ? { kind: 'not_found', id: toolCallId } : { kind: 'found', value: turn },
    rounds,
    visits: joins.visits.filter(v => visitExchangeIds(v).some(id => roundExchangeIds.has(id))),
  }
}

/**
 * Counterfactual `why` for one run: `scripts/kovo-why.ts` native KIS semantics over the same analyzer calls, run only
 * on the snapshots `filter` selects (the filter is applied in SQL, before any decode or counterfactual evaluation).
 */
export function whyForRun(db: DatabaseSync, runId: string, filter: WhyFilter): WhyResult {
  const { snapshots, invalid, matchedRows } = readKisSnapshots(db, runId, filter)
  let analysis: CounterfactualStats | undefined
  const unlocks = analyzeCounterfactuals(snapshots, stats => {
    analysis = stats
  })
  if (analysis === undefined) throw new Error('analyzeCounterfactuals reported no stats')
  return {
    runId,
    filter,
    matchedRows,
    snapshots: snapshots.length,
    invalidSnapshots: invalid,
    analysis,
    unlocks,
    rejectTuples: rejectTuplesFromSnapshots(snapshots),
  }
}

/** Lower-cased header name -> value of a JSON header column (`{}` for a non-object column). */
function headerMap(col: JsonColumn): Map<string, string> {
  const out = new Map<string, string>()
  if (col.kind !== 'json' || !isRec(col.value)) return out
  for (const [k, v] of Object.entries(col.value))
    out.set(k.toLowerCase(), typeof v === 'string' ? v : JSON.stringify(v))
  return out
}

/** Field-level differential `a` -> `b` of two recorded exchanges. */
export function diffExchanges(a: ExchangeRecord, b: ExchangeRecord): ExchangeDiff {
  const ha = headerMap(a.responseHeaders)
  const hb = headerMap(b.responseHeaders)
  const sorted = (xs: Iterable<string>): string[] => [...xs].sort()
  return {
    a: a.exchangeId,
    b: b.exchangeId,
    status: { a: a.status, b: b.status, same: a.status === b.status },
    persona: { a: a.persona, b: b.persona, same: a.persona === b.persona },
    target: {
      same: a.method === b.method && a.origin === b.origin && a.pathAndQuery === b.pathAndQuery,
    },
    bodySame: a.bodySha256 === b.bodySha256,
    responseHeaders: {
      added: sorted([...hb.keys()].filter(k => !ha.has(k))),
      removed: sorted([...ha.keys()].filter(k => !hb.has(k))),
      changed: sorted([...ha.keys()].filter(k => hb.has(k) && hb.get(k) !== ha.get(k))),
    },
  }
}
