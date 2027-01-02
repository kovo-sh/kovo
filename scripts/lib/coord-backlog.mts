/**
 * coord-backlog (STRUCTURED-COORD-BACKLOG-QUEUE): the typed cross-room work queue `@coordinator` drains.
 *
 * Backing store: `<state>/coord-backlog.jsonl` (`resolveKovoStateDir`), one validated item per line. Every mutation
 * runs under the owner-checked `<file>.lock` (file-lock.mts) and publishes with a same-directory temp + rename, so a
 * reader never sees a torn file. A malformed line fails the read loudly (line number + reason), never an empty queue.
 *
 * A P0 of track `recall` says which defect it is (`defect`): the release check leaves out the missed findings and blocks on
 * the wrong confirmations. `addItem` refuses one that does not say it; a row from before the field may lack it.
 *
 * Pure operations (`addItem`, `claimItems`, `doneItems`, `defectItems`, `rankNext`, `compileDag`) take and return item arrays; the
 * CLI (scripts/coord-backlog.mts) wraps them in `mutateBacklog`. fleet-snapshot.mts reads `summarizeBacklog`.
 */
import { createHash } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
import { dirname, join, relative, resolve, sep } from 'node:path'
import { writeFileAtomic } from './atomic-write.mts'
import { mergeLaneFields } from './coord-backlog-merge-lane.mts'
import { moveRow, On } from './coord-backlog-row.mts'
import { withFileLockSync } from './file-lock.mts'
import { resolveKovoStateDir } from './kovo-state-dir.mts'
import type { TicketPriority } from './merge-train-priority.mts'
import { generatedRawFactsLine, touchesRawFactsScope } from './raw-facts-justification.mts'
import { WORKER_SELF_CHECK_VERIFICATION_LINE } from './worker-self-check-contract.mts'

export const BACKLOG_FILENAME = 'coord-backlog.jsonl'
export const PRIORITIES = ['p0', 'p1', 'p2', 'p3'] as const
export const URGENCIES = ['pull', 'interrupt'] as const
export const STATUSES = ['open', 'claimed', 'done'] as const
/** What is wrong, with the words a refusal explains each value by. */
const DEFECT_MEANING = {
  missed_finding: 'a real bug was not found or not confirmed',
  wrong_confirmation: 'something that is no bug was confirmed',
} as const
export type Defect = keyof typeof DEFECT_MEANING
export const DEFECTS = Object.keys(DEFECT_MEANING) as readonly Defect[]
export type Priority = (typeof PRIORITIES)[number]
export type Urgency = (typeof URGENCIES)[number]
export type Status = (typeof STATUSES)[number]

export interface BacklogInput {
  id?: string
  source: string
  track: string
  priority: Priority
  urgency: Urgency
  files: string[]
  summary: string
  ref?: string
  briefPath?: string
  allowKernel?: boolean
  /** Design-jam room awaiting this item: its last item closing marks the room's sign-off due (pending-signoffs). */
  originRoom?: string
  /** Which defect the row is about. A P0 of track `recall` must say it (`mustSayDefect`); rows from before may not. */
  defect?: Defect
}
export interface BacklogItem extends Omit<BacklogInput, 'originRoom'> {
  id: string
  /**
   * Every design-jam room awaiting this item (a dedup-merge unions the incoming `originRoom`), sorted and unique;
   * absent when no room waits. A room's sign-off is due only once every item it owns is done.
   */
  originRooms?: readonly string[]
  status: Status
  createdAt: string
  updatedAt: string
  claimedBy?: string
  landedSha?: string
  resolutionNote?: string
}
export type AddAction = 'added' | 'deduped' | 'escalated'
export interface BacklogSummary {
  total: number
  open: number
  claimed: number
  done: number
  openByTrack: Record<string, number>
}
export interface DagJob {
  stream: string
  promptFile: string
  model: string
  lease: string[]
  title: string
  why: string
  allowKernel?: true
  kernelReview?: true
  /** The merge train's lane for the fix; absent = the dispatcher's default (`mergeLaneFields`). */
  mergePriority?: TicketPriority
}
export interface CompiledDag {
  manifest: { title: string; jobs: DagJob[] }
  briefs: { path: string; text: string }[]
}

/** Validation / state-transition failure: the CLI reports it as a usage error (exit 2) and writes nothing. */
export class BacklogInputError extends Error {}

const INPUT_KEYS: readonly string[] = [
  'id',
  'source',
  'track',
  'priority',
  'urgency',
  'files',
  'summary',
  'ref',
  'briefPath',
  'allowKernel',
  'originRoom',
  'defect',
]
const STORED_KEYS: readonly string[] = [
  ...INPUT_KEYS,
  'status',
  'createdAt',
  'updatedAt',
  'claimedBy',
  'landedSha',
  'resolutionNote',
  'originRooms',
]
/** `id` doubles as the kovo-dispatch stream name (`agents/<id>`), so it obeys the dispatch STREAM_RE (no dots). */
const ID_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/
const TRACK_RE = /^[a-z0-9][a-z0-9_-]*$/
const SHA_RE = /^[0-9a-f]{7,40}$/
const GLOB_CHAR_RE = /[*?[\]{}!\\]/
const KERNEL_DIRS: readonly string[] = ['src/server/kernel/', 'src/server/proof-kernel/']
const LOCK_OPTS = {
  staleMs: 10_000,
  timeoutMs: 5_000,
  retryMs: 5,
  label: 'coord-backlog',
  busyCode: 'COORD_BACKLOG_BUSY',
}

const fail = (msg: string): never => {
  throw new BacklogInputError(msg)
}
const isObj = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
const str = (v: unknown, key: string): string =>
  typeof v === 'string' && v.trim() ? v.trim() : fail(`${key} must be a non-empty string`)
const optStr = (v: unknown, key: string): string | undefined =>
  v === undefined ? undefined : str(v, key)
const oneOf = <T extends string>(v: unknown, key: string, list: readonly T[]): T =>
  (list as readonly unknown[]).includes(v)
    ? (v as T)
    : fail(`${key} must be one of ${list.join('|')}`)

/**
 * A concrete repo-relative file path: no absolute, `.`/`..`/empty segments (so no `dir/` prefix), backslashes or glob
 * metacharacters. The one predicate a backlog row's `files[]` must meet.
 */
export function isConcreteRepoPath(f: string): boolean {
  return (
    !f.startsWith('/') &&
    !GLOB_CHAR_RE.test(f) &&
    !f.split('/').some(s => s === '' || s === '.' || s === '..')
  )
}

/** Repo-relative concrete paths only (`isConcreteRepoPath`). */
function normalizeFiles(v: unknown): string[] {
  if (!Array.isArray(v) || v.length === 0)
    fail('files must be a non-empty array of repo-relative paths')
  const out = new Set<string>()
  for (const raw of v as unknown[]) {
    const f = str(raw, 'files[]').replace(/^\.\//, '')
    if (!isConcreteRepoPath(f))
      fail(`files[] ${JSON.stringify(raw)} must be a concrete repo-relative path`)
    out.add(f)
  }
  return [...out].sort()
}

/** Validate an `add` body fail-closed (unknown keys rejected); `briefPath` resolves against `cwd`. */
export function validateInput(raw: unknown, cwd: string): BacklogInput {
  if (!isObj(raw)) return fail('backlog item must be a JSON object')
  const unknown = Object.keys(raw).filter(k => !INPUT_KEYS.includes(k))
  if (unknown.length)
    fail(`unknown key(s) ${unknown.join(', ')} (allowed: ${INPUT_KEYS.join(', ')})`)
  const track = str(raw.track, 'track')
  if (!TRACK_RE.test(track)) fail(`track ${JSON.stringify(track)} must match ${TRACK_RE}`)
  const id = optStr(raw.id, 'id')
  if (id !== undefined && !ID_RE.test(id)) fail(`id ${JSON.stringify(id)} must match ${ID_RE}`)
  if (raw.allowKernel !== undefined && typeof raw.allowKernel !== 'boolean')
    fail('allowKernel must be a boolean')
  const ref = optStr(raw.ref, 'ref')
  const brief = optStr(raw.briefPath, 'briefPath')
  const originRoom = optStr(raw.originRoom, 'originRoom')
  return {
    ...(id !== undefined ? { id } : {}),
    source: str(raw.source, 'source'),
    track,
    priority: oneOf(raw.priority, 'priority', PRIORITIES),
    urgency: oneOf(raw.urgency, 'urgency', URGENCIES),
    files: normalizeFiles(raw.files),
    summary: str(raw.summary, 'summary'),
    ...(ref !== undefined ? { ref } : {}),
    ...(brief !== undefined ? { briefPath: resolve(cwd, brief) } : {}),
    ...(raw.allowKernel === true ? { allowKernel: true } : {}),
    ...(originRoom !== undefined ? { originRoom } : {}),
    ...(raw.defect !== undefined ? { defect: oneOf(raw.defect, 'defect', DEFECTS) } : {}),
  }
}

function validateStored(raw: unknown): BacklogItem {
  if (!isObj(raw)) return fail('row must be a JSON object')
  const unknown = Object.keys(raw).filter(k => !STORED_KEYS.includes(k))
  if (unknown.length) fail(`unknown key(s) ${unknown.join(', ')}`)
  const pick = Object.fromEntries(Object.entries(raw).filter(([k]) => INPUT_KEYS.includes(k)))
  const { originRoom: legacyRoom, ...base } = validateInput(pick, '/')
  if (legacyRoom !== undefined && raw.originRooms !== undefined)
    fail('originRoom and originRooms are mutually exclusive')
  // Rows written before the room set stored one `originRoom` string; they read as a one-room set.
  const rooms =
    raw.originRooms === undefined
      ? legacyRoom === undefined
        ? []
        : [legacyRoom]
      : Array.isArray(raw.originRooms) && raw.originRooms.length
        ? raw.originRooms.map((r, n) => str(r, `originRooms[${n}]`))
        : fail('originRooms must be a non-empty array')
  const claimedBy = optStr(raw.claimedBy, 'claimedBy')
  const landedSha = optStr(raw.landedSha, 'landedSha')
  const resolutionNote = optStr(raw.resolutionNote, 'resolutionNote')
  if (landedSha !== undefined && !SHA_RE.test(landedSha)) fail('landedSha must be a hex commit sha')
  return {
    ...base,
    id: base.id ?? fail('id is required on stored rows'),
    status: oneOf(raw.status, 'status', STATUSES),
    createdAt: str(raw.createdAt, 'createdAt'),
    updatedAt: str(raw.updatedAt, 'updatedAt'),
    ...(claimedBy !== undefined ? { claimedBy } : {}),
    ...(landedSha !== undefined ? { landedSha } : {}),
    ...(resolutionNote !== undefined ? { resolutionNote } : {}),
    ...withRooms(rooms),
  }
}

/** The `originRooms` spread: the sorted unique set, or nothing when no room waits. */
const withRooms = (rooms: readonly string[]): { originRooms?: readonly string[] } =>
  rooms.length ? { originRooms: [...new Set(rooms)].sort() } : {}

/** Parse the JSONL store; any bad line throws `<file>:<line>: <reason>` (never silently dropped). */
export function parseBacklogJsonl(text: string, file: string): BacklogItem[] {
  const items: BacklogItem[] = []
  const ids = new Set<string>()
  text.split('\n').forEach((line, i) => {
    if (!line.trim()) return
    try {
      const item = validateStored(JSON.parse(line))
      if (ids.has(item.id)) fail(`duplicate id ${item.id}`)
      ids.add(item.id)
      items.push(item)
    } catch (err) {
      throw new Error(`${file}:${i + 1}: ${err instanceof Error ? err.message : String(err)}`)
    }
  })
  return items
}

export function defaultBacklogPath(env: Record<string, string | undefined>): string {
  return join(resolveKovoStateDir(env), BACKLOG_FILENAME)
}

export function readBacklog(file: string): BacklogItem[] {
  let text: string
  try {
    text = readFileSync(file, 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return []
    throw err
  }
  return parseBacklogJsonl(text, file)
}

// Whole-file publishes (store rewrites, DAG manifests, briefs) go through the shared leaf; re-exported for callers.
export { writeFileAtomic }

/** Read-modify-write under `<file>.lock`. `items: null`, or a row no reader would accept, leaves the file untouched. */
export function mutateBacklog<T>(
  file: string,
  fn: (items: BacklogItem[]) => { items: BacklogItem[] | null; result: T },
): T {
  return withFileLockSync(
    file,
    () => {
      const { items, result } = fn(readBacklog(file))
      if (items) {
        const text = items.map(i => `${JSON.stringify(i)}\n`).join('')
        // A script outside tsc can hand back something that is no row: one such line stops every reader.
        parseBacklogJsonl(text, `${file} (not written)`)
        writeFileAtomic(file, text)
      }
      return result
    },
    LOCK_OPTS,
  )
}

// The summary envelope and class ref are emitted by merge-train-failure-classes.mts.
const FAILURE_CLASS_REF = 'merge-train-failure-class:'
const FAILURE_CLASS_SUMMARY =
  /^Systemic fix: merge failure class \S+ hit \d+ branches in \d+h \((.+)\)$/

function isMergeFailureClass(i: BacklogInput): boolean {
  return (
    i.track === 'systemic' &&
    i.source === 'merge-train' &&
    (i.ref?.startsWith(FAILURE_CLASS_REF) === true || FAILURE_CLASS_SUMMARY.test(i.summary))
  )
}

function mergeFailureSignature(i: BacklogInput): string | undefined {
  const label = FAILURE_CLASS_SUMMARY.exec(i.summary)?.[1]
  // Class hashes and branch counts describe the filing. A shard number describes scheduling.
  return label
    ?.replace(/message="gate failed(?: @<host>)?; log: (?:<path>|-)"/, 'message="gate failed"')
    .replace(/\bshard\s+\d+(?:\/\d+)?\b/g, 'shard')
    .replace(/\s+/g, ' ')
    .trim()
}

function dedupKey(i: BacklogInput): string {
  if (isMergeFailureClass(i)) {
    return JSON.stringify([
      'merge-train-failure-class',
      normalizeFiles(i.files),
      mergeFailureSignature(i) ?? i.ref ?? i.summary,
    ])
  }
  return JSON.stringify([i.track, i.files, i.ref ?? i.summary])
}
const rank = (p: Priority): number => PRIORITIES.indexOf(p)

const FRICTION_SOURCE_RE = /QA friction|friction-census/i
const FRICTION_SIGNAL_RE = /\b(?:reject|proveResult):/
const FRICTION_TAG_RE = /\brecall-friction\b/

/**
 * Intake routing: a `systemic` row carrying a live-proof friction census signal (`QA friction`/`friction-census`
 * plus `reject:`/`proveResult:`, or an explicit `recall-friction` tag in summary/ref) is Lane-0 recall work, so it
 * is promoted to `track: recall`, `priority: p0`, and must say its defect like every such row: its words never say it for
 * it. Every other row (c60, merge-train, slow/flake tests, plain systemic) passes through unchanged; `preserveTrack` opts
 * out.
 */
export function classifyBacklogIntake(
  input: BacklogInput,
  { preserveTrack = false }: { preserveTrack?: boolean } = {},
): BacklogInput {
  if (preserveTrack || input.track !== 'systemic') return input
  const text = `${input.summary}\n${input.ref ?? ''}`
  const friction =
    FRICTION_TAG_RE.test(text) || (FRICTION_SOURCE_RE.test(text) && FRICTION_SIGNAL_RE.test(text))
  return friction ? { ...input, track: 'recall', priority: 'p0' } : input
}

/** A P0 of track `recall` that does not say whether it is a missed finding or a wrong confirmation. */
export const mustSayDefect = (i: Pick<BacklogInput, 'track' | 'priority' | 'defect'>): boolean =>
  i.track === 'recall' && i.priority === 'p0' && i.defect === undefined

function requireDefect(i: BacklogItem): void {
  if (!mustSayDefect(i)) return
  const values = DEFECTS.map(d => `${d} (${DEFECT_MEANING[d]})`).join(' or ')
  fail(`a p0 of track recall must say which defect it is: --defect ${values}; "defect" in --json`)
}

/** The statement of two merged rows: a wrong confirmation wins, and a statement fills a missing one. */
const mergedDefect = (a: Defect | undefined, b: Defect | undefined): Defect | undefined =>
  a === 'wrong_confirmation' || b === 'wrong_confirmation' ? 'wrong_confirmation' : (a ?? b)

/**
 * Add (or idempotently merge into the matching open/claimed row, escalating priority/urgency). Refuses a row that would end
 * as a P0 of track `recall` without its defect.
 */
export function addItem(
  items: readonly BacklogItem[],
  rawInput: BacklogInput,
  now: string,
  { preserveTrack = false }: { preserveTrack?: boolean } = {},
): { items: BacklogItem[]; item: BacklogItem; action: AddAction } {
  const input = classifyBacklogIntake(rawInput, { preserveTrack })
  const key = dedupKey(input)
  const match = items.find(i => i.status !== 'done' && dedupKey(i) === key)
  if (input.id !== undefined && items.some(i => i.id === input.id && i !== match))
    fail(`id ${input.id} is already used by a different backlog item`)
  if (match) {
    const escalate =
      rank(input.priority) < rank(match.priority) ||
      (input.urgency === 'interrupt' && match.urgency === 'pull')
    const defect = mergedDefect(match.defect, input.defect)
    const item: BacklogItem = {
      ...match,
      ...(defect === undefined ? {} : { defect }),
      priority: rank(input.priority) < rank(match.priority) ? input.priority : match.priority,
      urgency: input.urgency === 'interrupt' ? 'interrupt' : match.urgency,
      ...(match.briefPath === undefined && input.briefPath !== undefined
        ? { briefPath: input.briefPath }
        : {}),
      ...(input.allowKernel ? { allowKernel: true } : {}),
      ...withRooms([
        ...(match.originRooms ?? []),
        ...(input.originRoom === undefined ? [] : [input.originRoom]),
      ]),
      updatedAt: now,
    }
    requireDefect(item)
    return {
      items: items.map(i => (i === match ? item : i)),
      item,
      action: escalate ? 'escalated' : 'deduped',
    }
  }
  let id = input.id
  if (id === undefined) {
    const stem = `${input.track}-${createHash('sha256').update(key).digest('hex').slice(0, 10)}`
    id = stem
    for (let n = 2; items.some(i => i.id === id); n++) id = `${stem}-${n}`
    if (!ID_RE.test(id)) fail(`generated id ${id} must match ${ID_RE}; pass an explicit id`)
  }
  const { originRoom, ...rest } = input
  const item: BacklogItem = {
    ...rest,
    ...withRooms(originRoom === undefined ? [] : [originRoom]),
    id,
    status: 'open',
    createdAt: now,
    updatedAt: now,
  }
  requireDefect(item)
  return { items: [...items, item], item, action: 'added' }
}

/** Applies `step` to the named rows; an unknown id is refused. */
function changeRows(
  items: readonly BacklogItem[],
  ids: readonly string[],
  step: (item: BacklogItem) => BacklogItem,
): { items: BacklogItem[]; changed: BacklogItem[] } {
  if (ids.length === 0) fail('pass at least one backlog id')
  const known = new Set(items.map(i => i.id))
  const missing = ids.filter(id => !known.has(id))
  if (missing.length) fail(`unknown backlog id(s): ${missing.join(', ')}`)
  const want = new Set(ids)
  const changed: BacklogItem[] = []
  const next = items.map(i => {
    if (!want.has(i.id)) return i
    const out = step(i)
    changed.push(out)
    return out
  })
  return { items: next, changed }
}

/** Sends `event` to the named rows, all or none; `wanted` ends the sentence of a refusal. */
const sendRows = (
  items: readonly BacklogItem[],
  ids: readonly string[],
  event: On,
  now: string,
  wanted: string,
) =>
  changeRows(items, ids, i => {
    const moved = moveRow(i, event, now)
    if (moved.ok) return moved.value
    if (moved.error === 'already_done')
      return fail(`${i.id} is already done${i.landedSha ? ` at ${i.landedSha}` : ''}`)
    return fail(`${i.id} is ${i.status}${i.claimedBy ? ` by ${i.claimedBy}` : ''}, ${wanted}`)
  })

/** open -> claimed (re-claiming by the same claimer is a no-op; done or someone else's claim is rejected). */
export const claimItems = (
  items: readonly BacklogItem[],
  ids: readonly string[],
  by: string,
  now: string,
) => sendRows(items, ids, On.Claim({ by }), now, 'not open')

/**
 * claimed (by `by`; null = whoever holds it) -> open: hand back a claim whose stream never started or was abandoned
 * (any other state is rejected).
 */
export const releaseItems = (
  items: readonly BacklogItem[],
  ids: readonly string[],
  by: string | null,
  now: string,
) =>
  by === null
    ? sendRows(items, ids, On.ReleaseAny(), now, 'not claimed')
    : sendRows(items, ids, On.Release({ by }), now, `not claimed by ${by}`)

/** open|claimed -> done, recording `landedSha` when given (re-marking done with a different sha is rejected). */
export function doneItems(
  items: readonly BacklogItem[],
  ids: readonly string[],
  sha: string | null,
  now: string,
) {
  if (sha !== null && !SHA_RE.test(sha))
    fail(`--sha ${JSON.stringify(sha)} must be a hex commit sha`)
  return sendRows(items, ids, sha === null ? On.Finish() : On.Land({ sha }), now, 'not done')
}

/** open|claimed -> done without a landing; `why` is kept on the row. */
export const dropItem = (item: BacklogItem, why: string, now: string): BacklogItem =>
  sendRows([item], [item.id], On.Drop({ why }), now, 'not open').items[0]!

/** State which defect rows are about, whatever their status. A row that says it already stays as it is. */
export function defectItems(
  items: readonly BacklogItem[],
  ids: readonly string[],
  defect: Defect,
  now: string,
): { items: BacklogItem[] | null; stated: { id: string; was: Defect | null }[] } {
  const next = changeRows(items, ids, i =>
    i.defect === defect ? i : { ...i, defect, updatedAt: now },
  )
  const was = new Map(items.map(i => [i.id, i.defect ?? null]))
  return {
    items: next.changed.every(i => items.includes(i)) ? null : next.items,
    stated: next.changed.map(({ id }) => ({ id, was: was.get(id) ?? null })),
  }
}

/** A row closed before this landing; `landedSha` is null when it was closed without one. */
export type DoneElsewhere = { readonly id: string; readonly landedSha: string | null }

/**
 * Post-land settlement of `ids` at landing `sha`: rows not yet done move to done; a done row keeps its recorded sha,
 * and one recorded at another sha (the drainer records the branch tip, the landing bus the merge commit) is reported in
 * `doneElsewhere`, never thrown: `done` is terminal, so a retry could not clear it. Unknown ids are still rejected.
 * `items` is null when no row moved (nothing to write).
 */
export function settleLandedItems(
  items: readonly BacklogItem[],
  ids: readonly string[],
  sha: string,
  now: string,
): { items: BacklogItem[] | null; marked: string[]; doneElsewhere: DoneElsewhere[] } {
  const done = new Map(items.flatMap(i => (i.status === 'done' ? [[i.id, i] as const] : [])))
  const marked = ids.filter(id => !done.has(id))
  const doneElsewhere = ids.flatMap(id => {
    const row = done.get(id)
    return row === undefined || row.landedSha === sha
      ? []
      : [{ id, landedSha: row.landedSha ?? null }]
  })
  return {
    items: marked.length > 0 ? doneItems(items, marked, sha, now).items : null,
    marked,
    doneElsewhere,
  }
}

type GreenMain = { sha: string; committedAtMs: number }

/** Prune stale test-class filings. The newest live filing for a signature represents any older duplicates. */
export function pruneStaleMergeNoise(
  items: readonly BacklogItem[],
  {
    now,
    olderThanMs,
    greenMain,
  }: { now: string; olderThanMs: number; greenMain: GreenMain | null },
): { items: BacklogItem[] | null; result: BacklogItem[] } {
  const nowMs = Date.parse(now)
  if (!Number.isFinite(nowMs)) fail('prune requires a valid current time')
  const bySignature = new Map<string, { item: BacklogItem; lastSeen: number }>()
  const candidates = new Map<string, { key: string; lastSeen: number }>()
  for (const item of items) {
    if (item.status === 'done' || !isMergeFailureClass(item) || item.files.length !== 1) continue
    const file = item.files[0]
    const signature = mergeFailureSignature(item)
    if (
      !file.startsWith('tests/') ||
      !signature?.startsWith('status="GATE_FAILED" ') ||
      !signature.endsWith(` test=${JSON.stringify(file)}`)
    )
      continue
    const lastSeen = Math.max(Date.parse(item.createdAt), Date.parse(item.updatedAt))
    if (!Number.isFinite(lastSeen) || lastSeen > nowMs) continue
    const key = dedupKey(item)
    candidates.set(item.id, { key, lastSeen })
    const previous = bySignature.get(key)
    if (
      !previous ||
      lastSeen > previous.lastSeen ||
      (lastSeen === previous.lastSeen &&
        item.status === 'claimed' &&
        previous.item.status === 'open')
    ) {
      bySignature.set(key, { item, lastSeen })
    }
  }
  const result: BacklogItem[] = []
  const next = items.map(item => {
    const candidate = candidates.get(item.id)
    if (!candidate || item.status !== 'open' || candidate.lastSeen >= nowMs - olderThanMs)
      return item
    const representative = bySignature.get(candidate.key)?.item
    let resolutionNote: string
    if (
      greenMain &&
      candidate.lastSeen < greenMain.committedAtMs &&
      greenMain.committedAtMs <= nowMs
    ) {
      resolutionNote = `Stale merge failure class superseded by green main commit ${greenMain.sha}`
    } else if (representative && representative.id !== item.id) {
      resolutionNote = `Duplicate merge failure class for ${item.files[0]} represented by ${representative.id}`
    } else {
      return item
    }
    const closed = dropItem(item, resolutionNote, now)
    result.push(closed)
    return closed
  })
  return { items: result.length ? next : null, result }
}

export const filesMeet = (a: string, b: string): boolean =>
  a === b || a.startsWith(`${b}/`) || b.startsWith(`${a}/`)

/**
 * The next dispatchable wave: priority p0..p3, regular work before merge failure classes, then hotspot density
 * (most-contended file, ties by total), oldest `createdAt`, and id. Items are greedily
 * kept only when file-disjoint from every already-selected item, so the result can run as one parallel wave.
 */
export function rankNext(
  items: readonly BacklogItem[],
  { track = null, limit = null }: { track?: string | null; limit?: number | null } = {},
): BacklogItem[] {
  const open = items.filter(i => i.status === 'open' && (track === null || i.track === track))
  const perFile = new Map<string, number>()
  for (const i of open) for (const f of i.files) perFile.set(f, (perFile.get(f) ?? 0) + 1)
  const heat = (i: BacklogItem): [number, number] => {
    const counts = i.files.map(f => perFile.get(f) ?? 0)
    return [Math.max(...counts), counts.reduce((s, c) => s + c, 0)]
  }
  const ranked = open
    .map(i => ({ i, h: heat(i), mergeFailure: Number(isMergeFailureClass(i)) }))
    .sort(
      (a, b) =>
        rank(a.i.priority) - rank(b.i.priority) ||
        a.mergeFailure - b.mergeFailure ||
        b.h[0] - a.h[0] ||
        b.h[1] - a.h[1] ||
        a.i.createdAt.localeCompare(b.i.createdAt) ||
        a.i.id.localeCompare(b.i.id),
    )
  const picked: BacklogItem[] = []
  for (const { i } of ranked) {
    if (limit !== null && picked.length >= limit) break
    if (picked.some(p => p.files.some(f => i.files.some(g => filesMeet(f, g))))) continue
    picked.push(i)
  }
  return picked
}

const kernelItem = (i: BacklogItem): boolean =>
  i.files.some(f => KERNEL_DIRS.some(d => f.startsWith(d)))

/** The brief `compileDag` generates for an item without a `briefPath` (the drainer lints it before claiming). */
export function generatedBrief(i: BacklogItem): string {
  const kernel = kernelItem(i)
  return [
    `# Stream \`${i.id}\` (coord-backlog \`${i.track}\` · ${i.priority}/${i.urgency} · from ${i.source})`,
    '',
    '## Goal',
    i.summary,
    '',
    ...(i.files.some(touchesRawFactsScope) ? [generatedRawFactsLine('backlog'), ''] : []),
    '## Context',
    `- Backlog item \`${i.id}\` filed by ${i.source} at ${i.createdAt}.`,
    ...(i.ref ? [`- Reference: ${i.ref}`] : []),
    ...(kernel
      ? [
          '- Kernel files are leased: every commit needs a `Fixes:` trailer naming its ticket ID (R3-05 review).',
        ]
      : []),
    '',
    '## Strictly Scoped File Lease',
    ...i.files.map(f => `- \`${f}\``),
    '',
    '## Verification',
    WORKER_SELF_CHECK_VERIFICATION_LINE,
    `- On landing, the coordinator closes this item: \`node scripts/coord-backlog.mts done ${i.id} --sha <sha>\`.`,
    '',
  ].join('\n')
}

/** Repo root of this checkout (scripts/lib/ → ../..). */
const REPO_DIR = resolve(import.meta.dirname, '..', '..')

type BriefLocation = { kind: 'none' } | { kind: 'found'; path: string } | { kind: 'absent' }

/**
 * Resolve a recorded `briefPath` on this host. Pre-cutover items carry absolute paths from another host's
 * `/home/<user>/guardian/…` checkout, so the repo-relative tail is tried under this repo first.
 */
function locateBrief(recorded: string | undefined): BriefLocation {
  if (recorded === undefined) return { kind: 'none' }
  const parts = resolve(recorded).split(sep)
  const candidates: string[] = []
  if (parts[1] === 'home' && parts[3] === 'guardian' && parts.length > 4)
    candidates.push(join(REPO_DIR, ...parts.slice(4)))
  candidates.push(recorded)
  const hit = candidates.find(c => existsSync(c))
  return hit === undefined ? { kind: 'absent' } : { kind: 'found', path: hit }
}

/** The brief kovo-dispatch will read for an item: an authored file on this host, or the synthesized text. */
export type BriefSource = { kind: 'file'; path: string } | { kind: 'generated'; text: string }

/**
 * The one brief decision shared by `compileDag` and the drainer's pre-claim lint, so the lint always sees the exact
 * text the dispatcher will lint. The absent-path note never echoes the recorded path: it is another host's absolute
 * path, which the dispatcher's hardcoded-home-repo-path rule rejects (failing the whole `--dag`).
 */
export function briefSource(i: BacklogItem): BriefSource {
  const located = locateBrief(i.briefPath)
  if (located.kind === 'found') return { kind: 'file', path: located.path }
  const note =
    located.kind === 'absent'
      ? "\n> Note: this item's recorded briefPath is absent on this host; brief synthesized.\n"
      : ''
  return { kind: 'generated', text: generatedBrief(i) + note }
}

/** Compile selected items into a kovo-dispatch `--dag` manifest (+ generated briefs for items lacking one). */
export function compileDag(
  selected: readonly BacklogItem[],
  { out, briefDir, model, title }: { out: string; briefDir: string; model: string; title: string },
): CompiledDag {
  if (selected.length === 0) fail('no open, file-disjoint backlog items to compile')
  const briefs: CompiledDag['briefs'] = []
  const jobs = selected.map((i): DagJob => {
    const kernel = kernelItem(i)
    const source = briefSource(i)
    let brief: string
    if (source.kind === 'file') brief = source.path
    else {
      brief = join(resolve(briefDir), `${i.id}.md`)
      briefs.push({ path: brief, text: source.text })
    }
    return {
      stream: i.id,
      promptFile: relative(dirname(resolve(out)), brief),
      model,
      lease: [...i.files],
      title: i.summary,
      why: `coord-backlog ${i.id} from ${i.source} (${i.track} ${i.priority}/${i.urgency}${i.ref ? `, ref ${i.ref}` : ''})`,
      ...(kernel || i.allowKernel ? { allowKernel: true as const } : {}),
      ...(kernel ? { kernelReview: true as const } : {}),
      ...mergeLaneFields(i),
    }
  })
  return { manifest: { title, jobs }, briefs }
}

export function summarizeBacklog(items: readonly BacklogItem[]): BacklogSummary {
  const openByTrack: Record<string, number> = {}
  const by = (s: Status): number => items.filter(i => i.status === s).length
  for (const i of items)
    if (i.status === 'open') openByTrack[i.track] = (openByTrack[i.track] ?? 0) + 1
  return {
    total: items.length,
    open: by('open'),
    claimed: by('claimed'),
    done: by('done'),
    openByTrack,
  }
}
