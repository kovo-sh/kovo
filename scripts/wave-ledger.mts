#!/usr/bin/env node
/**
 * wave-ledger — deterministic cross-room wave-completion ledger (HOST-BOOKKEEPING-AUTOMATIONS: c).
 *
 * A room registers a multi-stream wave once; any later session (post-compaction, other room) asks the ledger whether
 * every stream has landed on the main ref instead of re-deriving it from memory. A wave is `WAVE_COMPLETE` only when
 * 100% of its streams landed on `--main-ref` (default `origin/main`), judged ONLY by the landed-on-main primitive
 * (scripts/lib/landed-on-main.mts; QA bug-hunt 4763d4c57): the current tip of `origin/agents/<stream>` (else local
 * `agents/<stream>`, else the merge train's recorded tips for that branch, newest first) landed by merge,
 * fast-forward, or a MERGED train record for that exact tip, with >= 1 own commit, and was committed no earlier than
 * the wave's `registeredAt` (stream names are reused across waves: an old landed tip or merge subject never counts).
 * The landing sha is that tip. Anything else stays pending (fail closed: never a false `WAVE_COMPLETE`). Git or
 * merge-train queue read failures exit 1.
 *
 *   node scripts/wave-ledger.mts register --wave <id> --room <slug> --streams <csv> [--note <text>]
 *   node scripts/wave-ledger.mts approve --wave <id> --plan <plan.json> --by <approver>
 *   node scripts/wave-ledger.mts status [--repo <dir>] [--main-ref <ref>] [--json]   read-only evaluation
 *   node scripts/wave-ledger.mts check  [--repo <dir>] [--main-ref <ref>] [--json]   evaluation + persist completion
 *   node scripts/wave-ledger.mts mark-replied --wave <id> [--repo <dir>] [--main-ref <ref>]
 *   common: [--state <path>]   (default `${KOVO_STATE_DIR:-~/.config/kovo}/wave-ledger.json`)
 *
 * Output lines (replied waves are never re-alerted): `WAVE_COMPLETE <wave> room=<slug> shas=<sha,…>` (stream order)
 * and `WAVE_PENDING <wave> landed=<k>/<n> room=<slug> missing=<stream,…>`.
 * The ledger is written atomically (same-dir temp + fsync + rename, mode 0600) under an owner-checked file lock;
 * a malformed ledger fails closed instead of being reset. Exit: 0 ok, 1 error / refused, 2 usage.
 *
 * Auto-launch (META-AND-BL-COACHING: a): `approve` attaches an operator-approved launch plan (`deps` waves + one
 * `{brief, lease, model, allowKernel, ...dispatch fields}` job per stream). The coord-backlog drainer launches an approved wave's
 * unlaunched, unlanded streams once every dependency wave has landed (`launchableJobs`), recording each launch
 * (`markLaunched`) under this ledger's lock. A wave without a plan is never auto-launched.
 */
import { randomUUID } from 'node:crypto'
import {
  closeSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  writeSync,
} from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import { withFileLockSync } from './lib/file-lock.mts'
import { resolveKovoStateDir } from './lib/kovo-state-dir.mts'
import { isWaveLaunchJob, waveLaunchJobProblem } from './lib/wave-launch-job.mts'
import type { WaveLaunchJob } from './lib/wave-launch-job.mts'
import {
  type LandedVia,
  LandedOnMainGitError,
  type LandingRecord,
  landedOnMain,
  readTrainLandingRecords,
  spawnGitRun,
  trainQueueFile,
} from './lib/landed-on-main.mts'

const TAG = 'wave-ledger'
export const WAVE_LEDGER_FILE = 'wave-ledger.json'
export const DEFAULT_MAIN_REF = 'origin/main'
const LEDGER_LOCK = Object.freeze({
  staleMs: 10_000,
  timeoutMs: 5_000,
  retryMs: 5,
  label: TAG,
  busyCode: 'EWAVELEDGERLOCKBUSY',
})
/** Identifier grammar for wave ids, room slugs and stream names (git-ref safe; never starts with `-`). */
const ID_RE = /^[A-Za-z0-9][A-Za-z0-9._/:-]*$/
const SHA_RE = /^[0-9a-f]{40,64}$/

export interface WaveEntry {
  wave: string
  room: string
  streams: string[]
  note: string | null
  registeredAt: string
  updatedAt: string
  /** First check that saw every stream landed (null while pending). */
  completedAt: string | null
  /** Landing shas in `streams` order, refreshed by every completing check. */
  shas: string[] | null
  repliedAt: string | null
  /** Operator-approved auto-launch plan (`approve`); null = bookkeeping only, never auto-launched. */
  launch: WaveLaunch | null
}

/** The models council-to-wave-ledger's blueprint compiler emits (a ledger plan accepts any dispatch model). */
export const WAVE_JOB_MODELS = ['opus', 'sol-fast'] as const
export type WaveJobModel = (typeof WAVE_JOB_MODELS)[number]
/** One approved stream (lib/wave-launch-job.mts): brief, lease, any dispatch model, kernel flag, dispatch fields. */
export type { WaveLaunchJob }
export interface WaveLaunch {
  approvedBy: string
  /** Plan version: re-approving replaces it, and a drainer claim taken against an older plan is refused. */
  approvedAt: string
  /** Wave ids that must be complete (every stream landed on the main ref) before any stream launches. */
  deps: string[]
  /** Keyed by stream; exactly the wave's `streams`. */
  jobs: Record<string, WaveLaunchJob>
  /** stream -> ISO time the backlog drainer dispatched it (never relaunched while present). */
  launched: Record<string, string>
}

export interface WaveLedger {
  version: 1
  waves: Record<string, WaveEntry>
}

export type StreamLanding =
  | {
      readonly stream: string
      readonly landed: true
      readonly sha: string
      readonly via: LandedVia
    }
  | { readonly stream: string; readonly landed: false }

/** Injected git boundary: one stream's landing on the main ref by a tip committed at/after `since` (ISO). */
export type StreamLookup = (stream: string, since: string) => StreamLanding

export type WaveEvaluation =
  | {
      readonly kind: 'complete'
      readonly wave: string
      readonly room: string
      readonly streams: readonly string[]
      readonly shas: readonly string[]
      readonly landings: readonly StreamLanding[]
    }
  | {
      readonly kind: 'pending'
      readonly wave: string
      readonly room: string
      readonly streams: readonly string[]
      readonly landed: number
      readonly total: number
      readonly missing: readonly string[]
    }
  | {
      readonly kind: 'replied'
      readonly wave: string
      readonly room: string
      readonly repliedAt: string
    }

export class WaveLedgerError extends Error {
  readonly code: string

  constructor(code: string, message: string) {
    super(`${code}: ${message}`)
    this.name = 'WaveLedgerError'
    this.code = code
  }
}

function assertId(kind: string, value: string): void {
  if (!ID_RE.test(value))
    throw new WaveLedgerError(
      'WAVE_LEDGER_BAD_ID',
      `${kind} ${JSON.stringify(value)} is not a valid identifier`,
    )
}

/** `--streams` CSV → trimmed, de-duplicated stream names (an `agents/` prefix is accepted and dropped). */
export function parseStreamsCsv(csv: string): string[] {
  const out: string[] = []
  for (const raw of csv.split(',')) {
    const name = raw.trim().replace(/^agents\//, '')
    if (!name) continue
    assertId('stream', name)
    if (!out.includes(name)) out.push(name)
  }
  if (out.length === 0)
    throw new WaveLedgerError('WAVE_LEDGER_NO_STREAMS', '--streams names no stream')
  return out
}

export const emptyLedger = (): WaveLedger => ({ version: 1, waves: {} })

const isStr = (v: unknown): v is string => typeof v === 'string'
const isNullableStr = (v: unknown): v is string | null => v === null || isStr(v)

const isRecord = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

/** A launch plan covers exactly `streams`; `launched` names only those streams. */
function validLaunch(l: unknown, streams: readonly string[]): l is WaveLaunch {
  if (!isRecord(l) || !isRecord(l.jobs) || !isRecord(l.launched)) return false
  const jobs = l.jobs
  const keys = Object.keys(jobs)
  return (
    isStr(l.approvedBy) &&
    l.approvedBy.trim() !== '' &&
    isStr(l.approvedAt) &&
    Array.isArray(l.deps) &&
    l.deps.every(d => isStr(d) && ID_RE.test(d)) &&
    keys.length === streams.length &&
    streams.every(s => isWaveLaunchJob(jobs[s])) &&
    Object.entries(l.launched).every(([s, at]) => streams.includes(s) && isStr(at))
  )
}

function validEntry(id: string, e: unknown): e is WaveEntry {
  if (!e || typeof e !== 'object') return false
  const w = e as Record<string, unknown>
  const streams = Array.isArray(w.streams) && w.streams.every(isStr) ? w.streams : []
  return (
    w.wave === id &&
    isStr(w.room) &&
    Array.isArray(w.streams) &&
    w.streams.length > 0 &&
    w.streams.every(isStr) &&
    isNullableStr(w.note) &&
    isStr(w.registeredAt) &&
    isStr(w.updatedAt) &&
    isNullableStr(w.completedAt) &&
    (w.shas === null || (Array.isArray(w.shas) && w.shas.every(s => isStr(s) && SHA_RE.test(s)))) &&
    isNullableStr(w.repliedAt) &&
    (w.launch === undefined || w.launch === null || validLaunch(w.launch, streams))
  )
}

/** Strict parse: any schema violation throws (a corrupt ledger is never silently reset). */
export function parseLedger(text: string, label: string): WaveLedger {
  let doc: unknown
  try {
    doc = JSON.parse(text)
  } catch (err) {
    throw new WaveLedgerError('WAVE_LEDGER_MALFORMED', `${label}: ${(err as Error).message}`)
  }
  const d = doc as Partial<WaveLedger> | null
  if (!d || d.version !== 1 || !d.waves || typeof d.waves !== 'object' || Array.isArray(d.waves))
    throw new WaveLedgerError('WAVE_LEDGER_MALFORMED', `${label}: expected {version:1,waves:{}}`)
  for (const [id, entry] of Object.entries(d.waves))
    if (!validEntry(id, entry))
      throw new WaveLedgerError(
        'WAVE_LEDGER_MALFORMED',
        `${label}: wave ${JSON.stringify(id)} is malformed`,
      )
  // Ledgers written before launch plans existed carry no `launch`: they are bookkeeping-only waves.
  const waves: Record<string, WaveEntry> = {}
  for (const [id, entry] of Object.entries(d.waves))
    waves[id] = { ...entry, launch: entry.launch ?? null }
  return { version: 1, waves }
}

export function defaultLedgerPath(env: Record<string, string | undefined> = process.env): string {
  return join(resolveKovoStateDir(env), WAVE_LEDGER_FILE)
}

export function loadLedger(path: string): WaveLedger {
  let text: string
  try {
    text = readFileSync(path, 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return emptyLedger()
    throw err
  }
  return parseLedger(text, path)
}

/** Atomic publish: same-directory temp (mode 0600, O_EXCL) + fsync + rename. */
export function saveLedger(path: string, ledger: WaveLedger): void {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
  const tmp = join(dirname(path), `.${WAVE_LEDGER_FILE}.${randomUUID()}.tmp`)
  const fd = openSync(tmp, 'wx', 0o600)
  try {
    try {
      writeSync(fd, `${JSON.stringify(ledger, null, 2)}\n`)
      fsyncSync(fd)
    } finally {
      closeSync(fd)
    }
    renameSync(tmp, path)
  } catch (err) {
    rmSync(tmp, { force: true })
    throw err
  }
}

/** Read-modify-write under the ledger lock; returns the ledger that was written. */
export function updateLedger(path: string, fn: (fresh: WaveLedger) => WaveLedger): WaveLedger {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
  return withFileLockSync(
    path,
    () => {
      const next = fn(loadLedger(path))
      saveLedger(path, next)
      return next
    },
    LEDGER_LOCK,
  )
}

const sameStreams = (a: readonly string[], b: readonly string[]): boolean =>
  a.length === b.length && a.every((s, i) => s === b[i])

/**
 * Idempotent register: same streams keep completion/reply state; a changed stream list resets it. The freshness
 * anchor survives only an extension (every old stream kept): a list dropping a stream reuses the wave id for other
 * work, and an old `registeredAt` would credit old landings of its streams (QA 05f8bdf44).
 */
export function registerWave(
  ledger: WaveLedger,
  input: { wave: string; room: string; streams: readonly string[]; note?: string | null },
  at: string,
): WaveLedger {
  assertId('wave', input.wave)
  assertId('room', input.room)
  if (input.streams.length === 0) throw new WaveLedgerError('WAVE_LEDGER_NO_STREAMS', 'no streams')
  for (const s of input.streams) assertId('stream', s)
  const next = structuredClone(ledger)
  const prev = next.waves[input.wave]
  const keep = prev !== undefined && sameStreams(prev.streams, input.streams)
  next.waves[input.wave] = {
    wave: input.wave,
    room: input.room,
    streams: [...input.streams],
    note: input.note !== undefined ? input.note : (prev?.note ?? null),
    registeredAt:
      prev !== undefined && prev.streams.every(s => input.streams.includes(s))
        ? prev.registeredAt
        : at,
    updatedAt: at,
    completedAt: keep ? prev.completedAt : null,
    shas: keep ? prev.shas : null,
    repliedAt: keep ? prev.repliedAt : null,
    // A changed stream list voids the approved plan (it no longer covers exactly these streams).
    launch: keep ? prev.launch : null,
  }
  return next
}

/** `approve --plan <file>` body: deps + one job per wave stream (approval identity comes from `--by`). */
export function parseLaunchPlan(
  text: string,
  label: string,
): { deps: string[]; jobs: Record<string, WaveLaunchJob> } {
  let doc: unknown
  try {
    doc = JSON.parse(text)
  } catch (err) {
    throw new WaveLedgerError('WAVE_LEDGER_BAD_PLAN', `${label}: ${(err as Error).message}`)
  }
  if (!isRecord(doc) || !Array.isArray(doc.deps) || !isRecord(doc.jobs))
    throw new WaveLedgerError('WAVE_LEDGER_BAD_PLAN', `${label}: expected {deps:[],jobs:{}}`)
  for (const dep of doc.deps) assertId('dep', String(dep))
  for (const [stream, job] of Object.entries(doc.jobs)) {
    const problem = waveLaunchJobProblem(job)
    if (problem)
      throw new WaveLedgerError(
        'WAVE_LEDGER_BAD_PLAN',
        `${label}: job ${JSON.stringify(stream)}: ${problem}`,
      )
  }
  return { deps: doc.deps as string[], jobs: doc.jobs as Record<string, WaveLaunchJob> }
}

/** Approve (or re-approve) a registered wave's launch plan; streams already launched stay launched. */
export function approveWave(
  ledger: WaveLedger,
  wave: string,
  plan: { deps: readonly string[]; jobs: Record<string, WaveLaunchJob> },
  by: string,
  at: string,
): WaveLedger {
  const entry = ledger.waves[wave]
  if (!entry)
    throw new WaveLedgerError(
      'WAVE_LEDGER_UNKNOWN_WAVE',
      `wave ${JSON.stringify(wave)} is not registered`,
    )
  if (!by.trim()) throw new WaveLedgerError('WAVE_LEDGER_BAD_PLAN', 'an approval needs --by')
  if (plan.deps.includes(wave))
    throw new WaveLedgerError('WAVE_LEDGER_BAD_PLAN', `wave ${wave} depends on itself`)
  const launch: WaveLaunch = {
    approvedBy: by,
    approvedAt: at,
    deps: [...plan.deps],
    jobs: structuredClone(plan.jobs),
    launched: { ...entry.launch?.launched },
  }
  if (!validLaunch(launch, entry.streams))
    throw new WaveLedgerError(
      'WAVE_LEDGER_BAD_PLAN',
      `wave ${wave}: plan jobs must be exactly its streams (${entry.streams.join(',')})`,
    )
  const next = structuredClone(ledger)
  next.waves[wave] = { ...next.waves[wave], updatedAt: at, launch }
  return next
}

/** A stream the drainer may launch now (`approvedAt` pins the plan version it was read from). */
export interface WaveReadyJob {
  readonly wave: string
  readonly stream: string
  readonly approvedAt: string
  readonly job: WaveLaunchJob
}
/** An approved wave held back: a dependency is unknown or has not fully landed. */
export interface WaveHold {
  readonly wave: string
  readonly reason: 'unknown-dep' | 'deps-pending'
  readonly deps: readonly string[]
}

/**
 * Approved, unfinished waves whose every dependency wave has landed (complete or replied): their streams that are
 * neither launched nor already landed. Unapproved waves (no `launch`) never appear. Deterministic order.
 */
export function launchableJobs(
  ledger: WaveLedger,
  lookup: StreamLookup,
): { ready: WaveReadyJob[]; held: WaveHold[] } {
  const landing = new Map<string, StreamLanding>()
  const memo: StreamLookup = (stream, since) => {
    const key = `${since}\0${stream}`
    const hit = landing.get(key) ?? lookup(stream, since)
    landing.set(key, hit)
    return hit
  }
  const ready: WaveReadyJob[] = []
  const held: WaveHold[] = []
  for (const entry of orderedWaves(ledger)) {
    const { launch } = entry
    if (launch === null || entry.repliedAt !== null || entry.completedAt !== null) continue
    const unknown = launch.deps.filter(dep => ledger.waves[dep] === undefined)
    if (unknown.length) {
      held.push({ wave: entry.wave, reason: 'unknown-dep', deps: unknown })
      continue
    }
    const pending = launch.deps.filter(
      dep => evaluateWave(ledger.waves[dep], memo).kind === 'pending',
    )
    if (pending.length) {
      held.push({ wave: entry.wave, reason: 'deps-pending', deps: pending })
      continue
    }
    for (const stream of entry.streams) {
      if (launch.launched[stream] !== undefined || memo(stream, entry.registeredAt).landed) continue
      ready.push({
        wave: entry.wave,
        stream,
        approvedAt: launch.approvedAt,
        job: launch.jobs[stream],
      })
    }
  }
  return { ready, held }
}

type LaunchClaim = Pick<WaveReadyJob, 'wave' | 'stream' | 'approvedAt'>

/** Record drainer launches; refuses (throws) a claim whose plan changed or whose stream is already launched. */
export function markLaunched(
  ledger: WaveLedger,
  claims: readonly LaunchClaim[],
  at: string,
): WaveLedger {
  const next = structuredClone(ledger)
  for (const { wave, stream, approvedAt } of claims) {
    const launch = next.waves[wave]?.launch
    if (!launch || launch.approvedAt !== approvedAt || launch.jobs[stream] === undefined)
      throw new WaveLedgerError('WAVE_LEDGER_LAUNCH_STALE', `${wave}/${stream}: plan changed`)
    if (launch.launched[stream] !== undefined)
      throw new WaveLedgerError('WAVE_LEDGER_LAUNCH_STALE', `${wave}/${stream}: already launched`)
    launch.launched[stream] = at
  }
  return next
}

/** Hand launches back (a dispatch rejected before any stream started); unknown claims are ignored. */
export function releaseLaunched(ledger: WaveLedger, claims: readonly LaunchClaim[]): WaveLedger {
  const next = structuredClone(ledger)
  for (const { wave, stream } of claims) {
    const launch = next.waves[wave]?.launch
    if (launch) delete launch.launched[stream]
  }
  return next
}

export function evaluateWave(entry: WaveEntry, lookup: StreamLookup): WaveEvaluation {
  if (entry.repliedAt !== null)
    return { kind: 'replied', wave: entry.wave, room: entry.room, repliedAt: entry.repliedAt }
  const landings = entry.streams.map(s => lookup(s, entry.registeredAt))
  const missing = landings.filter(l => !l.landed).map(l => l.stream)
  if (missing.length > 0)
    return {
      kind: 'pending',
      wave: entry.wave,
      room: entry.room,
      streams: entry.streams,
      landed: landings.length - missing.length,
      total: landings.length,
      missing,
    }
  const shas = landings.map(l => (l.landed ? l.sha : ''))
  return {
    kind: 'complete',
    wave: entry.wave,
    room: entry.room,
    streams: entry.streams,
    shas,
    landings,
  }
}

/** Waves in registration order (ties by id) — deterministic output. */
export function orderedWaves(ledger: WaveLedger): WaveEntry[] {
  return Object.values(ledger.waves).sort(
    (a, b) => a.registeredAt.localeCompare(b.registeredAt) || a.wave.localeCompare(b.wave),
  )
}

export function evaluateLedger(ledger: WaveLedger, lookup: StreamLookup): WaveEvaluation[] {
  return orderedWaves(ledger).map(e => evaluateWave(e, lookup))
}

/**
 * Persist completions onto a (fresh) ledger. An evaluation is applied only while the wave still has the streams it
 * was evaluated against, so a concurrent re-register is never clobbered.
 */
export function applyEvaluations(
  ledger: WaveLedger,
  evaluations: readonly WaveEvaluation[],
  at: string,
): WaveLedger {
  const next = structuredClone(ledger)
  for (const ev of evaluations) {
    if (ev.kind !== 'complete') continue
    const entry = next.waves[ev.wave]
    if (!entry || entry.repliedAt !== null || !sameStreams(entry.streams, ev.streams)) continue
    entry.completedAt ??= at
    entry.shas = [...ev.shas]
  }
  return next
}

/** Mark a completed wave as notified; it then never appears as ready again. Throws while it is not complete. */
export function markReplied(ledger: WaveLedger, wave: string, at: string): WaveLedger {
  const entry = ledger.waves[wave]
  if (!entry)
    throw new WaveLedgerError(
      'WAVE_LEDGER_UNKNOWN_WAVE',
      `wave ${JSON.stringify(wave)} is not registered`,
    )
  if (entry.repliedAt !== null) return ledger
  if (entry.completedAt === null || entry.shas === null)
    throw new WaveLedgerError(
      'WAVE_LEDGER_NOT_COMPLETE',
      `wave ${JSON.stringify(wave)} has not completed`,
    )
  const next = structuredClone(ledger)
  next.waves[wave].repliedAt = at
  return next
}

/** Completed, not-yet-replied waves (the alert list). */
export function readyWaves(ledger: WaveLedger): WaveEntry[] {
  return orderedWaves(ledger).filter(
    e => e.completedAt !== null && e.shas !== null && e.repliedAt === null,
  )
}

/** One output line per evaluation; replied waves emit nothing (never re-alert). */
export function formatEvaluation(ev: WaveEvaluation): string | null {
  if (ev.kind === 'replied') return null
  if (ev.kind === 'complete')
    return `WAVE_COMPLETE ${ev.wave} room=${ev.room} shas=${ev.shas.join(',')}`
  return `WAVE_PENDING ${ev.wave} landed=${ev.landed}/${ev.total} room=${ev.room} missing=${ev.missing.join(',')}`
}

/**
 * Real git boundary over one repo + main ref, judged by the landed-on-main primitive. `landingRecords`: the merge
 * train's MERGED records (`readTrainLandingRecords`); their tips stand in for a branch the merge daemon deleted.
 */
export function createGitLookup(
  repo: string,
  mainRef: string,
  landingRecords: readonly LandingRecord[],
): StreamLookup {
  const run = spawnGitRun(repo)
  return (stream, since) => {
    const branch = `agents/${stream}`
    const recorded = landingRecords.filter(r => r.branch === branch).map(r => r.sha)
    const v = landedOnMain(
      {
        branch,
        tipRefs: [`refs/remotes/origin/${branch}`, `refs/heads/${branch}`, ...recorded.reverse()],
        mainRefs: [mainRef],
        landingRecords,
        witnessedTip: null,
        freshness: { kind: 'committed-since', since },
      },
      run,
    )
    if (v.kind === 'main_absent')
      throw new WaveLedgerError('WAVE_LEDGER_NO_MAIN', `${repo}: ${mainRef} does not resolve`)
    return v.kind === 'landed'
      ? { stream, landed: true, sha: v.tip, via: v.via }
      : { stream, landed: false }
  }
}

/** The merge train's MERGED landing records for `env` (an unreadable queue fails closed, exit 1). */
async function trainLandingRecords(
  env: Record<string, string | undefined>,
): Promise<readonly LandingRecord[]> {
  const file = await trainQueueFile(env)
  try {
    return readTrainLandingRecords(file)
  } catch (err) {
    throw new WaveLedgerError('WAVE_LEDGER_TRAIN_QUEUE', `${file}: ${(err as Error).message}`)
  }
}

const USAGE =
  'usage: wave-ledger.mts <register|approve|status|check|mark-replied> [--state <path>] [--repo <dir>] [--main-ref <ref>]\n' +
  '  register --wave <id> --room <slug> --streams <csv> [--note <text>]\n' +
  '  approve --wave <id> --plan <plan.json> --by <approver>   ({deps:[wave…],jobs:{<stream>:{brief,lease,model,allowKernel,…}}})\n' +
  '  status|check [--json]        mark-replied --wave <id>\n'

class UsageError extends Error {}

function required(values: Record<string, unknown>, name: string): string {
  const v = values[name]
  if (typeof v !== 'string' || !v.trim()) throw new UsageError(`--${name} is required`)
  return v.trim()
}

function evaluationJson(ev: WaveEvaluation): Record<string, unknown> {
  if (ev.kind !== 'complete') return { ...ev }
  return { ...ev, landings: ev.landings.map(l => ({ ...l })) }
}

export async function main(
  argv: readonly string[],
  env: Record<string, string | undefined> = process.env,
): Promise<number> {
  const out = (s: string) => process.stdout.write(`${s}\n`)
  let parsed
  try {
    parsed = parseArgs({
      args: [...argv],
      allowPositionals: true,
      strict: true,
      options: {
        state: { type: 'string' },
        repo: { type: 'string' },
        'main-ref': { type: 'string' },
        wave: { type: 'string' },
        room: { type: 'string' },
        streams: { type: 'string' },
        note: { type: 'string' },
        plan: { type: 'string' },
        by: { type: 'string' },
        json: { type: 'boolean', default: false },
        help: { type: 'boolean', default: false },
      },
    })
  } catch (err) {
    process.stderr.write(`${TAG}: ${(err as Error).message}\n${USAGE}`)
    return 2
  }
  const { values, positionals } = parsed
  if (values.help) {
    out(USAGE.trimEnd())
    return 0
  }
  const cmd = positionals[0]
  if (
    positionals.length !== 1 ||
    !['register', 'approve', 'status', 'check', 'mark-replied'].includes(cmd ?? '')
  ) {
    process.stderr.write(`${TAG}: expected exactly one subcommand\n${USAGE}`)
    return 2
  }
  const statePath = resolve(values.state?.trim() || defaultLedgerPath(env))
  const repo = resolve(values.repo?.trim() || process.cwd())
  const mainRef = values['main-ref']?.trim() || DEFAULT_MAIN_REF
  const now = () => new Date().toISOString()
  try {
    if (cmd === 'register') {
      const wave = required(values, 'wave')
      const room = required(values, 'room')
      const streams = parseStreamsCsv(required(values, 'streams'))
      const ledger = updateLedger(statePath, fresh =>
        registerWave(fresh, { wave, room, streams, note: values.note ?? undefined }, now()),
      )
      const e = ledger.waves[wave]
      out(`WAVE_REGISTERED ${wave} room=${e.room} streams=${e.streams.join(',')}`)
      return 0
    }
    if (cmd === 'approve') {
      const wave = required(values, 'wave')
      const by = required(values, 'by')
      const planPath = resolve(required(values, 'plan'))
      const plan = parseLaunchPlan(readFileSync(planPath, 'utf8'), planPath)
      const ledger = updateLedger(statePath, fresh => approveWave(fresh, wave, plan, by, now()))
      const launch = ledger.waves[wave].launch
      out(
        `WAVE_APPROVED ${wave} by=${by} deps=${launch?.deps.join(',') || '-'} jobs=${Object.keys(launch?.jobs ?? {}).length}`,
      )
      return 0
    }
    if (cmd === 'mark-replied') {
      const wave = required(values, 'wave')
      const snapshot = loadLedger(statePath)
      const entry = snapshot.waves[wave]
      if (!entry)
        throw new WaveLedgerError(
          'WAVE_LEDGER_UNKNOWN_WAVE',
          `wave ${JSON.stringify(wave)} is not registered`,
        )
      const ev =
        entry.repliedAt === null
          ? evaluateWave(entry, createGitLookup(repo, mainRef, await trainLandingRecords(env)))
          : null
      if (ev?.kind === 'pending') {
        out(formatEvaluation(ev) ?? '')
        throw new WaveLedgerError(
          'WAVE_LEDGER_NOT_COMPLETE',
          `wave ${JSON.stringify(wave)} has not completed`,
        )
      }
      const ledger = updateLedger(statePath, fresh =>
        markReplied(applyEvaluations(fresh, ev ? [ev] : [], now()), wave, now()),
      )
      const e = ledger.waves[wave]
      out(`WAVE_REPLIED ${wave} room=${e.room} shas=${(e.shas ?? []).join(',')}`)
      return 0
    }
    const snapshot = loadLedger(statePath)
    const pendingWork = Object.values(snapshot.waves).some(e => e.repliedAt === null)
    // Every wave replied (or none registered): evaluateWave never consults git, so no repo is required.
    const lookup: StreamLookup = pendingWork
      ? createGitLookup(repo, mainRef, await trainLandingRecords(env))
      : stream => {
          throw new WaveLedgerError('WAVE_LEDGER_INTERNAL', `unexpected lookup of ${stream}`)
        }
    const evaluations = evaluateLedger(snapshot, lookup)
    if (cmd === 'check' && evaluations.some(e => e.kind === 'complete'))
      updateLedger(statePath, fresh => applyEvaluations(fresh, evaluations, now()))
    if (values.json) {
      out(
        JSON.stringify(
          {
            ok: true,
            ledger: statePath,
            mainRef,
            ready: evaluations.filter(e => e.kind === 'complete').map(evaluationJson),
            pending: evaluations.filter(e => e.kind === 'pending').map(evaluationJson),
            replied: evaluations.filter(e => e.kind === 'replied').map(evaluationJson),
          },
          null,
          2,
        ),
      )
    } else {
      for (const ev of evaluations) {
        const line = formatEvaluation(ev)
        if (line) out(line)
      }
    }
    return 0
  } catch (err) {
    if (err instanceof UsageError) {
      process.stderr.write(`${TAG}: ${err.message}\n${USAGE}`)
      return 2
    }
    if (err instanceof WaveLedgerError || err instanceof LandedOnMainGitError) {
      process.stderr.write(`${TAG}: FAIL ${err.message}\n`)
      return 1
    }
    throw err
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  process.exitCode = await main(process.argv.slice(2))
