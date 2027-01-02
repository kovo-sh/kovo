/**
 * Main-landing event bus (GENERALIZED-LANDING-BUS: a): ONE append-only `main-landings.jsonl` log of every commit
 * that lands on `main`, plus a declarative, non-blocking subscriber dispatcher. Files live under the merge-train queue
 * dir (`resolveMergeTrainQueueDir()`, the one resolver merge-batch announces through), so gate suites stay sandboxed.
 *
 *   - appendMainLandingEvent(): appends one closed-schema JSON line (`schemaVersion: 1`) to
 *     `<queue dir>/main-landings.jsonl` (parent dirs 0700, file mode 0600 enforced on every append).
 *   - readMainLandingEventsSince(): cursor reader for polling consumers (Foundry flywheel, North Star sync, QA
 *     bug-hunt, drainer). Malformed lines and a cursor that is no longer in the log are reported, never hidden.
 *   - dispatchMainLandingSubscribers(): matches an event against the enabled rules in
 *     `<queue dir>/main-landing-hooks.json` (or an injected list), coalesces bursts through a per-subscriber
 *     `cooldownSec` (state file `main-landing-hooks-state.json`, mode 0600) and spawns every match detached
 *     (`stdio: 'ignore'`, `unref()`) with `KOVO_LANDING_SHA` / `KOVO_LANDING_EVENT_JSON` in its env. That event carries
 *     no `changedFiles`: the kernel refuses one env string over 128 KiB (`spawn E2BIG`), so a 4,000-file landing once
 *     started no subscriber at all. The log line of that sha has them.
 *   - publishMainLanding(): append + dispatch in one fail-open call for the merge train.
 *
 * Fail-open contract: a landing already happened, so nothing here may throw into or block the producer. Every
 * failure (unwritable log, unreadable / invalid hooks file, missing subscriber binary) is returned as a typed
 * outcome and logged to stderr. The bus never waits on, or reads the exit of, a subscriber child: a spawned child is
 * fire-and-forget, so no child exit ever becomes a verdict here (scripts/lib/merge-infra-verdict.mts).
 */
import { spawn } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import {
  chmodSync,
  closeSync,
  existsSync,
  fchmodSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
  writeSync,
} from 'node:fs'
import { dirname, join } from 'node:path'
import { resolveMergeTrainQueueDir } from './kovo-state-dir.mts'

export const MAIN_LANDING_SCHEMA_VERSION = 1

export const LANDING_PRIORITIES = ['p0', 'p1', 'p2', 'p3', 'normal'] as const
export type LandingPriority = (typeof LANDING_PRIORITIES)[number]

export interface MainLandingEvent {
  readonly schemaVersion: 1
  readonly sha: string
  readonly branch: string
  readonly stream: string
  readonly priority: LandingPriority
  readonly changedFiles: readonly string[]
  readonly touchesKernel: boolean
  readonly mergedAt: string
  readonly batchId?: string
}

/** A rule criterion left out matches every event; a present list matches when ANY entry matches (rules AND). */
export interface MainLandingMatch {
  readonly priorities?: readonly LandingPriority[]
  readonly pathPrefixes?: readonly string[]
  readonly touchesKernel?: boolean
  readonly streamPrefixes?: readonly string[]
}

export interface MainLandingSubscriber {
  readonly id: string
  readonly enabled: boolean
  readonly match: MainLandingMatch
  /** argv (no shell): `command[0]` is resolved on PATH. */
  readonly command: readonly string[]
  readonly cwd?: string
  readonly cooldownSec?: number
}

/** The bus files under ONE state dir: a merge run passes its own `opts.stateDir`, never the global root. */
export interface MainLandingPaths {
  readonly logPath: string
  readonly hooksPath: string
  readonly statePath: string
}

export const mainLandingPathsIn = (stateDir: string): MainLandingPaths => ({
  logPath: join(stateDir, 'main-landings.jsonl'),
  hooksPath: join(stateDir, 'main-landing-hooks.json'),
  statePath: join(stateDir, 'main-landing-hooks-state.json'),
})

export const defaultMainLandingLogPath = (): string =>
  mainLandingPathsIn(resolveMergeTrainQueueDir()).logPath
export const defaultMainLandingHooksPath = (): string =>
  mainLandingPathsIn(resolveMergeTrainQueueDir()).hooksPath
export const defaultMainLandingHooksStatePath = (): string =>
  mainLandingPathsIn(resolveMergeTrainQueueDir()).statePath

type Parsed<T> =
  | { readonly kind: 'ok'; readonly value: T }
  | { readonly kind: 'invalid'; readonly detail: string }
const ok = <T,>(value: T): Parsed<T> => ({ kind: 'ok', value })
const invalid = (detail: string): Parsed<never> => ({ kind: 'invalid', detail })

const isRecord = (v: unknown): v is Readonly<Record<string, unknown>> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
const isNonEmptyString = (v: unknown): v is string => typeof v === 'string' && v.length > 0
const isPriority = (v: unknown): v is LandingPriority =>
  typeof v === 'string' && (LANDING_PRIORITIES as readonly string[]).includes(v)

function unknownKeys(o: Readonly<Record<string, unknown>>, allowed: readonly string[]): string[] {
  return Object.keys(o).filter(k => !allowed.includes(k))
}

/** Non-empty list of non-empty strings (an empty list is an illegal rule: it could never match). */
function stringList(v: unknown, field: string): Parsed<readonly string[]> {
  if (!Array.isArray(v) || v.length === 0 || !v.every(isNonEmptyString)) {
    return invalid(`${field} must be a non-empty array of non-empty strings`)
  }
  return ok(v)
}

const EVENT_KEYS = [
  'schemaVersion',
  'sha',
  'branch',
  'stream',
  'priority',
  'changedFiles',
  'touchesKernel',
  'mergedAt',
  'batchId',
] as const

/** Closed-schema decode of one log line / producer body (unknown keys are rejected). */
export function parseMainLandingEvent(value: unknown): Parsed<MainLandingEvent> {
  if (!isRecord(value)) return invalid('event is not an object')
  const extra = unknownKeys(value, EVENT_KEYS)
  if (extra.length > 0) return invalid(`unknown event key(s): ${extra.join(', ')}`)
  if (value.schemaVersion !== MAIN_LANDING_SCHEMA_VERSION) {
    return invalid(
      `schemaVersion ${JSON.stringify(value.schemaVersion)} is not ${MAIN_LANDING_SCHEMA_VERSION}`,
    )
  }
  for (const k of ['sha', 'branch', 'stream', 'mergedAt'] as const) {
    if (!isNonEmptyString(value[k])) return invalid(`${k} must be a non-empty string`)
  }
  if (!isPriority(value.priority))
    return invalid(`priority must be one of ${LANDING_PRIORITIES.join('|')}`)
  const files = value.changedFiles
  if (!Array.isArray(files) || !files.every(isNonEmptyString)) {
    return invalid('changedFiles must be an array of non-empty strings')
  }
  if (typeof value.touchesKernel !== 'boolean') return invalid('touchesKernel must be a boolean')
  if (Number.isNaN(Date.parse(value.mergedAt as string)))
    return invalid('mergedAt is not an ISO timestamp')
  if (value.batchId !== undefined && !isNonEmptyString(value.batchId)) {
    return invalid('batchId must be a non-empty string when present')
  }
  const event: MainLandingEvent = {
    schemaVersion: 1,
    sha: value.sha as string,
    branch: value.branch as string,
    stream: value.stream as string,
    priority: value.priority,
    changedFiles: files,
    touchesKernel: value.touchesKernel,
    mergedAt: value.mergedAt as string,
    ...(value.batchId === undefined ? {} : { batchId: value.batchId }),
  }
  return ok(event)
}

/** Stream name of a landing branch: `agents/<stream>` -> `<stream>`, any other ref is its own stream. */
export function streamOfBranch(branch: string): string {
  return branch.startsWith('agents/') ? branch.slice('agents/'.length) : branch
}

function ensurePrivateDir(dir: string): void {
  mkdirSync(dir, { recursive: true, mode: 0o700 })
}

/**
 * Appends one JSON line with a single O_APPEND write (concurrent appenders never interleave inside a line) and
 * re-asserts mode 0600 on the fd, so a log created by an older writer with a looser umask is tightened too.
 * Throws on an invalid event or an IO failure; publishMainLanding() is the fail-open wrapper.
 */
export function appendMainLandingEvent(
  event: MainLandingEvent,
  logPath = defaultMainLandingLogPath(),
): void {
  const decoded = parseMainLandingEvent(event)
  if (decoded.kind === 'invalid')
    throw new TypeError(`main-landing-bus: refusing invalid event: ${decoded.detail}`)
  ensurePrivateDir(dirname(logPath))
  const fd = openSync(logPath, 'a', 0o600)
  try {
    fchmodSync(fd, 0o600)
    writeSync(fd, `${JSON.stringify(decoded.value)}\n`)
  } finally {
    closeSync(fd)
  }
}

/** `none`: no cursor given; `found`: events strictly after the LAST line carrying the cursor sha; `missing`: the
 * cursor is not in the log (rotated / foreign), so every event is returned and the consumer can tell. */
export type MainLandingCursor = 'none' | 'found' | 'missing'

export interface MainLandingTail {
  readonly events: readonly MainLandingEvent[]
  readonly cursor: MainLandingCursor
  /** 1-based line numbers that failed the closed schema (a torn write or a foreign writer); never silently dropped. */
  readonly malformedLines: readonly number[]
}

export function readMainLandingEventsSince(
  cursorSha?: string,
  logPath = defaultMainLandingLogPath(),
): MainLandingTail {
  const events: MainLandingEvent[] = []
  const malformedLines: number[] = []
  if (existsSync(logPath)) {
    const lines = readFileSync(logPath, 'utf8').split('\n')
    lines.forEach((line, i) => {
      if (line.trim() === '') return
      let raw: unknown
      try {
        raw = JSON.parse(line)
      } catch {
        malformedLines.push(i + 1) // reported below via MainLandingTail.malformedLines
        return
      }
      const decoded = parseMainLandingEvent(raw)
      if (decoded.kind === 'ok') events.push(decoded.value)
      else malformedLines.push(i + 1)
    })
  }
  if (cursorSha === undefined) return { events, cursor: 'none', malformedLines }
  const at = events.findLastIndex(e => e.sha === cursorSha)
  if (at < 0) return { events, cursor: 'missing', malformedLines }
  return { events: events.slice(at + 1), cursor: 'found', malformedLines }
}

const SUBSCRIBER_KEYS = ['id', 'enabled', 'match', 'command', 'cwd', 'cooldownSec'] as const
const MATCH_KEYS = ['priorities', 'pathPrefixes', 'touchesKernel', 'streamPrefixes'] as const

function parseMatch(v: unknown): Parsed<MainLandingMatch> {
  if (!isRecord(v)) return invalid('match must be an object')
  const extra = unknownKeys(v, MATCH_KEYS)
  if (extra.length > 0) return invalid(`unknown match key(s): ${extra.join(', ')}`)
  let match: MainLandingMatch = {}
  if (v.priorities !== undefined) {
    if (
      !Array.isArray(v.priorities) ||
      v.priorities.length === 0 ||
      !v.priorities.every(isPriority)
    ) {
      return invalid(
        `match.priorities must be a non-empty array of ${LANDING_PRIORITIES.join('|')}`,
      )
    }
    match = { ...match, priorities: v.priorities }
  }
  for (const k of ['pathPrefixes', 'streamPrefixes'] as const) {
    if (v[k] === undefined) continue
    const list = stringList(v[k], `match.${k}`)
    if (list.kind === 'invalid') return list
    match = { ...match, [k]: list.value }
  }
  if (v.touchesKernel !== undefined) {
    if (typeof v.touchesKernel !== 'boolean')
      return invalid('match.touchesKernel must be a boolean')
    match = { ...match, touchesKernel: v.touchesKernel }
  }
  return ok(match)
}

export function parseMainLandingSubscriber(value: unknown): Parsed<MainLandingSubscriber> {
  if (!isRecord(value)) return invalid('subscriber is not an object')
  const extra = unknownKeys(value, SUBSCRIBER_KEYS)
  if (extra.length > 0) return invalid(`unknown subscriber key(s): ${extra.join(', ')}`)
  if (!isNonEmptyString(value.id)) return invalid('id must be a non-empty string')
  if (typeof value.enabled !== 'boolean') return invalid(`${value.id}: enabled must be a boolean`)
  const match = parseMatch(value.match)
  if (match.kind === 'invalid') return invalid(`${value.id}: ${match.detail}`)
  const command = stringList(value.command, 'command')
  if (command.kind === 'invalid') return invalid(`${value.id}: ${command.detail}`)
  if (value.cwd !== undefined && !isNonEmptyString(value.cwd)) {
    return invalid(`${value.id}: cwd must be a non-empty string when present`)
  }
  const cd = value.cooldownSec
  if (cd !== undefined && (typeof cd !== 'number' || !Number.isFinite(cd) || cd < 0)) {
    return invalid(`${value.id}: cooldownSec must be a finite number >= 0 when present`)
  }
  return ok({
    id: value.id,
    enabled: value.enabled,
    match: match.value,
    command: command.value,
    ...(value.cwd === undefined ? {} : { cwd: value.cwd as string }),
    ...(cd === undefined ? {} : { cooldownSec: cd as number }),
  })
}

/** Where the subscriber list came from; a missing hooks file is a normal state (no subscribers configured). */
export type HooksSource =
  | { readonly kind: 'injected' }
  | { readonly kind: 'file'; readonly path: string }
  | { readonly kind: 'missing'; readonly path: string }
  | { readonly kind: 'unreadable'; readonly path: string; readonly detail: string }

export interface LoadedSubscribers {
  readonly source: HooksSource
  readonly subscribers: readonly MainLandingSubscriber[]
  /** Rules that failed the closed schema (each skipped, never guessed). */
  readonly invalid: readonly { readonly index: number; readonly detail: string }[]
}

/** Hooks file shape: `{ "subscribers": [MainLandingSubscriber, ...] }`. Each rule is decoded independently. */
export function loadMainLandingSubscribers(
  hooksPath = defaultMainLandingHooksPath(),
): LoadedSubscribers {
  if (!existsSync(hooksPath))
    return { source: { kind: 'missing', path: hooksPath }, subscribers: [], invalid: [] }
  let raw: unknown
  try {
    raw = JSON.parse(readFileSync(hooksPath, 'utf8'))
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err)
    return { source: { kind: 'unreadable', path: hooksPath, detail }, subscribers: [], invalid: [] }
  }
  if (
    !isRecord(raw) ||
    !Array.isArray(raw.subscribers) ||
    unknownKeys(raw, ['subscribers']).length > 0
  ) {
    const detail = 'hooks file must be exactly { "subscribers": [...] }'
    return { source: { kind: 'unreadable', path: hooksPath, detail }, subscribers: [], invalid: [] }
  }
  const subscribers: MainLandingSubscriber[] = []
  const bad: { index: number; detail: string }[] = []
  raw.subscribers.forEach((entry: unknown, index: number) => {
    const decoded = parseMainLandingSubscriber(entry)
    if (decoded.kind === 'ok') subscribers.push(decoded.value)
    else bad.push({ index, detail: decoded.detail })
  })
  const ids = new Set<string>()
  const unique = subscribers.filter(s => {
    if (ids.has(s.id)) {
      bad.push({
        index: -1,
        detail: `duplicate subscriber id ${s.id} (first rule wins; cooldown state is per id)`,
      })
      return false
    }
    ids.add(s.id)
    return true
  })
  return { source: { kind: 'file', path: hooksPath }, subscribers: unique, invalid: bad }
}

/** Every present criterion must hold; inside a list ANY entry may match. */
export function subscriberMatches(match: MainLandingMatch, event: MainLandingEvent): boolean {
  if (match.priorities !== undefined && !match.priorities.includes(event.priority)) return false
  if (match.touchesKernel !== undefined && match.touchesKernel !== event.touchesKernel) return false
  const prefixes = match.pathPrefixes
  if (prefixes !== undefined && !event.changedFiles.some(f => prefixes.some(p => f.startsWith(p))))
    return false
  const streams = match.streamPrefixes
  if (streams !== undefined && !streams.some(p => event.stream.startsWith(p))) return false
  return true
}

type HooksState = Readonly<Record<string, string>>

/** Cooldown state `{ lastFiredAt: { <id>: <iso> } }`; an unreadable state file is reported and treated as empty. */
function readHooksState(statePath: string, log: (line: string) => void): HooksState {
  if (!existsSync(statePath)) return {}
  try {
    const raw: unknown = JSON.parse(readFileSync(statePath, 'utf8'))
    if (!isRecord(raw) || !isRecord(raw.lastFiredAt))
      throw new Error('state must be { "lastFiredAt": {...} }')
    const out: Record<string, string> = {}
    for (const [id, at] of Object.entries(raw.lastFiredAt)) if (typeof at === 'string') out[id] = at
    return out
  } catch (err) {
    log(
      `cooldown state ${statePath} unreadable (${err instanceof Error ? err.message : String(err)}); resetting`,
    )
    return {}
  }
}

function writeHooksState(statePath: string, lastFiredAt: HooksState): void {
  ensurePrivateDir(dirname(statePath))
  const tmp = join(dirname(statePath), `.main-landing-hooks-state-${randomUUID()}.tmp`)
  try {
    writeFileSync(tmp, `${JSON.stringify({ lastFiredAt }, null, 2)}\n`, { mode: 0o600, flag: 'wx' })
    renameSync(tmp, statePath)
    chmodSync(statePath, 0o600)
  } catch (err) {
    rmSync(tmp, { force: true })
    throw err
  }
}

export type SubscriberOutcome =
  | { readonly id: string; readonly kind: 'spawned'; readonly pid: number }
  | { readonly id: string; readonly kind: 'cooldown'; readonly remainingSec: number }
  | { readonly id: string; readonly kind: 'no_match' }
  | { readonly id: string; readonly kind: 'disabled' }
  | { readonly id: string; readonly kind: 'spawn_failed'; readonly detail: string }

export interface DispatchReport {
  readonly source: HooksSource
  readonly outcomes: readonly SubscriberOutcome[]
  readonly invalid: readonly { readonly index: number; readonly detail: string }[]
  /** Set when the cooldown state could not be persisted (bursts may then fire again; never blocks the caller). */
  readonly stateError: string | null
}

export interface DispatchOptions {
  /** Explicit rules (tests, embedded callers); otherwise the hooks file is loaded. */
  readonly subscribers?: readonly MainLandingSubscriber[]
  readonly hooksPath?: string
  readonly statePath?: string
  readonly now?: () => Date
  /** Diagnostic sink (default: stderr). */
  readonly log?: (line: string) => void
}

const stderrLog = (line: string): void => {
  process.stderr.write(`[main-landing-bus] ${line}\n`)
}

function spawnSubscriber(
  sub: MainLandingSubscriber,
  event: MainLandingEvent,
  log: (line: string) => void,
): Extract<SubscriberOutcome, { readonly kind: 'spawned' | 'spawn_failed' }> {
  const [bin, ...args] = sub.command
  const { changedFiles: _logged, ...landing } = event
  try {
    const child = spawn(bin as string, args, {
      ...(sub.cwd === undefined ? {} : { cwd: sub.cwd }),
      detached: true,
      stdio: 'ignore',
      env: {
        ...process.env,
        KOVO_LANDING_SHA: event.sha,
        KOVO_LANDING_EVENT_JSON: JSON.stringify(landing),
      },
    })
    // A failed exec (ENOENT / EACCES / bad cwd) is emitted asynchronously; without a listener it would crash the
    // producer. It is logged here and surfaced synchronously below as the missing pid.
    child.on('error', err => log(`subscriber ${sub.id} spawn error: ${err.message}`))
    child.unref()
    if (child.pid === undefined) {
      return { id: sub.id, kind: 'spawn_failed', detail: `${bin}: no pid (exec failed)` }
    }
    return { id: sub.id, kind: 'spawned', pid: child.pid }
  } catch (err) {
    return {
      id: sub.id,
      kind: 'spawn_failed',
      detail: err instanceof Error ? err.message : String(err),
    }
  }
}

/** Fail-open: never throws, never waits on a child. */
export function dispatchMainLandingSubscribers(
  event: MainLandingEvent,
  opts: DispatchOptions = {},
): DispatchReport {
  const log = opts.log ?? stderrLog
  const loaded: LoadedSubscribers =
    opts.subscribers === undefined
      ? loadMainLandingSubscribers(opts.hooksPath ?? defaultMainLandingHooksPath())
      : { source: { kind: 'injected' }, subscribers: opts.subscribers, invalid: [] }
  if (loaded.source.kind === 'unreadable')
    log(`hooks ${loaded.source.path} unreadable: ${loaded.source.detail}`)
  for (const bad of loaded.invalid) log(`invalid subscriber #${bad.index}: ${bad.detail}`)
  const statePath = opts.statePath ?? defaultMainLandingHooksStatePath()
  const nowMs = (opts.now ?? (() => new Date()))().getTime()
  const state: Record<string, string> = { ...readHooksState(statePath, log) }
  let fired = false
  const outcomes = loaded.subscribers.map((sub): SubscriberOutcome => {
    if (!sub.enabled) return { id: sub.id, kind: 'disabled' }
    if (!subscriberMatches(sub.match, event)) return { id: sub.id, kind: 'no_match' }
    const last = state[sub.id] === undefined ? Number.NaN : Date.parse(state[sub.id] as string)
    const cooldownMs = (sub.cooldownSec ?? 0) * 1000
    if (cooldownMs > 0 && Number.isFinite(last) && nowMs - last < cooldownMs) {
      return {
        id: sub.id,
        kind: 'cooldown',
        remainingSec: Math.ceil((cooldownMs - (nowMs - last)) / 1000),
      }
    }
    const outcome = spawnSubscriber(sub, event, log)
    if (outcome.kind === 'spawned') {
      state[sub.id] = new Date(nowMs).toISOString()
      fired = true
    } else {
      log(`subscriber ${sub.id} spawn failed: ${outcome.detail}`)
    }
    return outcome
  })
  let stateError: string | null = null
  if (fired) {
    try {
      writeHooksState(statePath, state)
    } catch (err) {
      stateError = err instanceof Error ? err.message : String(err)
      log(`cooldown state ${statePath} not persisted: ${stateError}`)
    }
  }
  return { source: loaded.source, outcomes, invalid: loaded.invalid, stateError }
}

export type AppendOutcome =
  | { readonly kind: 'appended'; readonly logPath: string }
  | { readonly kind: 'append_failed'; readonly logPath: string; readonly detail: string }

export interface PublishOptions extends DispatchOptions {
  readonly logPath?: string
}

export interface PublishReport {
  readonly append: AppendOutcome
  readonly dispatch: DispatchReport
}

/** Append + dispatch for the merge train: an append failure is reported and subscribers still fire. Never throws. */
export function publishMainLanding(
  event: MainLandingEvent,
  opts: PublishOptions = {},
): PublishReport {
  const logPath = opts.logPath ?? defaultMainLandingLogPath()
  const log = opts.log ?? stderrLog
  let append: AppendOutcome
  try {
    appendMainLandingEvent(event, logPath)
    append = { kind: 'appended', logPath }
  } catch (err) {
    append = {
      kind: 'append_failed',
      logPath,
      detail: err instanceof Error ? err.message : String(err),
    }
    log(`append to ${logPath} failed: ${append.detail}`)
  }
  return { append, dispatch: dispatchMainLandingSubscribers(event, { ...opts, log }) }
}
