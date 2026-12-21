#!/usr/bin/env node
/**
 * post-land-orchestrator (Coordinator Autopilot A, `$0`, deterministic): a `main-landing-hooks.json` subscriber that
 * turns declarative post-land triggers into backlog closures and pre-authored cross-room relays, waking
 * `@coordinator` only when a check fails.
 *
 *   node scripts/post-land-orchestrator.mts [--dry-run] [--json] [--sha <commit>] [--repo-dir <path>]
 *     [--state-dir <path>] [--pino-url <url>]
 *
 * Triggers: `<state>/post-land-triggers.json` = `{ schema: 'kovo.post-land-triggers/v2', triggers: [{ id,
 * registeredAt, kind: 'single_stream', stream | kind: 'wave_barrier', streams, backlogIds?, remoteVerifyCmd?,
 * onPassRelay?: { room, message }, onFailRoom? }] }` (closed schema, fail closed; `registeredAt` is the ISO-8601
 * instant the trigger was written). An absent file is `{ action: 'skip', reason: 'no_triggers_file' }`.
 *
 * Landing model: a stream has landed when `agents/<stream>` landed on `--sha` (default `$KOVO_LANDING_SHA` from the
 * bus, else `HEAD` of `--repo-dir`) per the ONE landed-on-main primitive (scripts/lib/landed-on-main.mts): its current
 * tip (else the merge train's recorded tips, newest first) merged or fast-forwarded with own commits, committed no
 * earlier than the trigger's `registeredAt`. Stream names are reused (QA 05f8bdf44): a merge subject or an older
 * landed tip of the same name is never this trigger's landing. A trigger fires at its barrier-completing landing: the
 * newest of its streams' landing commits on main (`landedAt`). Per-(trigger, sha) idempotency therefore holds across
 * later landings: every later run recomputes the same firing sha and finds it in the ledger.
 *
 * Firing a trigger, in order (each step fail-closed):
 *   1. `remoteVerifyCmd`: `pool-scheduler.mjs pick --job worker-gate --exclude-node local` (never this host), then
 *      `remote-exec` at the firing sha. Only the command's own nonce-framed exit status is a verdict (via
 *      merge-infra-verdict `gateVerdict` with the command's declared REMOTE_VERIFY_CMD_EXITS;
 *      scripts/lib/post-land-pool-verifier.mts): rc 0 passes, any other plain rc fails (recorded `failed` + one
 *      alert); 75 / 76 / 124 / 126 / 127 / > 128 name no verdict (transport error). The frame counts only when remote-exec
 *      itself exits 0. A `wait` pick (`pool_saturated`, ...) or an unreachable node defers (nothing recorded; the
 *      next hook tick retries). A missing result line or other transport fault is an error (nothing recorded, exit 1).
 *   2. `backlogIds`: `coord-backlog` rows marked `done --sha <sha>` under the backlog lock (rows already done are
 *      left as they are; an unknown id fails the trigger).
 *   3. `onPassRelay`: `$SHA` / `$SHORT_SHA` / `$TRIGGER_ID` substituted, posted to Pino (`POST /api/rooms/<room>/chat`).
 *   A failure posts ONE compact alert to `onFailRoom` (default `coordinator`) and records `failed`; the pass relay is
 *   never sent. A Pino delivery error records nothing (exit 1) so the next tick retries.
 *
 * Ledger `<state>/post-land-dispatched.json` (`kovo.post-land-dispatched/v1`, tmp + rename, 0600): `triggerId -> { sha,
 * status: passed|failed, dispatchedAt, room }`. Runs serialize on `<state>/post-land-orchestrator.lock`
 * (boot-safe-lock.mts: a dead / rebooted / PID-reused holder or an mtime past the heartbeat TTL is reclaimed; a waiter
 * gives up after RUN_LOCK.waitMs). SIGTERM stops the active child, records nothing for the trigger in flight, releases
 * the lock, exits 143.
 *
 * Verify queue (RECALL-GT-TURBO: b): before the triggers, a landing sha whose first-parent diff touches the kernel,
 * coding-prove or protocol codecs appends one deduplicated Foundry verify job (scripts/lib/post-land-verify-enqueue.mts;
 * `KOVO_VERIFY_QUEUE_PATH` overrides the queue file). Reported as `verifyQueue`; an enqueue error exits 1.
 *
 * Kernel post-reviews (R305-POST-MERGE-POLICY a), before any trigger and even without a triggers file: every landing
 * dispatches the async independent R3-05 Opus review of each open landed `Post-review: pending <id>`
 * (scripts/lib/kernel-post-merge-review.mts; reported as `kernelReviews`, an `error` entry exits 1).
 *
 * Exit: 0 ok / skip / deferred, 1 invalid triggers file, corrupt ledger, transport, delivery or verify-queue error,
 * kernel post-review dispatch error, 2 usage.
 */
import { existsSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import {
  BACKLOG_FILENAME,
  doneItems,
  mutateBacklog,
  writeFileAtomic,
} from './lib/coord-backlog.mts'
import { acquireRunLock } from './lib/boot-safe-lock.mts'
import { resolveKovoStateDir } from './lib/kovo-state-dir.mts'
import { childVerdict, foldInfraVerdict } from './lib/merge-infra-verdict.mts'
import {
  poolVerifier,
  runChild,
  terminateActiveChildren,
  type VerifyResult,
} from './lib/post-land-pool-verifier.mts'
import { streamOfBranch } from './lib/main-landing-bus.mts'
import {
  type KernelPostReviewOutcome,
  dispatchKernelPostReviews,
} from './lib/kernel-post-merge-review.mts'
import {
  enqueuePostLandVerify,
  type PostLandVerifyOutcome,
  verifyQueueFile,
} from './lib/post-land-verify-enqueue.mts'
import {
  type LandingRecord,
  LandedOnMainGitError,
  landedOnMain,
  readTrainLandingRecords,
  spawnGitRun,
  trainQueueFile,
} from './lib/landed-on-main.mts'

export const TRIGGERS_SCHEMA = 'kovo.post-land-triggers/v2'
export const LEDGER_SCHEMA = 'kovo.post-land-dispatched/v1'
const OUTPUT_SCHEMA = 'kovo.post-land-orchestrator/v1'
export const TRIGGERS_FILENAME = 'post-land-triggers.json'
export const LEDGER_FILENAME = 'post-land-dispatched.json'
const LOCK_FILENAME = 'post-land-orchestrator.lock'
const LOCAL_PINO_URL = 'http://127.0.0.1:8787'
const FAIL_ROOM = 'coordinator'
const SHORT_SHA_CHARS = 12
/** Run lock (boot-safe-lock.mts): poll while a live run holds it; the holder refreshes its mtime every heartbeat, so
 *  an mtime older than the TTL (a frozen / crashed holder on a reused PID) is reclaimed; a waiter fails after the wait. */
const RUN_LOCK = {
  pollMs: 1_000,
  heartbeatMs: 30_000,
  staleMs: 10 * 60_000,
  waitMs: 60 * 60_000,
} as const
/** Wall-clock bound on one loopback Pino POST, so a frozen Pino never pins the run lock forever. */
const PINO_POST_DEADLINE_MS = 15_000
const REPO_DIR = dirname(import.meta.dirname)
const EXIT_FAIL = 1
const EXIT_USAGE = 2
const EXIT_SIGTERM = 143

// ── Closed-schema decoding ──────────────────────────────────────────────────────────────────────────────────────

type Parsed<T> =
  | { readonly kind: 'ok'; readonly value: T }
  | { readonly kind: 'invalid'; readonly detail: string }
const ok = <T,>(value: T): Parsed<T> => ({ kind: 'ok', value })
const invalid = (detail: string): Parsed<never> => ({ kind: 'invalid', detail })
const isRecord = (v: unknown): v is Readonly<Record<string, unknown>> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
const isNonEmptyString = (v: unknown): v is string => typeof v === 'string' && v.trim().length > 0
const unknownKeys = (o: Readonly<Record<string, unknown>>, allowed: readonly string[]): string[] =>
  Object.keys(o).filter(k => !allowed.includes(k))

export interface PassRelay {
  readonly room: string
  readonly message: string
}

/** Decoded with every optional file field made explicit: `[]` / null / null / `coordinator` when omitted. */
interface TriggerCommon {
  readonly id: string
  /** ISO-8601 freshness anchor: a stream tip committed before it is a past use of the stream name. */
  readonly registeredAt: string
  readonly backlogIds: readonly string[]
  readonly remoteVerifyCmd: string | null
  readonly onPassRelay: PassRelay | null
  readonly onFailRoom: string
}

export type PostLandTrigger =
  | (TriggerCommon & { readonly kind: 'single_stream'; readonly stream: string })
  | (TriggerCommon & { readonly kind: 'wave_barrier'; readonly streams: readonly string[] })

const TRIGGER_KEYS = [
  'id',
  'registeredAt',
  'kind',
  'stream',
  'streams',
  'backlogIds',
  'remoteVerifyCmd',
  'onPassRelay',
  'onFailRoom',
] as const

function stringList(v: unknown, field: string): Parsed<readonly string[]> {
  if (!Array.isArray(v) || v.length === 0 || !v.every(isNonEmptyString))
    return invalid(`${field} must be a non-empty array of non-empty strings`)
  if (new Set(v).size !== v.length) return invalid(`${field} has duplicate entries`)
  return ok(v)
}

function parseRelay(v: unknown, id: string): Parsed<PassRelay | null> {
  if (v === undefined) return ok(null)
  if (!isRecord(v) || unknownKeys(v, ['room', 'message']).length > 0)
    return invalid(`${id}: onPassRelay must be exactly { room, message }`)
  if (!isNonEmptyString(v.room) || !isNonEmptyString(v.message))
    return invalid(`${id}: onPassRelay.room and onPassRelay.message must be non-empty strings`)
  return ok({ room: v.room, message: v.message })
}

export function parseTrigger(value: unknown): Parsed<PostLandTrigger> {
  if (!isRecord(value)) return invalid('trigger is not an object')
  if (!isNonEmptyString(value.id)) return invalid('trigger id must be a non-empty string')
  const id = value.id
  const extra = unknownKeys(value, TRIGGER_KEYS)
  if (extra.length > 0) return invalid(`${id}: unknown key(s): ${extra.join(', ')}`)
  let backlogIds: readonly string[] = []
  if (value.backlogIds !== undefined) {
    const ids = stringList(value.backlogIds, `${id}: backlogIds`)
    if (ids.kind === 'invalid') return ids
    backlogIds = ids.value
  }
  const cmd = value.remoteVerifyCmd
  if (cmd !== undefined && !isNonEmptyString(cmd))
    return invalid(`${id}: remoteVerifyCmd must be a non-empty string when present`)
  const relay = parseRelay(value.onPassRelay, id)
  if (relay.kind === 'invalid') return relay
  const registeredAt = value.registeredAt
  if (!isNonEmptyString(registeredAt) || Number.isNaN(Date.parse(registeredAt)))
    return invalid(`${id}: registeredAt must be an ISO-8601 instant`)
  const failRoom = value.onFailRoom
  if (failRoom !== undefined && !isNonEmptyString(failRoom))
    return invalid(`${id}: onFailRoom must be a non-empty string when present`)
  const common: TriggerCommon = {
    id,
    registeredAt,
    backlogIds,
    remoteVerifyCmd: cmd === undefined ? null : cmd,
    onPassRelay: relay.value,
    onFailRoom: failRoom === undefined ? FAIL_ROOM : failRoom,
  }
  if (value.kind === 'single_stream') {
    if (value.streams !== undefined)
      return invalid(`${id}: single_stream takes stream, not streams`)
    if (!isNonEmptyString(value.stream)) return invalid(`${id}: stream must be a non-empty string`)
    return ok({ ...common, kind: 'single_stream', stream: streamOfBranch(value.stream) })
  }
  if (value.kind === 'wave_barrier') {
    if (value.stream !== undefined) return invalid(`${id}: wave_barrier takes streams, not stream`)
    const streams = stringList(value.streams, `${id}: streams`)
    if (streams.kind === 'invalid') return streams
    return ok({ ...common, kind: 'wave_barrier', streams: streams.value.map(streamOfBranch) })
  }
  return invalid(`${id}: kind must be single_stream | wave_barrier`)
}

/** The whole file decodes or nothing fires: a half-understood trigger set is never dispatched. */
export function parseTriggersFile(value: unknown): Parsed<readonly PostLandTrigger[]> {
  if (!isRecord(value) || unknownKeys(value, ['schema', 'triggers']).length > 0)
    return invalid('triggers file must be exactly { schema, triggers }')
  if (value.schema !== TRIGGERS_SCHEMA)
    return invalid(`schema ${JSON.stringify(value.schema)} is not ${TRIGGERS_SCHEMA}`)
  if (!Array.isArray(value.triggers)) return invalid('triggers must be an array')
  const out: PostLandTrigger[] = []
  for (const [index, raw] of value.triggers.entries()) {
    const t = parseTrigger(raw)
    if (t.kind === 'invalid') return invalid(`triggers[${index}]: ${t.detail}`)
    if (out.some(o => o.id === t.value.id)) return invalid(`duplicate trigger id ${t.value.id}`)
    out.push(t.value)
  }
  return ok(out)
}

export type DispatchStatus = 'passed' | 'failed'
export interface DispatchRecord {
  readonly sha: string
  readonly status: DispatchStatus
  readonly dispatchedAt: string
  /** The room that was posted to: the pass relay's room, the fail room, or null (a pass with no relay). */
  readonly room: string | null
}
export type DispatchLedger = Readonly<Record<string, DispatchRecord>>

function parseRecord(v: unknown, id: string): Parsed<DispatchRecord> {
  if (!isRecord(v) || unknownKeys(v, ['sha', 'status', 'dispatchedAt', 'room']).length > 0)
    return invalid(`${id}: record must be exactly { sha, status, dispatchedAt, room }`)
  if (!isNonEmptyString(v.sha) || !isNonEmptyString(v.dispatchedAt))
    return invalid(`${id}: sha and dispatchedAt must be non-empty strings`)
  if (v.status !== 'passed' && v.status !== 'failed')
    return invalid(`${id}: status must be passed | failed`)
  if (v.room !== null && !isNonEmptyString(v.room))
    return invalid(`${id}: room must be a string or null`)
  const room = v.room as string | null
  return ok({ sha: v.sha, status: v.status, dispatchedAt: v.dispatchedAt, room })
}

/** A corrupt ledger fails closed: guessing it empty could double-send every relay. */
export function parseLedger(value: unknown): Parsed<DispatchLedger> {
  if (!isRecord(value) || unknownKeys(value, ['schema', 'triggers']).length > 0)
    return invalid('ledger must be exactly { schema, triggers }')
  if (value.schema !== LEDGER_SCHEMA)
    return invalid(`schema ${JSON.stringify(value.schema)} is not ${LEDGER_SCHEMA}`)
  if (!isRecord(value.triggers)) return invalid('ledger triggers must be an object')
  const out: Record<string, DispatchRecord> = {}
  for (const [id, raw] of Object.entries(value.triggers)) {
    const r = parseRecord(raw, id)
    if (r.kind === 'invalid') return r
    out[id] = r.value
  }
  return ok(out)
}

// ── Pure evaluation ─────────────────────────────────────────────────────────────────────────────────────────────

/** One stream's landing for a trigger: the main commit that brought its fresh tip in, or none yet. */
export type StreamLanding =
  | {
      readonly landed: true
      /** `landedAt`: the landing commit on main's first-parent chain. */
      readonly at: string
      /** First-parent commits from `at` to the landing sha: 0 = the landing sha itself (smaller is newer). */
      readonly depth: number
    }
  | { readonly landed: false }

/** Injected git boundary: `agents/<stream>`'s landing by a tip committed at/after `since` (ISO-8601). */
export type LandingLookup = (stream: string, since: string) => StreamLanding

export function isAlreadyDispatched(
  ledger: DispatchLedger,
  triggerId: string,
  sha: string,
): boolean {
  return ledger[triggerId]?.sha === sha
}

export type TriggerEvaluation =
  | {
      readonly kind: 'waiting'
      readonly trigger: PostLandTrigger
      readonly missingStreams: readonly string[]
    }
  | {
      readonly kind: 'already_dispatched'
      readonly trigger: PostLandTrigger
      readonly sha: string
      readonly status: DispatchStatus
    }
  | { readonly kind: 'fire'; readonly trigger: PostLandTrigger; readonly sha: string }

const streamsOf = (t: PostLandTrigger): readonly string[] =>
  t.kind === 'single_stream' ? [t.stream] : t.streams

/**
 * A trigger is satisfied once every stream landed by a tip committed at/after its `registeredAt`; it fires at the
 * newest of those landing commits (the one that completed the barrier), unless that (trigger, sha) is in the ledger.
 */
export function evaluateTriggers(
  triggers: readonly PostLandTrigger[],
  lookup: LandingLookup,
  ledger: DispatchLedger,
): TriggerEvaluation[] {
  return triggers.map((trigger): TriggerEvaluation => {
    const missingStreams: string[] = []
    let newest: { readonly at: string; readonly depth: number } | null = null
    for (const stream of streamsOf(trigger)) {
      const l = lookup(stream, trigger.registeredAt)
      if (!l.landed) missingStreams.push(stream)
      else if (newest === null || l.depth < newest.depth) newest = l
    }
    if (missingStreams.length > 0 || newest === null)
      return { kind: 'waiting', trigger, missingStreams }
    const sha = newest.at
    const prior = ledger[trigger.id]
    if (prior !== undefined && isAlreadyDispatched(ledger, trigger.id, sha))
      return { kind: 'already_dispatched', trigger, sha, status: prior.status }
    return { kind: 'fire', trigger, sha }
  })
}

export function renderRelayTemplate(
  template: string,
  vars: { readonly sha: string; readonly triggerId: string },
): string {
  return template
    .split('$SHORT_SHA')
    .join(vars.sha.slice(0, SHORT_SHA_CHARS))
    .split('$TRIGGER_ID')
    .join(vars.triggerId)
    .split('$SHA')
    .join(vars.sha)
}

// ── Effects ─────────────────────────────────────────────────────────────────────────────────────────────────────

export type BacklogDoneResult =
  | { readonly kind: 'ok'; readonly marked: readonly string[] }
  | { readonly kind: 'error'; readonly detail: string }

export type PostResult =
  | { readonly kind: 'ok' }
  | { readonly kind: 'error'; readonly detail: string }

export interface OrchestratorDeps {
  readonly verify: (cmd: string, triggerId: string, sha: string) => Promise<VerifyResult>
  readonly markBacklogDone: (ids: readonly string[], sha: string) => BacklogDoneResult
  readonly postRoom: (room: string, text: string) => Promise<PostResult>
  readonly writeLedger: (ledger: DispatchLedger) => void
  readonly now: () => Date
  /** True once SIGTERM arrived: the trigger in flight records nothing and the run stops. */
  readonly terminated: () => boolean
}

export type TriggerOutcome =
  | { readonly id: string; readonly outcome: 'waiting'; readonly missingStreams: readonly string[] }
  | {
      readonly id: string
      readonly outcome: 'already_dispatched'
      readonly sha: string
      readonly status: DispatchStatus
    }
  | { readonly id: string; readonly outcome: 'would_fire'; readonly sha: string }
  | {
      readonly id: string
      readonly outcome: 'deferred'
      readonly sha: string
      readonly reason: string
    }
  | {
      readonly id: string
      readonly outcome: 'passed'
      readonly sha: string
      readonly ranOn: string | null
      readonly backlogDone: readonly string[]
      readonly relayRoom: string | null
    }
  | {
      readonly id: string
      readonly outcome: 'failed'
      readonly sha: string
      readonly alertRoom: string
      readonly reason: string
    }
  | {
      readonly id: string
      readonly outcome: 'error'
      readonly sha: string
      readonly detail: string
    }
  | { readonly id: string; readonly outcome: 'interrupted'; readonly sha: string }

function failureAlert(id: string, sha: string, reason: string, relay: PassRelay | null): string {
  const withheld = relay === null ? '' : ` Pass relay to room ${relay.room} withheld.`
  return `[post-land-orchestrator] trigger ${id} FAILED at ${sha.slice(0, SHORT_SHA_CHARS)}: ${reason}.${withheld}`
}

async function fireTrigger(
  trigger: PostLandTrigger,
  sha: string,
  deps: OrchestratorDeps,
  ledger: Record<string, DispatchRecord>,
): Promise<TriggerOutcome> {
  const id = trigger.id
  const record = (status: DispatchStatus, room: string | null): void => {
    ledger[id] = { sha, status, dispatchedAt: deps.now().toISOString(), room }
    deps.writeLedger(ledger)
  }
  const fail = async (reason: string): Promise<TriggerOutcome> => {
    const sent = await deps.postRoom(
      trigger.onFailRoom,
      failureAlert(id, sha, reason, trigger.onPassRelay),
    )
    if (deps.terminated()) return { id, outcome: 'interrupted', sha }
    if (sent.kind === 'error')
      return {
        id,
        outcome: 'error',
        sha,
        detail: `fail alert to @${trigger.onFailRoom}: ${sent.detail}`,
      }
    record('failed', trigger.onFailRoom)
    return { id, outcome: 'failed', sha, alertRoom: trigger.onFailRoom, reason }
  }
  let ranOn: string | null = null
  if (trigger.remoteVerifyCmd !== null) {
    const v = await deps.verify(trigger.remoteVerifyCmd, id, sha)
    if (deps.terminated()) return { id, outcome: 'interrupted', sha }
    if (v.kind === 'defer') return { id, outcome: 'deferred', sha, reason: v.reason }
    if (v.kind === 'error') return { id, outcome: 'error', sha, detail: v.detail }
    if (v.kind === 'fail') return fail(`remoteVerifyCmd exited ${v.rc} on ${v.node}`)
    ranOn = v.node
  }
  let backlogDone: readonly string[] = []
  if (trigger.backlogIds.length > 0) {
    const b = deps.markBacklogDone(trigger.backlogIds, sha)
    if (b.kind === 'error') return fail(`backlog done failed (${b.detail})`)
    backlogDone = b.marked
  }
  const relay = trigger.onPassRelay
  if (relay !== null) {
    const text = renderRelayTemplate(relay.message, { sha, triggerId: id })
    const sent = await deps.postRoom(relay.room, text)
    if (deps.terminated()) return { id, outcome: 'interrupted', sha }
    if (sent.kind === 'error')
      return { id, outcome: 'error', sha, detail: `pass relay to @${relay.room}: ${sent.detail}` }
  }
  record('passed', relay === null ? null : relay.room)
  return {
    id,
    outcome: 'passed',
    sha,
    ranOn,
    backlogDone,
    relayRoom: relay === null ? null : relay.room,
  }
}

/** Evaluate, then fire each due trigger in file order; the ledger is persisted after every recorded dispatch. */
export async function runTriggers(
  triggers: readonly PostLandTrigger[],
  lookup: LandingLookup,
  ledger: DispatchLedger,
  deps: OrchestratorDeps,
  dryRun: boolean,
): Promise<TriggerOutcome[]> {
  const live: Record<string, DispatchRecord> = { ...ledger }
  const outcomes: TriggerOutcome[] = []
  for (const e of evaluateTriggers(triggers, lookup, ledger)) {
    const id = e.trigger.id
    if (e.kind === 'waiting')
      outcomes.push({ id, outcome: 'waiting', missingStreams: e.missingStreams })
    else if (e.kind === 'already_dispatched')
      outcomes.push({ id, outcome: 'already_dispatched', sha: e.sha, status: e.status })
    else if (dryRun) outcomes.push({ id, outcome: 'would_fire', sha: e.sha })
    else if (deps.terminated()) outcomes.push({ id, outcome: 'interrupted', sha: e.sha })
    else outcomes.push(await fireTrigger(e.trigger, e.sha, deps, live))
  }
  return outcomes
}

// ── Real effect implementations ─────────────────────────────────────────────────────────────────────────────────

/**
 * Real landing lookup on `landingSha`, judged by the landed-on-main primitive; `records` are the merge train's MERGED
 * records, whose tips stand in for a branch the merge daemon deleted. A git failure throws (the run fails closed).
 */
export function createGitLandingLookup(
  repoDir: string,
  landingSha: string,
  records: readonly LandingRecord[],
): LandingLookup {
  const run = spawnGitRun(repoDir)
  return (stream, since) => {
    const branch = `agents/${stream}`
    const recorded = records.filter(r => r.branch === branch).map(r => r.sha)
    const v = landedOnMain(
      {
        branch,
        tipRefs: [`refs/heads/${branch}`, `refs/remotes/origin/${branch}`, ...recorded.reverse()],
        mainRefs: [landingSha],
        landingRecords: records,
        witnessedTip: null,
        freshness: { kind: 'committed-since', since },
      },
      run,
    )
    if (v.kind === 'main_absent')
      throw new LandedOnMainGitError(['rev-parse', landingSha], {
        status: 1,
        stdout: '',
        stderr: 'landing sha does not resolve',
      })
    if (v.kind !== 'landed' || v.landedAt === null) return { landed: false }
    const args = ['rev-list', '--count', '--first-parent', `${v.landedAt}..${landingSha}`]
    const r = run(args)
    if (r.status !== 0 || !/^\d+$/.test(r.stdout.trim())) throw new LandedOnMainGitError(args, r)
    return { landed: true, at: v.landedAt, depth: Number(r.stdout.trim()) }
  }
}

let sigtermSeen = false

/** The landing's stream: the bus event's (when it names this sha), else the sha itself (a manual `--sha` run). */
function landingStream(sha: string, io: CliIo): string {
  const event = parseLandingEvent(io.env.KOVO_LANDING_EVENT_JSON, io)
  const stream = event?.sha === sha ? event.stream : undefined
  return typeof stream === 'string' && stream !== ''
    ? stream
    : `main@${sha.slice(0, SHORT_SHA_CHARS)}`
}

function parseLandingEvent(
  raw: string | undefined,
  io: CliIo,
): { sha?: unknown; stream?: unknown } | null {
  if (raw === undefined) return null
  try {
    return JSON.parse(raw) as { sha?: unknown; stream?: unknown } | null
  } catch (err) {
    io.stderr.write(
      `[post-land-orchestrator] KOVO_LANDING_EVENT_JSON unparseable: ${(err as Error).message}\n`,
    )
    return null
  }
}

function backlogMarker(file: string, now: () => Date): OrchestratorDeps['markBacklogDone'] {
  return (ids, sha) => {
    try {
      return mutateBacklog(file, items => {
        const known = new Set(items.map(i => i.id))
        const missing = ids.filter(id => !known.has(id))
        if (missing.length > 0) throw new Error(`unknown backlog id(s): ${missing.join(', ')}`)
        const pending = ids.filter(id => items.find(i => i.id === id)?.status !== 'done')
        if (pending.length === 0) return { items: null, result: { kind: 'ok', marked: [] } }
        const next = doneItems(items, pending, sha, now().toISOString())
        return { items: next.items, result: { kind: 'ok', marked: pending } }
      })
    } catch (err) {
      return { kind: 'error', detail: err instanceof Error ? err.message : String(err) }
    }
  }
}

function pinoPoster(pinoUrl: string): OrchestratorDeps['postRoom'] {
  return async (room, text) => {
    // `route: false`: the pre-authored text lands in `room` verbatim (one hop), never re-routed by its `@` mentions.
    const url = `${pinoUrl.replace(/\/+$/, '')}/api/rooms/${encodeURIComponent(room)}/chat`
    try {
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ text, route: false }),
        signal: AbortSignal.timeout(PINO_POST_DEADLINE_MS),
      })
      if (res.ok) return { kind: 'ok' }
      const body = (await res.text()).trim()
      return { kind: 'error', detail: `HTTP ${res.status}${body === '' ? '' : `: ${body}`}` }
    } catch (err) {
      return { kind: 'error', detail: err instanceof Error ? err.message : String(err) }
    }
  }
}

// ── Run lock + IO ───────────────────────────────────────────────────────────────────────────────────────────────

function readJson<T>(
  path: string,
  decode: (v: unknown) => Parsed<T>,
): Parsed<T> | { readonly kind: 'missing' } {
  if (!existsSync(path)) return { kind: 'missing' }
  let raw: unknown
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    return { kind: 'invalid', detail: `${path}: ${(err as Error).message}` }
  }
  const d = decode(raw)
  return d.kind === 'ok' ? d : { kind: 'invalid', detail: `${path}: ${d.detail}` }
}

/** git's stdout: only a clean exit 0 is usable; a non-zero exit, kill or spawn failure is `invalid` with stderr. */
async function git(repoDir: string, args: readonly string[]): Promise<Parsed<string>> {
  const r = await runChild('git', ['-C', repoDir, ...args], repoDir)
  const out = childVerdict(r.exit, `git ${args[0]}`, code => (code === 0 ? r.stdout : null))
  return foldInfraVerdict(out, {
    conclusive: ok,
    inconclusive: (_fault, detail) => invalid(`${detail}: ${r.stderr.trim()}`),
  })
}

interface Report {
  readonly schema: typeof OUTPUT_SCHEMA
  readonly action: 'skip' | 'run' | 'dry_run' | 'error'
  readonly reason?: string
  readonly sha?: string
  readonly outcomes?: readonly TriggerOutcome[]
  readonly verifyQueue?: PostLandVerifyOutcome
  /** Async post-merge R3-05 kernel reviews this landing dispatched / found in flight (absent when none). */
  readonly kernelReviews?: readonly KernelPostReviewOutcome[]
}

function emit(report: Report, json: boolean, io: CliIo): void {
  if (json) {
    io.stdout.write(`${JSON.stringify(report)}\n`)
    return
  }
  const head = `post-land-orchestrator: ${report.action}${report.reason ? ` (${report.reason})` : ''}`
  const lines = [report.sha ? `${head} at ${report.sha}` : head]
  if (report.verifyQueue) lines.push(`  verify-queue: ${JSON.stringify(report.verifyQueue)}`)
  for (const o of report.outcomes ?? []) {
    const { id, outcome, ...rest } = o
    lines.push(`  ${id}: ${outcome} ${JSON.stringify(rest)}`)
  }
  for (const k of report.kernelReviews ?? [])
    lines.push(`  kernel-post-review: ${JSON.stringify(k)}`)
  io.stdout.write(`${lines.join('\n')}\n`)
}

const USAGE = `usage: node scripts/post-land-orchestrator.mts [--dry-run] [--json] [--sha <commit>] [--repo-dir <path>]
  [--state-dir <path>] [--pino-url <url>]
`

/** The CLI's process seams: the entry passes the real process; tests inject captured streams and an env. */
export interface CliIo {
  readonly env: NodeJS.ProcessEnv
  readonly stdout: { write(text: string): unknown }
  readonly stderr: { write(text: string): unknown }
}

export async function main(
  argv: readonly string[],
  io: CliIo = { env: process.env, stdout: process.stdout, stderr: process.stderr },
): Promise<number> {
  let flags
  try {
    flags = parseArgs({
      args: [...argv],
      options: {
        'dry-run': { type: 'boolean', default: false },
        json: { type: 'boolean', default: false },
        sha: { type: 'string' },
        'repo-dir': { type: 'string' },
        'state-dir': { type: 'string' },
        'pino-url': { type: 'string', default: LOCAL_PINO_URL },
        help: { type: 'boolean', default: false },
      },
      strict: true,
      allowPositionals: false,
    }).values
  } catch (err) {
    io.stderr.write(`${(err as Error).message}\n${USAGE}`)
    return EXIT_USAGE
  }
  if (flags.help) {
    io.stdout.write(USAGE)
    return 0
  }
  const json = flags.json
  const dryRun = flags['dry-run']
  const stateDir = resolve(flags['state-dir'] ?? resolveKovoStateDir(io.env))
  const repoDir = resolve(flags['repo-dir'] ?? REPO_DIR)
  const ref = flags.sha ?? io.env.KOVO_LANDING_SHA ?? 'HEAD'
  const rev = await git(repoDir, ['rev-parse', '--verify', '--end-of-options', `${ref}^{commit}`])
  const landed = rev.kind === 'ok' ? rev.value.trim() : ''
  // R305-POST-MERGE-POLICY a: every landing first dispatches the async R3-05 review of open kernel post-reviews.
  const kernelReviews = landed
    ? await dispatchKernelPostReviews({
        repoDir,
        stateDir,
        landingSha: landed,
        dryRun,
        env: io.env,
      })
    : []
  const kernelFailed = kernelReviews.some(k => k.kind === 'error' || k.kind === 'preflight_fault')
  const report = (r: Report) => emit(kernelReviews.length ? { ...r, kernelReviews } : r, json, io)
  const fail = (reason: string, sha?: string): number => {
    report({ schema: OUTPUT_SCHEMA, action: 'error', reason, ...(sha ? { sha } : {}) })
    return EXIT_FAIL
  }
  if (rev.kind === 'invalid') return fail(`unresolvable_sha: ${ref} in ${repoDir} (${rev.detail})`)
  const sha = landed
  if (sha === '') return fail(`unresolvable_sha: ${ref} in ${repoDir} (empty rev-parse output)`)
  const diffArgs = [
    'diff-tree',
    '--no-commit-id',
    '--name-only',
    '-r',
    '--root',
    '-m',
    '--first-parent',
  ]
  const diff = await git(repoDir, [...diffArgs, sha])
  if (diff.kind === 'invalid') return fail(`landing_diff_failed: ${diff.detail}`, sha)
  const verifyQueue = enqueuePostLandVerify({
    sha,
    stream: landingStream(sha, io),
    changedFiles: diff.value.split('\n').filter(Boolean),
    queueFile: verifyQueueFile(io.env),
    dryRun,
    now: () => new Date(),
  })
  const verifyFailed = verifyQueue.kind === 'error'
  const triggers = readJson(join(stateDir, TRIGGERS_FILENAME), parseTriggersFile)
  if (triggers.kind === 'missing') {
    report({ schema: OUTPUT_SCHEMA, action: 'skip', reason: 'no_triggers_file', sha, verifyQueue })
    return kernelFailed || verifyFailed ? EXIT_FAIL : 0
  }
  if (triggers.kind === 'invalid') return fail(`invalid_triggers_file: ${triggers.detail}`)
  let records: LandingRecord[]
  try {
    records = readTrainLandingRecords(await trainQueueFile(io.env))
  } catch (err) {
    return fail(`train_queue_unreadable: ${(err as Error).message}`, sha)
  }
  const lookup = createGitLandingLookup(repoDir, sha, records)

  const ledgerPath = join(stateDir, LEDGER_FILENAME)
  const lockPath = join(stateDir, LOCK_FILENAME)
  const lease = dryRun
    ? null
    : await acquireRunLock(lockPath, {
        ...RUN_LOCK,
        aborted: () => sigtermSeen,
        log: line => io.stderr.write(`post-land-orchestrator: ${line}\n`),
      })
  // A lost lease (reclaimed after a host suspend) stops the run: another run now owns the ledger.
  const lockLost = () => lease?.lost.aborted === true
  try {
    const ledger = readJson(ledgerPath, parseLedger)
    if (ledger.kind === 'invalid') return fail(`corrupt_ledger: ${ledger.detail}`, sha)
    const now = () => new Date()
    const deps: OrchestratorDeps = {
      verify: poolVerifier(repoDir),
      markBacklogDone: backlogMarker(join(stateDir, BACKLOG_FILENAME), now),
      postRoom: pinoPoster(flags['pino-url']),
      writeLedger: l => {
        if (lockLost()) return // RUN_LOCK_LOST was logged; the reclaiming run owns the ledger now
        writeFileAtomic(
          ledgerPath,
          `${JSON.stringify({ schema: LEDGER_SCHEMA, triggers: l }, null, 2)}\n`,
        )
      },
      now,
      terminated: () => sigtermSeen || lockLost(),
    }
    const prior = ledger.kind === 'ok' ? ledger.value : {}
    let outcomes: TriggerOutcome[]
    try {
      outcomes = await runTriggers(triggers.value, lookup, prior, deps, dryRun)
    } catch (err) {
      if (!(err instanceof LandedOnMainGitError)) throw err
      return fail(`landing_check_failed: ${err.message}`, sha)
    }
    if (lockLost()) return fail(`run_lock_lost: ${lockPath}`, sha)
    report({
      schema: OUTPUT_SCHEMA,
      action: dryRun ? 'dry_run' : 'run',
      sha,
      outcomes,
      verifyQueue,
    })
    if (sigtermSeen) return EXIT_SIGTERM
    return kernelFailed || verifyFailed || outcomes.some(o => o.outcome === 'error') ? EXIT_FAIL : 0
  } finally {
    lease?.release()
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.on('SIGTERM', () => {
    sigtermSeen = true
    terminateActiveChildren()
  })
  main(process.argv.slice(2)).then(
    code => {
      process.exitCode = code
    },
    err => {
      process.stderr.write(
        `[post-land-orchestrator] fatal: ${err instanceof Error ? err.stack : err}\n`,
      )
      process.exitCode = sigtermSeen ? EXIT_SIGTERM : EXIT_FAIL
    },
  )
}
