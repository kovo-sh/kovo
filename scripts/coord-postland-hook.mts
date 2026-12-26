#!/usr/bin/env node
// @coord-callable: run or inspect post-land merge event hooks
/**
 * coord-postland-hook (COORD-AUTOMATION-PRIMITIVES: a + c producer): zero-LLM post-land processor. Reads new landings
 * from the main-landing bus log (`main-landings.jsonl`, every MERGED ticket the merge train landed on main), matches
 * each against the `PostLandSpec` registered for its stream (scripts/lib/postland-contract.mts) and runs the declared
 * actions idempotently:
 *
 *   backlogIds       coord-backlog items marked done at the landed sha; one already done at another sha keeps it and is
 *                    recorded as `doneElsewhere` (it never holds the cursor), an unknown id fails the action
 *   replayCassettes  scripts/proof-gt-replay.mts --fail-on-fp over the latest cassettes (fpP0 + delta vs last report)
 *   verifySlice      typed job into <cache>/verify-queue.jsonl for Foundry's headless verifier (dedup by key):
 *                    `verify-queue-consumer.mjs`'s `{ id, sha, apps, foundrySha?, caseId?, requesterRoom, createdAt }`
 *   notifyRoom       structured room note recorded in <cache>/postland-events.jsonl
 *   handoffGroup     one `handoffGroupComplete` record once every stream of the group has landed
 *
 *   --once [--dry-run] [--json]   process landings after the cursor (<cache>/postland-cursor.json) and exit;
 *                                 a real run holds <cache>/postland-once.pid (pid claim) so overlapping hooks never
 *                                 interleave ledger/cursor writes: a hook that finds a live holder exits 0
 *                                 (POSTLAND_ONCE_BUSY); the holder re-reads the log after releasing and runs
 *                                 another pass while landings arrived mid-run, so none waits for a later landing
 *   --register '<spec json>'      validate + upsert a spec (one per stream)
 *   --status [--json]             cursor, specs, pending landings and handoff-group progress
 *
 * Options: --events <main-landings.jsonl> (default `defaultMainLandingLogPath()`: the bus log under the merge-train
 * queue dir), --cache-dir <dir> (default `os.homedir()/.cache/kovo`), --backlog-file <path> (default: the
 * coord-backlog store), --cassettes <path> (default `<cache>/proof-gt-cassettes/latest.jsonl.gz`). Wire it as a
 * main-landing-bus subscriber (`command: ["node", "scripts/coord-postland-hook.mts", "--once"]`) to run on every landing.
 *
 * Exit 0 ok, 1 an action / store failed (the cursor stops before that landing, so a rerun retries it), 2 usage.
 */
import { spawnSync } from 'node:child_process'
import { copyFileSync, existsSync, mkdirSync, readFileSync, rmSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import {
  type ChildExit,
  childVerdict,
  closeExit,
  foldInfraVerdict,
} from './lib/merge-infra-verdict.mts'
import {
  defaultBacklogPath,
  type DoneElsewhere,
  mutateBacklog,
  settleLandedItems,
  writeFileAtomic,
} from './lib/coord-backlog.mts'
import {
  defaultMainLandingLogPath,
  type MainLandingEvent,
  readMainLandingEventsSince,
} from './lib/main-landing-bus.mts'
import {
  defaultPostLandCacheDir,
  enqueueVerifyJob,
  type PostLandPlan,
  PostLandSpecError,
  readPostLandSpecs,
  type RoomNote,
  registerPostLandSpec,
} from './lib/postland-contract.mts'
import {
  type BundleRecordedWindow,
  DEFAULT_MAX_AGE_HOURS,
  staleness,
} from './lib/proof-gt-bundle-provenance.mts'
import { PROOF_GT_REPORT_SCHEMA } from './lib/proof-gt-pair-accounting.mts'
import { acquirePidLock, readPidLockHolder, releasePidLock } from './lib/pid-claim.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const USAGE =
  'usage: coord-postland-hook.mts (--once [--dry-run] | --register <json> | --status) [--json]\n' +
  '       [--events <main-landings.jsonl>] [--cache-dir <dir>] [--backlog-file <path>] [--cassettes <path>]'

class UsageError extends Error {}

interface Paths {
  readonly events: string
  readonly cacheDir: string
  readonly backlog: string
  readonly cassettes: string
  readonly ledger: string
  readonly cursor: string
  readonly replayDir: string
  /** Pid claim serializing real `--once` runs (ledger + cursor read-modify-write). */
  readonly onceLock: string
}

type BacklogOutcome =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'done'
      /** Done at this landing's sha. */
      readonly ids: readonly string[]
      /** Already done at another sha (the drainer's branch tip, or an unrelated landing). */
      readonly doneElsewhere: readonly DoneElsewhere[]
    }
  | { readonly kind: 'failed'; readonly detail: string }
type ReplayOutcome =
  | { readonly kind: 'none' }
  | { readonly kind: 'no_cassettes'; readonly path: string }
  | {
      readonly kind: 'ran'
      readonly exitCode: number
      readonly fpP0: number
      readonly replayed: number
      readonly delta: {
        readonly newlyUnlocked: number
        readonly regressed: number
        readonly newFpDecoys: number
      } | null
      /** Which bundle was replayed and how old it is (telemetry: an old archive never fails a landing). */
      readonly bundle: {
        readonly sha256: string
        readonly ageHours: number | null
        readonly stale: boolean
      }
      readonly reportPath: string
    }
  | { readonly kind: 'failed'; readonly detail: string }
type VerifyOutcome =
  | { readonly kind: 'none' }
  | { readonly kind: 'enqueued' | 'duplicate'; readonly key: string }
  | { readonly kind: 'failed'; readonly detail: string }
type NotifyOutcome =
  | { readonly kind: 'none' }
  | { readonly kind: 'emitted'; readonly note: RoomNote }

interface Actions {
  readonly backlog: BacklogOutcome
  readonly replay: ReplayOutcome
  readonly verify: VerifyOutcome
  readonly notify: NotifyOutcome
}

type LedgerRecord =
  | {
      readonly schema: 'postland_event_v1'
      readonly kind: 'landed'
      readonly at: string
      readonly stream: string
      readonly sha: string
      readonly branch: string
      readonly mergedAt: string
      readonly handoffGroup: string | null
      readonly actions: Actions
    }
  | {
      readonly schema: 'postland_event_v1'
      readonly kind: 'handoffGroupComplete'
      readonly at: string
      readonly group: string
      readonly total: number
      readonly landings: readonly { readonly stream: string; readonly sha: string }[]
    }

const errText = (err: unknown): string => (err instanceof Error ? err.message : String(err))
const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

/** The dedup identity of a ledger row (what reruns compare against). */
type LedgerKey =
  | {
      readonly kind: 'landed'
      readonly stream: string
      readonly sha: string
      readonly handoffGroup: string | null
    }
  | { readonly kind: 'handoffGroupComplete'; readonly group: string }

/** Strict ledger read: our own file, so any malformed row is a store failure (never skipped). */
function readLedger(file: string): LedgerKey[] {
  if (!existsSync(file)) return []
  return readFileSync(file, 'utf8')
    .split('\n')
    .flatMap((line, i): LedgerKey[] => {
      if (line.trim() === '') return []
      const raw: unknown = JSON.parse(line)
      if (isRecord(raw) && raw.schema === 'postland_event_v1') {
        const { kind, stream, sha, handoffGroup, group } = raw
        const groupOk = handoffGroup === null || typeof handoffGroup === 'string'
        if (kind === 'landed' && typeof stream === 'string' && typeof sha === 'string' && groupOk) {
          return [{ kind, stream, sha, handoffGroup }]
        }
        if (kind === 'handoffGroupComplete' && typeof group === 'string') return [{ kind, group }]
      }
      throw new Error(`${file}:${i + 1}: not a postland_event_v1 record`)
    })
}

/** Append by atomic rewrite (tmp + rename): a crash never leaves a torn row. Callers hold the `--once` claim. */
function appendLedger(file: string, record: LedgerRecord): void {
  const prior = existsSync(file) ? readFileSync(file, 'utf8') : ''
  const sep = prior === '' || prior.endsWith('\n') ? '' : '\n'
  writeFileAtomic(file, `${prior}${sep}${JSON.stringify(record)}\n`)
}

interface Cursor {
  readonly schema: 'postland_cursor_v1'
  readonly sha: string
  readonly mergedAt: string
  readonly updatedAt: string
}

function readCursor(file: string): Pick<Cursor, 'sha' | 'mergedAt'> | null {
  if (!existsSync(file)) return null
  const raw: unknown = JSON.parse(readFileSync(file, 'utf8'))
  if (
    !isRecord(raw) ||
    raw.schema !== 'postland_cursor_v1' ||
    typeof raw.sha !== 'string' ||
    typeof raw.mergedAt !== 'string'
  ) {
    throw new Error(`${file}: not a postland_cursor_v1 document`)
  }
  return { sha: raw.sha, mergedAt: raw.mergedAt }
}

function runBacklog(plan: PostLandPlan, event: MainLandingEvent, paths: Paths): BacklogOutcome {
  if (plan.backlogIds.length === 0) return { kind: 'none' }
  try {
    const doneElsewhere = mutateBacklog(paths.backlog, items => {
      const r = settleLandedItems(items, plan.backlogIds, event.sha, new Date().toISOString())
      return { items: r.items, result: r.doneElsewhere }
    })
    const elsewhere = new Set(doneElsewhere.map(d => d.id))
    return { kind: 'done', ids: plan.backlogIds.filter(id => !elsewhere.has(id)), doneElsewhere }
  } catch (err) {
    return { kind: 'failed', detail: errText(err) }
  }
}

type ReplayRan = Extract<ReplayOutcome, { readonly kind: 'ran' }>

/** The report's recording window (`unknown` unless it names a parseable start: read as stale). */
function recordedWindowOf(report: Record<string, unknown>): BundleRecordedWindow {
  const recorded = isRecord(report.provenance) ? report.provenance.recorded : null
  if (!isRecord(recorded)) return { kind: 'unknown' }
  const { kind, oldest, newest } = recorded
  return (kind === 'stamped' || kind === 'http_date') &&
    typeof oldest === 'string' &&
    typeof newest === 'string' &&
    !Number.isNaN(Date.parse(oldest))
    ? { kind, oldest, newest }
    : { kind: 'unknown' }
}

/** The `--json` report of a finished replay; null when it is missing or lacks its counters (no verdict). */
function readReplayReport(reportPath: string, exitCode: number): ReplayRan | null {
  if (!existsSync(reportPath)) return null
  const report: unknown = JSON.parse(readFileSync(reportPath, 'utf8'))
  if (
    !isRecord(report) ||
    typeof report.fpP0 !== 'number' ||
    typeof report.replayed !== 'number' ||
    typeof report.bundleSha256 !== 'string'
  ) {
    return null
  }
  const age = staleness({ recorded: recordedWindowOf(report) }, Date.now(), DEFAULT_MAX_AGE_HOURS)
  const d = report.delta
  const count = (v: unknown): number => (Array.isArray(v) ? v.length : 0)
  return {
    kind: 'ran',
    exitCode,
    fpP0: report.fpP0,
    replayed: report.replayed,
    delta: isRecord(d)
      ? {
          newlyUnlocked: count(d.newlyUnlocked),
          regressed: count(d.regressed),
          newFpDecoys: count(d.newFpDecoys),
        }
      : null,
    bundle: { sha256: report.bundleSha256, ageHours: age.ageHours, stale: age.stale },
    reportPath,
  }
}

/**
 * `--baseline` args for the last conclusive report. A report from another schema (pre-upgrade `last.json`) is retired:
 * proof-gt-replay refuses it (usage exit 64), and since only a conclusive run refreshes `last.json`, keeping it would wedge
 * every later replay. An unparseable file is still passed so proof-gt-replay fails closed on it.
 */
function baselineArgs(baseline: string): string[] {
  if (!existsSync(baseline)) return []
  let schema: unknown
  try {
    const doc: unknown = JSON.parse(readFileSync(baseline, 'utf8'))
    schema = isRecord(doc) ? doc.schema : undefined
  } catch {
    return ['--baseline', baseline]
  }
  if (schema === PROOF_GT_REPORT_SCHEMA) return ['--baseline', baseline]
  process.stderr.write(
    `postland: retiring replay baseline ${baseline} (schema ${JSON.stringify(schema)} != ${PROOF_GT_REPORT_SCHEMA})\n`,
  )
  rmSync(baseline, { force: true })
  return []
}

function runReplay(plan: PostLandPlan, event: MainLandingEvent, paths: Paths): ReplayOutcome {
  if (!plan.replayCassettes) return { kind: 'none' }
  if (!existsSync(paths.cassettes)) return { kind: 'no_cassettes', path: paths.cassettes }
  mkdirSync(paths.replayDir, { recursive: true, mode: 0o700 })
  const reportPath = join(paths.replayDir, `${event.sha}.json`)
  const baseline = join(paths.replayDir, 'last.json')
  const args = [
    join(REPO_ROOT, 'scripts', 'proof-gt-replay.mts'),
    '--cassettes',
    paths.cassettes,
    '--fail-on-fp',
    '--json',
    reportPath,
    ...baselineArgs(baseline),
  ]
  const child = spawnSync(process.execPath, args, { cwd: REPO_ROOT, encoding: 'utf8' })
  const exit: ChildExit = child.error
    ? { kind: 'spawn_error', message: child.error.message }
    : closeExit(child.status, child.signal, '')
  // proof-gt-replay: 0 ok, 1 fpP0 > 0 under --fail-on-fp (both wrote the report), anything else is no verdict.
  const verdict = childVerdict(exit, 'proof-gt-replay', code =>
    code === 0 || code === 1 ? readReplayReport(reportPath, code) : null,
  )
  return foldInfraVerdict<ReplayRan, ReplayOutcome>(verdict, {
    conclusive: ran => {
      copyFileSync(reportPath, baseline)
      return ran
    },
    inconclusive: (_fault, detail) => {
      const tail = `${child.stderr ?? ''}`.trim().split('\n').slice(-3).join(' | ')
      return { kind: 'failed', detail: `${detail}: ${tail}` }
    },
  })
}

function runVerify(plan: PostLandPlan, event: MainLandingEvent, paths: Paths): VerifyOutcome {
  const slice = plan.verifySlice
  if (slice === null) return { kind: 'none' }
  try {
    return enqueueVerifyJob({ sha: event.sha, stream: event.stream, ...slice }, paths.cacheDir)
  } catch (err) {
    return { kind: 'failed', detail: errText(err) }
  }
}

const failedActions = (a: Actions): string[] =>
  Object.entries(a).flatMap(([name, o]) =>
    o.kind === 'failed' ? [`${name}: ${(o as { detail: string }).detail}`] : [],
  )

interface OnceSummary {
  readonly cursor: 'none' | 'found' | 'missing'
  readonly malformedLines: readonly number[]
  readonly scanned: number
  readonly landed: readonly LedgerRecord[]
  readonly groupsCompleted: readonly LedgerRecord[]
  readonly alreadyProcessed: readonly string[]
  readonly wouldFire: readonly { readonly stream: string; readonly sha: string }[]
  readonly failure: string | null
}

function completedGroup(plan: PostLandPlan, ledger: readonly LedgerKey[]): LedgerRecord | null {
  const handoff = plan.handoff
  if (handoff === null) return null
  if (ledger.some(r => r.kind === 'handoffGroupComplete' && r.group === handoff.group)) return null
  const landings = new Map<string, string>()
  for (const r of ledger) {
    if (r.kind === 'landed' && r.handoffGroup === handoff.group) landings.set(r.stream, r.sha)
  }
  if (landings.size < handoff.total) return null
  return {
    schema: 'postland_event_v1',
    kind: 'handoffGroupComplete',
    at: new Date().toISOString(),
    group: handoff.group,
    total: handoff.total,
    landings: [...landings].map(([stream, sha]) => ({ stream, sha })),
  }
}

function runOnce(paths: Paths, dryRun: boolean): OnceSummary {
  const plans = new Map(readPostLandSpecs(paths.cacheDir).map(s => [s.plan.stream, s.plan]))
  const ledger = readLedger(paths.ledger)
  const cursor = readCursor(paths.cursor)
  const tail = readMainLandingEventsSince(cursor?.sha, paths.events)
  const landed: LedgerRecord[] = []
  const groupsCompleted: LedgerRecord[] = []
  const alreadyProcessed: string[] = []
  const wouldFire: { stream: string; sha: string }[] = []
  let failure: string | null = null
  for (const event of tail.events) {
    const plan = plans.get(event.stream)
    const done = ledger.some(
      r => r.kind === 'landed' && r.stream === event.stream && r.sha === event.sha,
    )
    if (plan !== undefined && done) alreadyProcessed.push(`${event.stream}@${event.sha}`)
    if (plan !== undefined && !done) {
      if (dryRun) {
        wouldFire.push({ stream: event.stream, sha: event.sha })
        continue
      }
      const actions: Actions = {
        backlog: runBacklog(plan, event, paths),
        replay: runReplay(plan, event, paths),
        verify: runVerify(plan, event, paths),
        notify:
          plan.notifyRoom === null ? { kind: 'none' } : { kind: 'emitted', note: plan.notifyRoom },
      }
      const failed = failedActions(actions)
      if (failed.length > 0) {
        failure = `${event.stream}@${event.sha}: ${failed.join('; ')}`
        break
      }
      const record: LedgerRecord = {
        schema: 'postland_event_v1',
        kind: 'landed',
        at: new Date().toISOString(),
        stream: event.stream,
        sha: event.sha,
        branch: event.branch,
        mergedAt: event.mergedAt,
        handoffGroup: plan.handoff?.group ?? null,
        actions,
      }
      appendLedger(paths.ledger, record)
      ledger.push(record)
      landed.push(record)
      const group = completedGroup(plan, ledger)
      if (group !== null) {
        appendLedger(paths.ledger, group)
        ledger.push(group)
        groupsCompleted.push(group)
      }
    }
    if (!dryRun) {
      const next: Cursor = {
        schema: 'postland_cursor_v1',
        sha: event.sha,
        mergedAt: event.mergedAt,
        updatedAt: new Date().toISOString(),
      }
      writeFileAtomic(paths.cursor, `${JSON.stringify(next, null, 2)}\n`)
    }
  }
  return {
    cursor: tail.cursor,
    malformedLines: tail.malformedLines,
    scanned: tail.events.length,
    landed,
    groupsCompleted,
    alreadyProcessed,
    wouldFire,
    failure,
  }
}

/** A real `--once`: either it held the claim and ran, or another live hook holds it (nothing read or written). */
type OnceRun =
  | { readonly kind: 'ran'; readonly summary: OnceSummary }
  | { readonly kind: 'busy'; readonly holderPid: number }

/** Fold consecutive passes of one claimant into one summary (the first pass's cursor state, every pass's work). */
function mergePasses(passes: readonly [OnceSummary, ...OnceSummary[]]): OnceSummary {
  const last = passes[passes.length - 1] ?? passes[0]
  return {
    cursor: passes[0].cursor,
    malformedLines: [...new Set(passes.flatMap(p => p.malformedLines))],
    scanned: passes.reduce((n, p) => n + p.scanned, 0),
    landed: passes.flatMap(p => p.landed),
    groupsCompleted: passes.flatMap(p => p.groupsCompleted),
    alreadyProcessed: passes.flatMap(p => p.alreadyProcessed),
    wouldFire: passes.flatMap(p => p.wouldFire),
    failure: last.failure,
  }
}

/**
 * Hold the claim for a pass, release it, then re-read the tail: a landing appended while we held the claim had its own
 * hook exit POSTLAND_ONCE_BUSY, so nobody else will process it unless we do. Re-reading AFTER the release closes the
 * window: any hook that saw us busy appended its landing before our release, so the re-read sees it; a landing appended
 * after the release has a hook that can win the claim itself (if we lose the re-claim, that holder owns the tail).
 */
function runOnceExclusive(paths: Paths): OnceRun {
  const claim = { stateDir: paths.cacheDir, pidFile: paths.onceLock }
  const passes: OnceSummary[] = []
  const done = (): OnceRun => {
    const [first, ...rest] = passes
    return first === undefined
      ? { kind: 'busy', holderPid: readPidLockHolder(paths.onceLock) }
      : { kind: 'ran', summary: mergePasses([first, ...rest]) }
  }
  for (;;) {
    if (!acquirePidLock(claim)) return done()
    try {
      passes.push(runOnce(paths, false))
    } finally {
      releasePidLock(claim)
    }
    if (passes[passes.length - 1]?.failure !== null) return done()
    const cursor = readCursor(paths.cursor)
    if (readMainLandingEventsSince(cursor?.sha, paths.events).events.length === 0) return done()
  }
}

function status(paths: Paths) {
  const specs = readPostLandSpecs(paths.cacheDir)
  const ledger = readLedger(paths.ledger)
  const cursor = readCursor(paths.cursor)
  const tail = readMainLandingEventsSince(cursor?.sha, paths.events)
  const streams = new Set(specs.map(s => s.plan.stream))
  const groups = new Map<string, { total: number; landed: Set<string>; complete: boolean }>()
  for (const { plan } of specs) {
    if (plan.handoff === null) continue
    const g = groups.get(plan.handoff.group) ?? {
      total: plan.handoff.total,
      landed: new Set<string>(),
      complete: false,
    }
    groups.set(plan.handoff.group, g)
  }
  for (const r of ledger) {
    if (r.kind === 'landed' && r.handoffGroup !== null)
      groups.get(r.handoffGroup)?.landed.add(r.stream)
    if (r.kind === 'handoffGroupComplete') {
      const g = groups.get(r.group)
      if (g) g.complete = true
    }
  }
  return {
    paths,
    cursor,
    cursorState: tail.cursor,
    malformedLines: tail.malformedLines,
    pendingLandings: tail.events.length,
    pendingMatched: tail.events
      .filter(e => streams.has(e.stream))
      .map(e => ({ stream: e.stream, sha: e.sha })),
    specs: specs.map(s => ({ registeredAt: s.registeredAt, spec: s.spec })),
    handoffGroups: [...groups].map(([group, g]) => ({
      group,
      total: g.total,
      landed: [...g.landed].sort(),
      complete: g.complete,
    })),
  }
}

function main(argv: readonly string[]): number {
  const { values } = parseArgs({
    args: [...argv],
    options: {
      once: { type: 'boolean' },
      'dry-run': { type: 'boolean' },
      register: { type: 'string' },
      status: { type: 'boolean' },
      json: { type: 'boolean' },
      events: { type: 'string' },
      'cache-dir': { type: 'string' },
      'backlog-file': { type: 'string' },
      cassettes: { type: 'string' },
      help: { type: 'boolean', short: 'h' },
    },
    strict: true,
    allowPositionals: false,
  })
  if (values.help) {
    process.stdout.write(`${USAGE}\n`)
    return 0
  }
  const modes = [values.once, values.register !== undefined, values.status].filter(Boolean)
  if (modes.length !== 1) throw new UsageError('pick exactly one of --once, --register, --status')
  if (values['dry-run'] && !values.once) throw new UsageError('--dry-run only applies to --once')
  const cacheDir = resolve(values['cache-dir'] ?? defaultPostLandCacheDir())
  const paths: Paths = {
    events: resolve(values.events ?? defaultMainLandingLogPath()),
    cacheDir,
    backlog: resolve(values['backlog-file'] ?? defaultBacklogPath(process.env)),
    cassettes: resolve(values.cassettes ?? join(cacheDir, 'proof-gt-cassettes', 'latest.jsonl.gz')),
    ledger: join(cacheDir, 'postland-events.jsonl'),
    cursor: join(cacheDir, 'postland-cursor.json'),
    replayDir: join(cacheDir, 'postland-replay'),
    onceLock: join(cacheDir, 'postland-once.pid'),
  }
  const out = (v: unknown, text: string): void => {
    process.stdout.write(values.json ? `${JSON.stringify(v, null, 2)}\n` : `${text}\n`)
  }
  if (values.register !== undefined) {
    let raw: unknown
    try {
      raw = JSON.parse(values.register)
    } catch (err) {
      throw new PostLandSpecError(`--register is not JSON: ${errText(err)}`)
    }
    const r = registerPostLandSpec(raw, cacheDir)
    out(r, `POSTLAND_REGISTER ${r.outcome} ${r.spec.stream}`)
    return 0
  }
  if (values.status) {
    const s = status(paths)
    out(
      s,
      [
        `cursor: ${s.cursor?.sha ?? '(none)'} (${s.cursorState}); pending landings: ${s.pendingLandings}`,
        `specs: ${s.specs.map(x => x.spec.stream).join(', ') || '(none)'}`,
        ...s.pendingMatched.map(p => `pending: ${p.stream}@${p.sha}`),
        ...s.handoffGroups.map(
          g => `group ${g.group}: ${g.landed.length}/${g.total}${g.complete ? ' complete' : ''}`,
        ),
      ].join('\n'),
    )
    return 0
  }
  const run: OnceRun =
    values['dry-run'] === true
      ? { kind: 'ran', summary: runOnce(paths, true) }
      : runOnceExclusive(paths)
  if (run.kind === 'busy') {
    out(
      { busy: true, holderPid: run.holderPid, lock: paths.onceLock },
      `POSTLAND_ONCE_BUSY holder=${run.holderPid} (the holder re-reads the log before it exits)`,
    )
    return 0
  }
  const { summary } = run
  if (summary.malformedLines.length > 0) {
    process.stderr.write(
      `coord-postland-hook: ${paths.events}: malformed line(s) ${summary.malformedLines.join(',')}\n`,
    )
  }
  if (summary.cursor === 'missing') {
    process.stderr.write(
      'coord-postland-hook: cursor sha not in the event log; rescanned all (ledger dedups)\n',
    )
  }
  out(
    summary,
    [
      `POSTLAND_ONCE scanned=${summary.scanned} landed=${summary.landed.length} ` +
        `groupsCompleted=${summary.groupsCompleted.length} alreadyProcessed=${summary.alreadyProcessed.length}` +
        (values['dry-run'] ? ` wouldFire=${summary.wouldFire.length}` : ''),
      ...summary.landed.map(r => `POSTLAND_LANDED ${JSON.stringify(r)}`),
      ...summary.groupsCompleted.map(r => `POSTLAND_GROUP_COMPLETE ${JSON.stringify(r)}`),
      ...summary.wouldFire.map(w => `POSTLAND_WOULD_FIRE ${w.stream}@${w.sha}`),
    ].join('\n'),
  )
  if (summary.failure !== null) {
    process.stderr.write(`coord-postland-hook: action failed, cursor held: ${summary.failure}\n`)
    return 1
  }
  return 0
}

if (import.meta.main) {
  try {
    process.exitCode = main(process.argv.slice(2))
  } catch (err) {
    const usage = err instanceof UsageError || err instanceof PostLandSpecError
    const parse =
      err instanceof TypeError && 'code' in err && String(err.code).startsWith('ERR_PARSE_ARGS')
    process.stderr.write(
      `coord-postland-hook: ${errText(err)}${usage || parse ? `\n${USAGE}` : ''}\n`,
    )
    process.exitCode = usage || parse ? 2 : 1
  }
}
