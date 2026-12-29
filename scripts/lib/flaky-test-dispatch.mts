/**
 * FLAKY-TESTS rule b: the FIRST flaky row per test auto-dispatches exactly one fix worker (stream
 * `fix-flaky-<slug>`, merge-train P1 lane, evidence quoted in the brief) through scripts/kovo-dispatch.mjs. The spawn
 * is detached and never awaited: merge-batch runs this under the batch merge lock (so one ledger writer), and a
 * dispatcher that back-pressure parks may not start for a long time. The attempt is ledgered `flaky_spawned` (pid,
 * log offset) and owns the test at once; the next sweep (`settleFlakyStarts`: every dispatch pass and the daemon's
 * quarantine sweep, outside the lock) reads the post-merge P0 start / queue-wait markers from that log slice.
 * scripts/check-merge-lock-no-child-wait.mts rejects any child wait reachable from a locked section. Dedupe:
 *
 *   live owner, fix not landed          -> `owned` (no second worker). Live = the claim holder (else the ledger
 *                                          owner pid) is alive, or its `agents/<stream>` branch has commits past
 *                                          the merge-batch base tip (flaky-owner-claim.mts).
 *   dead owner without branch commits   -> reclaimable: competes for a dispatch slot like an unowned test
 *   fix landed, test FLAKY again        -> `structural`: one `FLAKY_STRUCTURAL` ticket line in
 *                                          `<state>/merge-logs/flaky-structural-tickets.log` + `flaky_structural` row
 *                                          (AGENTS.md rule 6: a repeat after a point fix needs a structural ticket)
 *   structural line already written     -> `structural_open`
 *   every flaky row since the latest landed fix (all rows when none landed) only timed out, no live owner, no
 *   structural line                     -> `load_only`: one `FLAKY_LOAD_ONLY` line, no worker, no deferral, no
 *                                          structural line (flaky-test-ledger.mts `isLoadOnly`). A busy host timed it
 *                                          out; slow tests are shortened from the flake ledgers. The first `failure`
 *                                          or `unknown` row brings back the rules above.
 *   otherwise                           -> dispatch; a lint / spawn failure (or, next sweep, a dispatcher that died
 *                                          before its start marker) ledgers `flaky_dispatch_error`; the next pass
 *                                          retries.
 *
 * Dispatch candidates (fresh tests plus tests still `flaky_deferred` from an earlier run) are ranked by recurrence
 * (distinct base SHAs since the latest landed fix, then newest flaky row first) and paced by real pool headroom
 * (flaky-pool-headroom.mts: how many `coding-worker` jobs pool-scheduler admits right now). Candidates past the
 * admitted count are ledgered `flaky_deferred` with the scheduler's wait reason (shown by `--status`) and retried
 * on the next merge-batch run. Each dispatch holds the shared single-owner pid claim (pid-claim.mts) at
 * `<state>/flaky-dispatch/<stream>.pid`: claimed by merge-batch, moved to the dispatcher pid at spawn, released on a
 * pre-spawn failure.
 *
 * `KOVO_FLAKY_AUTODISPATCH=0` disables the spawn only (tests / offline; default ON, mirrors the P0 switch).
 */
import { type ChildProcess, spawn } from 'node:child_process'
import { appendFileSync, closeSync, fstatSync, mkdirSync, openSync, readFileSync } from 'node:fs'
import { writeGeneratedBrief } from './log-redact.mts'
import { dirname, join } from 'node:path'
import { generatedRawFactsLine } from './raw-facts-justification.mts'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import {
  type FlakyRow,
  type FlakyTestRow,
  appendFlakyRows,
  flakyStream,
  flakyStructuralLogPath,
  foldFlakyLedger,
  isLoadOnly,
  readFlakyRows,
} from './flaky-test-ledger.mts'
import { QUEUE_WAIT_MARKER, START_MARKER } from './post-merge-p0-dispatch.mts'
import { readP0Stall } from './post-merge-p0-stall.mts'
import { safeKillGroupNote } from './merge-infra-safe-kill.mts'
import { type BootIdentity, type OwnerAlive, bootIdentity, ownerAlive } from './boot-safe-lock.mts'
import { releasePidLock, transferPidLock } from './pid-claim.mts'
import { type FlakyHeadroom, probeFlakyHeadroom } from './flaky-pool-headroom.mts'
import {
  type FlakyOwnerCtx,
  claimFlakyStream,
  flakyClaimPaths,
  flakyOwnerLive,
  rankFlakyCandidates,
} from './flaky-owner-claim.mts'

const sibling = (rel: string) => new URL(rel, import.meta.url).href
const { lintWorkerBrief } = (await import(sibling('../check-worker-brief.mjs'))) as {
  lintWorkerBrief(text: string): { ok: boolean; findings: Array<{ id: string; line: number }> }
}

export const FLAKY_AUTODISPATCH_ENV = 'KOVO_FLAKY_AUTODISPATCH'
const START_TAIL_CHARS = 2048 // kovo-cap: render:lane=stderr-diagnostic

type LedgerOwner = {
  readonly stream: string
  readonly pid: number
  readonly owner: BootIdentity | null
}
export type FlakyAction =
  | { readonly kind: 'dispatch'; readonly reclaim: LedgerOwner | null }
  | { readonly kind: 'owned'; readonly stream: string }
  | { readonly kind: 'structural'; readonly fixedBy: string }
  | { readonly kind: 'structural_open' }
  | { readonly kind: 'load_only'; readonly rows: number }

/**
 * Decision for a test with a flaky_test row already in `rows`. `ownerLive` decides whether the recorded owner still
 * owns it (flaky-owner-claim.mts `flakyOwnerLive`); a dead owner is reclaimed through a fresh dispatch.
 */
export function planFlakyAction(
  rows: readonly FlakyRow[],
  test: string,
  ownerLive: (owner: LedgerOwner) => boolean,
): FlakyAction {
  const s = foldFlakyLedger(rows).get(test)
  const loadOnly =
    s && isLoadOnly(s) ? ({ kind: 'load_only', rows: s.sinceFix.rows } as const) : null
  if (s?.fixLanded && s.repeatsAfterFix > 0) {
    if (s.structural) return { kind: 'structural_open' }
    return loadOnly ?? { kind: 'structural', fixedBy: s.fixLanded.sha }
  }
  if (s?.owner && ownerLive(s.owner)) return { kind: 'owned', stream: s.owner.stream }
  if (loadOnly) return loadOnly
  return { kind: 'dispatch', reclaim: s?.owner ?? null }
}

export function flakyDispatchArgv(stream: string, promptFile: string): string[] {
  return [
    'scripts/kovo-dispatch.mjs',
    '--stream',
    stream,
    '--prompt-file',
    promptFile,
    '--model',
    'opus',
    '--mode',
    'implement',
    '--pool',
    'auto',
    '--auto-merge',
    '--auto-repair',
    '1',
    '--merge-priority',
    'p1',
  ]
}

/** Worker brief with the ledger evidence. Pure. */
export function buildFlakyBrief(row: FlakyTestRow, stream: string): string {
  const byOrigin = flakyBriefByOrigin(row)
  return [
    `# Fix flaky test ${row.test}`,
    '',
    byOrigin.goal,
    '',
    generatedRawFactsLine('repair'),
    '',
    '## Evidence (flaky ledger)',
    `- test: ${row.test}`,
    `- failing case(s): ${row.cases.length ? row.cases.join(' | ') : '(not named by the gate log)'}`,
    `- base sha: ${row.baseSha}`,
    byOrigin.tally,
    `- ${byOrigin.logLabel}: ${row.log || '-'}`,
    `- ledger row: ${row.id}`,
    '',
    '## Required',
    '- Find the nondeterminism class (timing, ordering, shared state, port/clock races) and fix it at the source;',
    '  never add retries or sleeps that hide it.',
    ...byOrigin.required,
    '- Prove it: run the test file in a loop (>= 20 runs) and report the pass count in the commit message.',
    `- Stay on branch agents/${stream}; one narrow change.`,
    '',
  ].join('\n')
}

function flakyBriefByOrigin(row: FlakyTestRow): {
  goal: string
  tally: string
  logLabel: string
  required: string[]
} {
  switch (row.origin) {
    case 'gate_rerun':
      return {
        goal:
          'Goal: make this test deterministic. It failed a merge-batch gate and then failed ' +
          `${row.fails}/${row.runs} re-runs on the unchanged base, so merge-batch classified it FLAKY, landed the ` +
          'batch and auto-quarantined the failing case(s) for 24h (tests/QUARANTINE.json). Expired quarantine ' +
          'entries fail the gate and any quarantine entry blocks releases.',
        tally: `- base re-runs failed: ${row.fails}/${row.runs}`,
        logLabel: 'gate log',
        required: [
          `- Remove the auto-quarantine entries for ${row.test} from tests/QUARANTINE.json in the same change.`,
        ],
      }
    case 'flake_ledger':
      return {
        goal:
          'Goal: make this test deterministic. It keeps failing under gate concurrency and passing its isolated ' +
          'retry (FLAKY_PASS in flake-ledger.jsonl) on more than one base commit, so the gate stays green while ' +
          'the flake recurs; it is not quarantined.',
        tally: `- FLAKY_PASS rows on this base: ${row.fails} (each: 1 concurrent fail + 1 isolated pass)`,
        logLabel: 'flake ledger',
        required: [],
      }
    default:
      return assertNeverOrigin(row.origin)
  }
}

function assertNeverOrigin(x: never): never {
  throw new Error(`unhandled flaky_test origin: ${JSON.stringify(x)}`)
}

export interface FlakyDispatchDeps {
  readonly env: NodeJS.ProcessEnv
  readonly spawn: typeof spawn
  readonly say: (m: string) => void
  readonly now: () => Date
  /** Recorded-owner liveness: the pid plus its boot-safe identity (default `ownerAlive`). */
  readonly isAlive: OwnerAlive
  /** Fix workers the pool admits right now, at most `wanted` (default: flaky-pool-headroom.mts). */
  readonly headroom: (wanted: number) => Promise<FlakyHeadroom>
}
export const defaultFlakyDispatchDeps = (say: (m: string) => void): FlakyDispatchDeps => ({
  env: process.env,
  spawn,
  say,
  now: () => new Date(),
  isAlive: ownerAlive,
  headroom: probeFlakyHeadroom,
})

export interface FlakyDispatchOutcome {
  readonly test: string
  readonly action: FlakyAction['kind'] | 'disabled' | 'error' | 'deferred'
  readonly stream: string
  readonly pid?: number
  readonly reason?: string
}

/**
 * Act on freshly ledgered flaky rows (one action per test). Tests deferred by an earlier run for pool headroom are
 * candidates again even without a fresh row. `ctx.baseSha` = the merge-batch base tip (owner branch progress).
 */
export async function handleFlakyRows(
  ctx: FlakyOwnerCtx,
  fresh: readonly FlakyTestRow[],
  deps: FlakyDispatchDeps,
): Promise<FlakyDispatchOutcome[]> {
  const latest = new Map<string, FlakyTestRow>()
  for (const r of fresh) latest.set(r.test, r)
  for (const s of foldFlakyLedger(readFlakyRows(ctx.stateDir)).values())
    if (s.deferred && s.last && !latest.has(s.test)) latest.set(s.test, s.last)
  return dispatchFlakyFixes(ctx, [...latest.values()], deps)
}

/**
 * The one rule-b action path for `latest` (one flaky_test row per test, its brief evidence): live owner -> `owned`,
 * repeat after a landed fix -> structural, timeouts only -> `load_only`, else a paced dispatch (merge-batch via
 * handleFlakyRows, and the daemon's quarantine sweep, flaky-quarantine-sweep.mts).
 */
export async function dispatchFlakyFixes(
  ctx: FlakyOwnerCtx,
  latest: readonly FlakyTestRow[],
  deps: FlakyDispatchDeps,
): Promise<FlakyDispatchOutcome[]> {
  const out: FlakyDispatchOutcome[] = []
  settleFlakyStarts(ctx.stateDir, deps) // a dead unstarted attempt is ledgered before ownership is planned
  const rows = readFlakyRows(ctx.stateDir)
  const candidates: Array<{ row: FlakyTestRow; stream: string; reclaim: LedgerOwner | null }> = []
  for (const row of latest) {
    const test = row.test
    const stream = flakyStream(test)
    const plan = planFlakyAction(rows, test, o => flakyOwnerLive(ctx, o, deps.isAlive))
    if (plan.kind === 'owned') out.push({ test, action: 'owned', stream: plan.stream })
    else if (plan.kind === 'structural_open') out.push({ test, action: 'structural_open', stream })
    else if (plan.kind === 'structural')
      out.push(writeStructural(ctx.stateDir, row, plan.fixedBy, deps))
    else if (plan.kind === 'load_only') {
      deps.say(`FLAKY_LOAD_ONLY test=${test} rows=${plan.rows}`)
      out.push({ test, action: 'load_only', stream })
    } else candidates.push({ row, stream, reclaim: plan.reclaim })
  }
  if (!candidates.length) return out
  if (deps.env[FLAKY_AUTODISPATCH_ENV] === '0') {
    for (const { row, stream } of candidates) {
      deps.say(`FLAKY_UNOWNED test=${row.test} stream=${stream} reason=${FLAKY_AUTODISPATCH_ENV}=0`)
      out.push({ test: row.test, action: 'disabled', stream })
    }
    return out
  }
  const ranked = rankFlakyCandidates(rows, candidates)
  const headroom = await deps.headroom(ranked.length).catch((err: unknown): FlakyHeadroom => ({
    slots: 0,
    reason: `headroom probe failed: ${(err as Error)?.message ?? err}`,
  }))
  let started = 0
  for (const [i, c] of ranked.entries()) {
    const rank = `${i + 1}/${ranked.length} distinct_shas=${c.distinctShas}`
    if (started >= headroom.slots) {
      out.push(
        deferFix(
          ctx.stateDir,
          c,
          `pool headroom: ${headroom.reason || 'no free slot'}`,
          rank,
          deps,
        ),
      )
      continue
    }
    if (c.reclaim)
      deps.say(
        `FLAKY_RECLAIM test=${c.row.test} stream=${c.stream} dead_pid=${c.reclaim.pid} (no branch commits)`,
      )
    const o = await dispatchFix(ctx, c.row, c.stream, deps)
    if (o.action === 'dispatch') started += 1
    out.push(o)
  }
  return out
}

function deferFix(
  stateDir: string,
  c: { readonly row: FlakyTestRow; readonly stream: string },
  reason: string,
  rank: string,
  deps: FlakyDispatchDeps,
): FlakyDispatchOutcome {
  const test = c.row.test
  // One row per reason change: re-deferring every run for the same reason adds no evidence.
  if (foldFlakyLedger(readFlakyRows(stateDir)).get(test)?.deferred?.reason !== reason)
    appendFlakyRows(stateDir, [
      { kind: 'flaky_deferred', test, stream: c.stream, reason, ts: deps.now().toISOString() },
    ])
  deps.say(`FLAKY_DEFERRED test=${test} stream=${c.stream} rank=${rank} reason=${reason}`)
  return { test, action: 'deferred', stream: c.stream, reason }
}

function writeStructural(
  stateDir: string,
  row: FlakyTestRow,
  fixedBy: string,
  deps: FlakyDispatchDeps,
): FlakyDispatchOutcome {
  const ts = deps.now().toISOString()
  const line =
    `FLAKY_STRUCTURAL test=${row.test} fixed_by=${fixedBy.slice(0, 12)} repeat=${row.id} ` +
    `base=${row.baseSha.slice(0, 12)} fails=${row.fails}/${row.runs} log=${row.log || '-'} ` +
    'action=structural ticket (AGENTS.md rule 6): the point fix did not hold; fix the shared nondeterminism class'
  const file = flakyStructuralLogPath(stateDir)
  mkdirSync(dirname(file), { recursive: true })
  appendFileSync(file, `${ts} ${line}\n`)
  appendFlakyRows(stateDir, [
    { kind: 'flaky_structural', test: row.test, fixedBy, flakyId: row.id, ts },
  ])
  deps.say(line)
  return { test: row.test, action: 'structural', stream: flakyStream(row.test) }
}

async function dispatchFix(
  ctx: FlakyOwnerCtx,
  row: FlakyTestRow,
  stream: string,
  deps: FlakyDispatchDeps,
): Promise<FlakyDispatchOutcome> {
  const claim = claimFlakyStream(ctx, stream, deps.isAlive)
  if (claim.kind === 'held') return { test: row.test, action: 'owned', stream, pid: claim.holder }
  const paths = flakyClaimPaths(ctx.stateDir, stream)
  const fail = (reason: string): FlakyDispatchOutcome => {
    releasePidLock(paths, { pid: process.pid })
    const clean = reason.replace(/\s+/g, ' ').trim()
    appendFlakyRows(ctx.stateDir, [
      {
        kind: 'flaky_dispatch_error',
        test: row.test,
        stream,
        reason: clean,
        ts: deps.now().toISOString(),
      },
    ])
    deps.say(`FLAKY_UNOWNED test=${row.test} stream=${stream} reason=${clean}`)
    return { test: row.test, action: 'error', stream, reason: clean }
  }
  const brief = buildFlakyBrief(row, stream)
  const lint = lintWorkerBrief(brief)
  if (!lint.ok) return fail(`brief lint: ${lint.findings.map(f => `${f.id}@${f.line}`).join(',')}`)
  const dir = join(ctx.stateDir, 'flaky-dispatch')
  const promptFile = join(dir, `${stream}.prompt.md`)
  const logFile = join(ctx.stateDir, 'merge-logs', `flaky-dispatch-${stream}.log`)
  let child: ChildProcess
  let logOffset: number
  try {
    mkdirSync(dir, { recursive: true })
    mkdirSync(dirname(logFile), { recursive: true })
    writeGeneratedBrief(promptFile, brief)
    const fd = openSync(logFile, 'a', 0o600)
    try {
      logOffset = fstatSync(fd).size
      child = deps.spawn(process.execPath, flakyDispatchArgv(stream, promptFile), {
        cwd: ctx.repo,
        env: ensureKovoTmpEnv(deps.env),
        detached: true,
        stdio: ['ignore', fd, fd],
      })
    } finally {
      closeSync(fd)
    }
  } catch (err) {
    return fail(`spawn error: ${(err as Error)?.message ?? err}`)
  }
  // Never awaited: the caller may hold the merge lock (merge-batch), and a parked dispatcher may never start. The
  // async `error` of a pid-less spawn is reported here; the attempt itself fails below on the missing pid.
  child.once('error', err =>
    deps.say(`FLAKY_SPAWN_ERROR test=${row.test} stream=${stream} reason=${err.message}`),
  )
  child.unref()
  const pid = child.pid
  if (!pid) return fail('dispatcher spawn returned no pid')
  // Handover at spawn: the dispatcher owns the claim (and the test) for as long as it lives.
  if (!transferPidLock(paths, { from: process.pid, to: pid }))
    return fail(
      `claim file changed hands before transfer to dispatcher pid ${pid}${safeKillGroupNote(pid, 'SIGTERM')}`,
    )
  const ts = deps.now().toISOString()
  appendFlakyRows(ctx.stateDir, [
    {
      kind: 'flaky_spawned',
      test: row.test,
      stream,
      pid,
      owner: bootIdentity(pid),
      log: logFile,
      logOffset,
      ts,
    },
  ])
  deps.say(
    `FLAKY_SPAWNED test=${row.test} stream=${stream} pid=${pid} (start verified by the next sweep)`,
  )
  return { test: row.test, action: 'dispatch', stream, pid }
}

export type FlakyStartVerdict =
  | { readonly kind: 'started'; readonly test: string; readonly pid: number }
  | { readonly kind: 'pending'; readonly test: string; readonly pid: number }
  | {
      readonly kind: 'failed'
      readonly test: string
      readonly pid: number
      readonly reason: string
    }

/**
 * The next sweep's start check for every `flaky_spawned` attempt still unverified: its slice of the dispatch log
 * (from `logOffset`) holds the start / queue-wait marker -> `flaky_dispatched`; no marker and the dispatcher pid is
 * alive -> pending (a parked or slow dispatcher owns the test while it lives); no marker and the pid is gone ->
 * `flaky_dispatch_error` with its verdict line, so the test is dispatched again. Liveness is read before the log, so
 * a dispatcher that printed its marker and exited counts as started. Never waits.
 */
export function settleFlakyStarts(
  stateDir: string,
  deps: Pick<FlakyDispatchDeps, 'isAlive' | 'say' | 'now'>,
): FlakyStartVerdict[] {
  const out: FlakyStartVerdict[] = []
  for (const s of foldFlakyLedger(readFlakyRows(stateDir)).values()) {
    const a = s.startPending
    if (!a) continue
    const alive = deps.isAlive(a.pid, a.owner)
    let text: string
    try {
      text = readFileSync(a.log).subarray(a.logOffset).toString('utf8')
    } catch (err) {
      text = ''
      if (alive)
        deps.say(
          `FLAKY_START_LOG_UNREADABLE test=${a.test} log=${a.log}: ${(err as Error).message}`,
        )
    }
    const ts = deps.now().toISOString()
    const tag = `test=${a.test} stream=${a.stream} pid=${a.pid}`
    if (text.includes(START_MARKER) || text.includes(QUEUE_WAIT_MARKER)) {
      const { test, stream, pid, owner, log } = a
      appendFlakyRows(stateDir, [{ kind: 'flaky_dispatched', test, stream, pid, owner, log, ts }])
      deps.say(`FLAKY_OWNED ${tag}`)
      out.push({ kind: 'started', test: a.test, pid: a.pid })
    } else if (alive) {
      deps.say(`FLAKY_START_PENDING ${tag} log=${a.log}`)
      out.push({ kind: 'pending', test: a.test, pid: a.pid })
    } else {
      const slice = { kind: 'attempt', file: a.log, offset: a.logOffset } as const
      const verdict = readP0Stall(slice, START_TAIL_CHARS).verdict
      const reason = `dispatcher pid ${a.pid} exited before its start marker: ${verdict}`
      appendFlakyRows(stateDir, [
        { kind: 'flaky_dispatch_error', test: a.test, stream: a.stream, reason, ts },
      ])
      deps.say(`FLAKY_UNOWNED ${tag} reason=${reason}`)
      out.push({ kind: 'failed', test: a.test, pid: a.pid, reason })
    }
  }
  return out
}
