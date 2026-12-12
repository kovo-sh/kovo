/**
 * FLAKY-TESTS rule b: the FIRST flaky row per test auto-dispatches exactly one fix worker (stream
 * `fix-flaky-<slug>`, merge-train P1 lane, evidence quoted in the brief) through scripts/kovo-dispatch.mjs, with the
 * post-merge P0 dispatch's start-marker handshake (post-merge-p0-dispatch.mts awaitStart). Dedupe is the flaky
 * ledger (flaky-test-ledger.mts; merge-batch runs under the batch merge lock, so one writer):
 *
 *   owner recorded, fix not landed      -> `owned` (no second worker)
 *   fix landed, test FLAKY again        -> `structural`: one `FLAKY_STRUCTURAL` ticket line in
 *                                          `<state>/merge-logs/flaky-structural-tickets.log` + `flaky_structural` row
 *                                          (AGENTS.md rule 6: a repeat after a point fix needs a structural ticket)
 *   structural line already written     -> `structural_open`
 *   otherwise                           -> dispatch; any lint / spawn / start failure ledgers `flaky_dispatch_error`
 *                                          and the next flaky row retries.
 *
 * `KOVO_FLAKY_AUTODISPATCH=0` disables the spawn only (tests / offline; default ON, mirrors the P0 switch).
 */
import { type ChildProcess, spawn } from 'node:child_process'
import { appendFileSync, closeSync, fstatSync, mkdirSync, openSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import {
  type FlakyRow,
  type FlakyTestRow,
  appendFlakyRows,
  flakyStream,
  flakyStructuralLogPath,
  foldFlakyLedger,
  readFlakyRows,
} from './flaky-test-ledger.mts'
import { type AttemptLog, P0_START_TIMEOUT_MS, awaitStart } from './post-merge-p0-dispatch.mts'

const sibling = (rel: string) => new URL(rel, import.meta.url).href
const { lintWorkerBrief } = (await import(sibling('../check-worker-brief.mjs'))) as {
  lintWorkerBrief(text: string): { ok: boolean; findings: Array<{ id: string; line: number }> }
}

export const FLAKY_AUTODISPATCH_ENV = 'KOVO_FLAKY_AUTODISPATCH'

export type FlakyAction =
  | { readonly kind: 'dispatch' }
  | { readonly kind: 'owned'; readonly stream: string }
  | { readonly kind: 'structural'; readonly fixedBy: string }
  | { readonly kind: 'structural_open' }

/** Pure decision for a test that was just ledgered FLAKY (its flaky_test row is already in `rows`). */
export function planFlakyAction(rows: readonly FlakyRow[], test: string): FlakyAction {
  const s = foldFlakyLedger(rows).get(test)
  if (s?.fixLanded && s.repeatsAfterFix > 0) {
    return s.structural
      ? { kind: 'structural_open' }
      : { kind: 'structural', fixedBy: s.fixLanded.sha }
  }
  if (s?.owner) return { kind: 'owned', stream: s.owner.stream }
  return { kind: 'dispatch' }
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
  readonly startTimeoutMs: number
  readonly pollMs: number
  readonly say: (m: string) => void
  readonly now: () => Date
}
export const defaultFlakyDispatchDeps = (say: (m: string) => void): FlakyDispatchDeps => ({
  env: process.env,
  spawn,
  startTimeoutMs: P0_START_TIMEOUT_MS,
  pollMs: 250,
  say,
  now: () => new Date(),
})

export interface FlakyDispatchOutcome {
  readonly test: string
  readonly action: FlakyAction['kind'] | 'disabled' | 'error'
  readonly stream: string
  readonly pid?: number
  readonly reason?: string
}

/** Act on freshly ledgered flaky rows (one action per test). */
export async function handleFlakyRows(
  ctx: { readonly repo: string; readonly stateDir: string },
  fresh: readonly FlakyTestRow[],
  deps: FlakyDispatchDeps,
): Promise<FlakyDispatchOutcome[]> {
  const out: FlakyDispatchOutcome[] = []
  for (const test of [...new Set(fresh.map(r => r.test))]) {
    const row = fresh.filter(r => r.test === test).at(-1) as FlakyTestRow
    const stream = flakyStream(test)
    const plan = planFlakyAction(readFlakyRows(ctx.stateDir), test)
    if (plan.kind === 'owned') out.push({ test, action: 'owned', stream: plan.stream })
    else if (plan.kind === 'structural_open') out.push({ test, action: 'structural_open', stream })
    else if (plan.kind === 'structural')
      out.push(writeStructural(ctx.stateDir, row, plan.fixedBy, deps))
    else out.push(await dispatchFix(ctx, row, stream, deps))
  }
  return out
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
  ctx: { readonly repo: string; readonly stateDir: string },
  row: FlakyTestRow,
  stream: string,
  deps: FlakyDispatchDeps,
): Promise<FlakyDispatchOutcome> {
  if (deps.env[FLAKY_AUTODISPATCH_ENV] === '0') {
    deps.say(`FLAKY_UNOWNED test=${row.test} stream=${stream} reason=${FLAKY_AUTODISPATCH_ENV}=0`)
    return { test: row.test, action: 'disabled', stream }
  }
  const fail = (reason: string): FlakyDispatchOutcome => {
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
  let attempt: AttemptLog
  try {
    mkdirSync(dir, { recursive: true })
    mkdirSync(dirname(logFile), { recursive: true })
    writeFileSync(promptFile, brief, { mode: 0o600 })
    const fd = openSync(logFile, 'a', 0o600)
    try {
      attempt = { file: logFile, offset: fstatSync(fd).size }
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
  const started = await awaitStart(child, attempt, {
    timeoutMs: deps.startTimeoutMs,
    pollMs: deps.pollMs,
  })
  child.unref()
  if (!started.ok) return fail(started.reason)
  if (!child.pid) return fail('dispatcher started without a pid')
  appendFlakyRows(ctx.stateDir, [
    {
      kind: 'flaky_dispatched',
      test: row.test,
      stream,
      pid: child.pid,
      log: logFile,
      ts: deps.now().toISOString(),
    },
  ])
  deps.say(`FLAKY_OWNED test=${row.test} stream=${stream} pid=${child.pid}`)
  return { test: row.test, action: 'dispatch', stream, pid: child.pid }
}
