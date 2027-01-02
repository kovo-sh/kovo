/**
 * The short run of a lone named culprit (merge-batch-smart-triage `shortRun`, merge-batch-group-gate `ShortRun`): a red
 * batch's one culprit gates on just the test files that failed, beside the rest's gate. Red on its own account there it
 * is GATE_FAILED at once; every other end leaves the decision to its whole gate, and no end lands anything.
 * Hermetic: real temp git repo + real runMergeBatch; the gate, the triage model and the re-runs on main are fakes.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import { appendFlakyRows } from '../scripts/lib/flaky-test-ledger.mts'
import {
  BATCH_DECISION_LEDGER_FILE,
  type BatchDecisionRow,
} from '../scripts/lib/merge-batch-decision-ledger.mts'
import type { ShortRun } from '../scripts/lib/merge-batch-group-gate.mts'
import type { Land } from '../scripts/lib/merge-batch-land-group.mts'
import { failingTestFilesFromGateLog } from '../scripts/lib/merge-batch-main-red.mts'
import type { ShardRequest } from '../scripts/lib/merge-batch-shard-request.mts'
import { batchFailuresNotIn } from '../scripts/lib/merge-batch-smart-triage.mts'

const { runMergeBatch } = await import(
  pathToFileURL(resolve(import.meta.dirname, '../scripts/merge-batch.mjs')).href
)
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t.local',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const A = 'tests/a.test.ts'
const B = 'tests/b.test.ts'
/** Fails only where a case makes it; main's own state of it decides what the short run's red means. */
const OTHER = 'tests/other.test.ts'
const CASE = 'settles'
const FAST_PHASE = 'fast behavioral suites / quarantine / orphan check'

const failLines = (files: readonly string[]) =>
  files
    .map(f => `  FAIL ${f} (1 unlisted / 3 cases, 12ms) — boom\n    - [unlisted] ${CASE}\n`)
    .join('')
/** The log of a finished gate that failed `files` only. */
const finishedLog = (files: readonly string[]) =>
  `Scoped fast-test run: 3/3 file(s) selected\n` +
  `Fast-test summary (3s): ${3 - files.length}/3 files passed, ${files.length} failed (5/6 cases passed)\n` +
  `${failLines(files)}\n== phase summary\n  FAIL        9.0s  ${FAST_PHASE}\n` +
  `worker-gate: FAILED_PHASES=${FAST_PHASE}\n\nworker-gate: FAIL (42s)\n`

type Reply = { ok: boolean; log?: string; unavailable?: boolean }
interface GateReq {
  baseSha: string
  tipSha: string
  branches: string[]
  shardRequest: ShardRequest
  onStarted?: () => void
}
interface Row {
  branch: string
  status: string
  note: string
  logPath?: string
  baseRedTests?: string[]
}
interface Case {
  readonly branches?: Record<string, Record<string, string>>
  readonly culprits?: readonly string[]
  /** The red batch gate's log. */
  readonly batchLog?: string
  readonly short?: (req: GateReq) => Reply | Promise<Reply>
  /** Every whole gate after the batch's own. `shortEnd` resolves once the short run is settled and ledgered. */
  readonly whole?: (req: GateReq, shortEnd: () => Promise<void>) => Reply | Promise<Reply>
  /** A re-run on main of `OTHER` (the other files always pass there). */
  readonly otherOnMain?: (run: number) => 'pass' | 'fail' | 'no_verdict'
  readonly room?: 'room'
  /** b2 conflicts with main; b1 holds it, resolved. */
  readonly b2Conflicts?: true
  readonly onMerged?: () => void
  readonly openFlaky?: readonly string[]
}

/** One red batch of b1, b2, b3 (the model names b2 unless `culprits` says else), run to its end. */
async function runCase(t: TestContext, c: Case) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-short-run-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const stateDir = join(root, 'state')
  mkdirSync(repo)
  mkdirSync(stateDir)
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Record<string, string>, msg: string) => {
    for (const [f, text] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, f)), { recursive: true })
      writeFileSync(join(repo, f), text)
    }
    git('add', '-A')
    git('commit', '-q', '-m', msg)
  }
  git('init', '-q', '-b', 'main')
  commit({ 'lib.ts': '1\n', [A]: '1\n', [B]: '1\n', [OTHER]: '1\n' }, 'base')
  const branches = c.branches ?? {
    b1: { 'b1.md': '1' },
    b2: { 'b2.md': '2' },
    b3: { 'b3.md': '3' },
  }
  const names = Object.keys(branches)
  for (const [name, { from = 'main', ...files }] of Object.entries(branches)) {
    git('checkout', '-q', '-b', name, from)
    commit(files, name)
  }
  git('checkout', '-q', 'main')
  if (c.b2Conflicts) {
    commit({ 'lib.ts': '3\n' }, 'main moves')
    git('checkout', '-q', '-B', 'b1', 'main')
    spawnSync('git', ['merge', '-q', '--no-edit', 'b2'], { cwd: repo, env: GIT_ENV })
    commit({ 'lib.ts': '4\n' }, 'b1 resolves b2')
    git('checkout', '-q', 'main')
  }
  appendFlakyRows(
    stateDir,
    (c.openFlaky ?? []).map(f => ({
      kind: 'flaky_test',
      origin: 'gate_rerun',
      id: `flaky-${f}`,
      test: f,
      cases: [CASE],
      baseSha: 'c'.repeat(40),
      fails: 1,
      runs: 3,
      cause: 'unknown',
      log: '',
      quarantine: 'skipped:cap_zero',
      ts: new Date().toISOString(),
    })),
  )

  const ledgerFile = join(stateDir, BATCH_DECISION_LEDGER_FILE)
  const shortEnd = async () => {
    while (!readFileSync(ledgerFile, 'utf8').includes('"kind":"triage_short_run"')) await delay(5)
  }
  const whole: string[][] = []
  const short: Array<{ branches: string[]; files: readonly string[]; startsChecks: boolean }> = []
  const checked: string[][] = []
  let logs = 0
  const gate = async (req: GateReq) => {
    const { shardRequest: ask } = req
    let r: Reply
    if (ask.kind === 'residual') {
      const startsChecks = req.onStarted !== undefined
      short.push({ branches: req.branches, files: ask.files, startsChecks })
      r = await (c.short ?? (() => ({ ok: true })))(req)
    } else {
      whole.push(req.branches)
      r =
        whole.length === 1
          ? { ok: false, log: c.batchLog ?? failLines([A]) }
          : await (c.whole ?? (() => ({ ok: true })))(req, shortEnd)
    }
    const logPath = join(stateDir, `gate-${++logs}.log`)
    writeFileSync(logPath, r.log ?? '')
    return { ok: r.ok, unavailable: r.unavailable ?? false, logPath }
  }
  let otherRuns = 0
  const lines: string[] = []
  t.mock.method(process.stderr, 'write', (l: string) => {
    if (String(l).startsWith('LANDING_TIMING group=')) c.onMerged?.()
    return lines.push(String(l)) > 0
  })
  const s = await runMergeBatch(
    { repo, branches: names, base: 'main', remoteGate: 'off', stateDir, opusReview: false },
    {
      gate,
      poolBusy: { read: async () => ({ kind: c.room ?? 'busy', free: null }) },
      kernelReview: () => ({ ok: true }),
      landingChecks: async ({ refs }: { refs: string[] }) => {
        checked.push(refs)
        return { ok: true, reason: '' }
      },
      skipSync: true,
      flakyDispatch: { env: { KOVO_FLAKY_AUTODISPATCH: '0' } },
      rerunOnBase: async ({ files }: { files: string[] }) => {
        const other = files.includes(OTHER) ? (c.otherOnMain?.(++otherRuns) ?? 'pass') : 'pass'
        if (other === 'no_verdict')
          return { kind: 'inconclusive', fault: 'remote', detail: 'no node' }
        return { kind: 'conclusive', value: other === 'fail' ? { [OTHER]: [CASE] } : {} }
      },
      // The fast-test phase is no check of main's registry.
      rerunChecksOnBase: async () => ({ kind: 'conclusive', value: { failing: new Map() } }),
      smartTriageModel: async () => ({
        ok: true,
        text: JSON.stringify({
          members: (c.culprits ?? ['b2']).map(branch => ({
            branch,
            verdict: 'culprit',
            confidence: 'high',
            evidence: 'it broke the test',
          })),
        }),
      }),
    },
  )
  t.mock.restoreAll()
  const ledger = readFileSync(ledgerFile, 'utf8')
    .trim()
    .split('\n')
    .map(l => JSON.parse(l) as BatchDecisionRow)
  const row = (b: string): Row => s.results.find((r: Row) => r.branch === b)
  const shortRows = ledger.flatMap(r => (r.kind === 'triage_short_run' ? [r] : []))
  const outcomes = shortRows.map(r => r.outcome)
  return { merged: s.merged, whole, short, checked, row, shortRows, outcomes, lines }
}
const isCulprit = (req: GateReq) => req.branches.join() === 'b2'
const redOn = (...files: string[]) => ({ ok: false, log: failLines(files) })

const BATCH = ['b1', 'b2', 'b3']
const REST = ['b1', 'b3']

test('a red short run fails the culprit while the rest still gates; its log names every batch failure', async t => {
  const r = await runCase(t, {
    batchLog: failLines([A, B]),
    short: () => redOn(A),
    // The rest's gate ends only once the culprit is failed: were it the other way round, this would never end.
    whole: async (_req, shortEnd) => (await shortEnd(), { ok: true }),
  })
  assert.deepEqual(r.whole, [BATCH, REST], 'no whole gate for the culprit')
  assert.deepEqual(r.short, [{ branches: ['b2'], files: [A, B], startsChecks: false }])
  assert.deepEqual(r.merged, REST)
  const b2 = r.row('b2')
  assert.equal(b2.status, 'GATE_FAILED')
  assert.match(b2.note, /^gate failed; log: /)
  const log = readFileSync(b2.logPath!, 'utf8')
  assert.deepEqual(failingTestFilesFromGateLog(log), [A, B])
  assert.match(log, /failed in the batch gate, not in this short run; log: .*gate-1\.log/)
  const [row] = r.shortRows
  assert.deepEqual(row, { ...row, branch: 'b2', files: [A, B], outcome: 'failed_alone' })
  assert.equal(typeof row!.runMs, 'number')
})

test('a green short run lands nothing by itself: a red whole gate after it still fails the culprit', async t => {
  const r = await runCase(t, { whole: req => (isCulprit(req) ? redOn(A) : { ok: true }) })
  assert.deepEqual(r.outcomes, ['green'])
  assert.deepEqual(r.whole, [BATCH, REST, ['b2']])
  assert.deepEqual(r.merged, REST)
  assert.deepEqual(r.checked, [REST], 'no landing check ran for the short run')
  assert.equal(r.row('b2').status, 'GATE_FAILED')
})

/** Every end of a short run that decides nothing. The whole gate then passes, and only its pass lands the culprit. */
const undecided: Record<string, Case> = {
  green: {},
  machine_fault: { short: () => ({ ok: false, unavailable: true }) },
  main_red: { short: () => redOn(OTHER), otherOnMain: () => 'fail' },
  main_unknown: { short: () => redOn(OTHER), otherOnMain: () => 'no_verdict' },
  // Fails on main now and then: noise. A whole gate would be re-gated once for it, a short run is not.
  flaky: {
    short: () => ({ ok: false, log: finishedLog([OTHER]) }),
    otherOnMain: run => (run === 1 ? 'fail' : 'pass'),
  },
  unnamed_red: { short: () => ({ ok: false, log: 'worker-gate: FAIL (1s)\n' }) },
}
for (const [outcome, c] of Object.entries(undecided))
  test(`short run ends ${outcome}: the whole gate decides, after the rest`, async t => {
    const r = await runCase(t, c)
    assert.deepEqual(r.outcomes, [outcome])
    assert.equal(r.short.length, 1, 'never run again')
    assert.deepEqual(r.whole, [BATCH, REST, ['b2']])
    assert.deepEqual(r.merged, BATCH)
    assert.deepEqual(r.checked, [REST, ['b2']])
  })

test('a short run red on open-FLAKY tests only does not land and is not re-gated as one', async t => {
  // A whole gate with this log lands as FLAKY_UNREACHABLE; the batch gate's own log is cut off, so it did not.
  const r = await runCase(t, {
    openFlaky: [A],
    short: () => ({ ok: false, log: finishedLog([A]) }),
    whole: req => (isCulprit(req) ? redOn(A, B) : { ok: true }),
  })
  assert.deepEqual(r.outcomes, ['flaky'])
  assert.equal(r.short.length, 1)
  assert.deepEqual(r.whole, [BATCH, REST, ['b2']])
  assert.deepEqual(r.merged, REST)
  assert.doesNotMatch(r.lines.join(''), /FLAKY_UNREACHABLE test=/)
})

test('a short run that throws leaves the decision to the whole gate', async t => {
  const r = await runCase(t, {
    short: () => {
      throw new Error('gate crashed')
    },
  })
  assert.deepEqual(r.outcomes, ['machine_fault'])
  assert.match(r.lines.join(''), /SHORT_RUN_FAILED branch=b2 error="gate crashed"/)
  assert.deepEqual(r.merged, BATCH)
})

test('a culprit that does not compose alone on main settles no row from its short run', async t => {
  const r = await runCase(t, {
    branches: { b1: { 'b1.md': '1' }, b2: { 'lib.ts': '2\n' }, b3: { 'b3.md': '3' } },
    b2Conflicts: true,
  })
  assert.deepEqual(r.outcomes, ['conflict'])
  assert.deepEqual(r.short, [], 'nothing composed, nothing gated')
  assert.deepEqual(r.whole, [BATCH, REST])
  assert.equal(
    r.row('b2').status,
    'NOOP',
    "its whole gate's own compose settled it, on what b1 landed",
  )
})

test('undecided beside a rest that still gates: the whole gate starts at once when the pool has room', async t => {
  const { promise: begun, resolve: begin } = Promise.withResolvers<void>()
  const r = await runCase(t, {
    room: 'room',
    whole: async req => {
      if (isCulprit(req)) begin()
      else await begun
      return { ok: true }
    },
  })
  // Gated on the old main: it lands only on one more gate over what the rest landed.
  assert.deepEqual(r.whole, [BATCH, REST, ['b2'], ['b2']])
  assert.deepEqual(r.merged, BATCH)
})

test('the rest lands while the short run is still open', async t => {
  const { promise: restLanded, resolve: land } = Promise.withResolvers<void>()
  const r = await runCase(t, {
    short: async () => (await restLanded, redOn(A)),
    onMerged: land,
  })
  assert.deepEqual(r.merged, REST)
  assert.deepEqual(r.whole, [BATCH, REST])
  assert.equal(r.row('b2').status, 'GATE_FAILED')
})

for (const when of ['before', 'after'] as const)
  test(`a culprit the rest landed too is NOOP, its short run red ${when} that landing`, async t => {
    const { promise: restLanded, resolve: land } = Promise.withResolvers<void>()
    const r = await runCase(t, {
      // b3 is built on b2: landing the rest lands b2's commits.
      branches: { b1: { 'b1.md': '1' }, b2: { 'b2.md': '2' }, b3: { from: 'b2', 'b3.md': '3' } },
      short: async () => {
        if (when === 'after') await restLanded
        return redOn(A)
      },
      whole: async (_req, shortEnd) => {
        if (when === 'before') await shortEnd()
        return { ok: true }
      },
      onMerged: land,
    })
    assert.deepEqual(r.outcomes, ['failed_alone'])
    assert.deepEqual(r.whole, [BATCH, REST])
    assert.deepEqual(r.merged, REST)
    assert.equal(r.row('b2').status, 'NOOP')
  })

test('no short run for two culprits, nor when the red gate names no test file', async t => {
  const two = await runCase(t, { culprits: ['b2', 'b3'] })
  assert.deepEqual(two.short, [])
  assert.deepEqual(two.whole.slice(0, 3), [BATCH, ['b1'], ['b2', 'b3']])
  const none = await runCase(t, { batchLog: 'worker-gate: FAILED_PHASES=unwired exports\n' })
  assert.deepEqual(none.short, [])
  assert.deepEqual(none.whole, [BATCH, REST, ['b2']])
})

test('a failed file that is red on main too, or that the culprit does not hold, is not run', async t => {
  const red = await runCase(t, {
    batchLog: failLines([A, OTHER]),
    otherOnMain: () => 'fail',
    short: () => redOn(A),
  })
  assert.deepEqual(red.short[0]!.files, [A])
  const mine = 'tests/b3-only.test.ts'
  const absent = await runCase(t, {
    branches: { b1: { 'b1.md': '1' }, b2: { 'b2.md': '2' }, b3: { [mine]: '3' } },
    batchLog: failLines([mine]),
  })
  assert.deepEqual(absent.short, [])
  assert.deepEqual(absent.outcomes, ['nothing_gated'])
  assert.deepEqual(absent.merged, BATCH)
})

test('nothing that lands a gate takes a short run', () => {
  const lands = (_res: Parameters<Land>[0]) => {}
  const run = { kind: 'undecided', why: 'green', runMs: 1 } as ShortRun
  // @ts-expect-error a ShortRun is no GroupGate, red or green
  lands(run)
  // @ts-expect-error nor is a red one
  if (run.kind === 'red') lands(run)
})

test('batchFailuresNotIn keeps the lines of the files the short run does not name', () => {
  const batch = `${failLines([A, B])}Fast-test summary (3s)\n  unrelated\n`
  assert.deepEqual(
    batchFailuresNotIn(failLines([A]), batch, [A, B]),
    failLines([B]).trimEnd().split('\n'),
  )
  assert.deepEqual(batchFailuresNotIn(failLines([A, B]), batch, [A, B]), [])
  assert.deepEqual(batchFailuresNotIn('', batch, [A]), failLines([A]).trimEnd().split('\n'))
})
