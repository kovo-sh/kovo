/**
 * Auto-salvage of near-miss merge bounces (SPEED-PROCESS-V2 d): a bounce whose FULL merge-gate log names only 1..3
 * failing non-kernel `tests/**` files that no other live stream holds is repaired with those files appended to the
 * repair brief's lease (AUTO_SALVAGE_TESTS) instead of AUTO_REPAIR_STOP reason=unknown. Every other shape fails
 * closed (AUTO_SALVAGE_REFUSED) and keeps today's path.
 *
 * Hermetic: temp KOVO_STATE_DIR (repair claims, `--dag` run descriptors, no worker registry) + temp gate logs; the
 * real settleAndRepairRows -> runAutoRepair -> classifyMergeResult -> planAutoSalvage -> buildRepairPrompt chain. The
 * salvage is planned for every repair attempt from the failure that attempt is for.
 */
import { describe, it, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { hostname, tmpdir } from 'node:os'
import { join } from 'node:path'
import { planAutoSalvage, type LeaseHolders } from '../scripts/lib/kovo-dispatch-repair-brief.mts'
import {
  liveLeaseHolders,
  settleAndRepairRows,
} from '../scripts/lib/kovo-dispatch-repair-claim.mts'
import {
  DAG_EARLY_FAILURES_FILE,
  afterBranchWaiters,
  onDagNodeFailed,
  salvageDecision,
  type NodeFailure,
} from '../scripts/lib/dag-runner.mts'
import type { GitRun } from '../scripts/lib/landed-on-main.mts'
import { preEnqueueTimingOnly } from '../scripts/lib/merge-train-head-refusal.mts'
import { repairFailureFingerprint } from '../scripts/lib/kovo-dispatch-repair-brief.mts'

/** The untyped dispatcher DAG module's auto-repair loop (typed dynamic import: no declaration file). */
type RunAutoRepair = (row: object, deps: Record<string, unknown>) => Promise<Record<string, any>>
const { runAutoRepair } = (await import(
  new URL('../scripts/lib/kovo-dispatch-dag.mjs', import.meta.url).href
)) as { runAutoRepair: RunAutoRepair }

const MTS = 'tests/widget-shape.test.mts'
const TS = 'tests/widget-render.test.ts'
const MJS = 'tests/widget-cli.test.mjs'
const free: LeaseHolders = async files => new Map(files.map(f => [f, []]))

const failBlock = (file: string, cases: readonly string[]) => [
  `  FAIL ${file} (${cases.length} unlisted / 0 listed)`,
  ...cases.map(c => `    - [unlisted] ${c}`),
]
const gateLog = (...lines: string[]) =>
  [
    'GATE_FILE_MS tests/a.test.ts=12 tests/b.test.ts=40',
    'Fast-test summary (x): 9/10 files passed, 1 failed',
    ...lines,
  ].join('\n')

function stateDir(t: TestContext): string {
  const d = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-auto-salvage-')))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

function liveDagRun(
  state: string,
  nodes: { stream: string; lease: string[]; status?: string; afterBranches?: string[] }[],
  owner: object | null = null,
): void {
  const dir = join(state, 'dag-runs', 'run-live')
  mkdirSync(dir, { recursive: true })
  const meta = {
    version: 1,
    runId: 'run-live',
    pid: process.pid,
    owner,
    startTs: Date.now(),
    repo: state,
    ownerRoom: null,
    baseRef: 'main',
    waveTitle: 'w',
    appendDeadlineTs: null,
    closed: false,
    closedTs: null,
    nodes: nodes.map((n, i) => ({ id: `n${i}`, status: 'active', dependsOn: [], ...n })),
  }
  writeFileSync(join(dir, 'meta.json'), JSON.stringify(meta))
}

/** A merge-failed implement row whose merge-train bounce text classifies `unknown`; its full log at `logPath`. */
function bouncedRow(state: string, log: string, stream = 's') {
  const logPath = join(state, `${stream}-gate.log`)
  writeFileSync(logPath, log)
  return {
    stream,
    mode: 'implement',
    model: 'opus',
    branch: `agents/${stream}`,
    exit: 1,
    detail: 'merge-failed',
    merge: {
      exit: 1,
      status: 'GATE_FAILED',
      line: `merge-train: GATE_FAILED agents/${stream}`,
      logPath,
    },
  }
}

type Row = Omit<ReturnType<typeof bouncedRow>, 'merge'> & { readonly merge: object }

/**
 * One bounced row through its whole repair: the real settle -> loop -> planner chain on the live lease holds of `env`.
 * `next(k)` is the merge result repair `k` ends with (null = it landed); `briefs[k - 1]` is what repair `k` was told.
 */
async function salvage(
  row: Row,
  env: Record<string, string>,
  o: { attempts?: number; next?: (k: number) => object | null } = {},
) {
  const { attempts = 1, next = () => null } = o
  const said: string[] = []
  const briefs: string[] = []
  const say = (l: string) => void said.push(l)
  const rows = await settleAndRepairRows([row], {
    env,
    say,
    attempts,
    settle: async r => r,
    repairRow: r =>
      runAutoRepair(r, {
        attempts,
        // A conflicted rebase is a worker repair for every verdict (a clean one re-merges a conflict bounce unchanged).
        rebase: async () => ({
          ok: false,
          conflict: true,
          note: 'conflicts in: scripts/widget.mts',
        }),
        remerge: async () => assert.fail('a conflicted rebase never re-merges'),
        redispatch: async (_r: unknown, prompt: string, k: number) => {
          briefs.push(prompt)
          const merge = next(k)
          return merge
            ? { exit: 1, detail: 'merge-failed', merge }
            : { exit: 0, detail: null, merge: { exit: 0, status: 'MERGED', line: 'MERGED' } }
        },
        reformat: async () => null,
        kernelScope: { touchesKernel: false },
        branchFiles: () => ({ kind: 'known', files: ['scripts/widget.mts'] }),
        deriveLease: () => ({
          kind: 'escalate',
          reason: 'unleased_branch',
          detail: 'no leasable path',
        }),
        leaseHolders: liveLeaseHolders(env, { stream: row.stream, branch: row.branch }),
        mainRedLocked: () => false,
        say,
      }),
  })
  return { said, briefs, rows }
}
const salvageLines = (said: readonly string[]) => said.filter(l => l.includes('AUTO_SALVAGE'))

describe('planAutoSalvage (pure, fail closed)', () => {
  it('salvages 1..3 failing non-kernel tests/*.test.{ts,mts,mjs} with their failing cases', async () => {
    const log = gateLog(...failBlock(MTS, ['shape keeps ids']), ...failBlock(TS, []), `FAIL ${MJS}`)
    const plan = await planAutoSalvage({ kind: 'merge_gate', log }, free)
    assert.equal(plan.kind, 'salvage')
    if (plan.kind !== 'salvage') return
    assert.deepEqual(plan.lease.files, [MJS, TS, MTS].sort())
    assert.deepEqual(plan.lease.cases[MTS], ['shape keeps ids'])
    assert.match(plan.lease.tail, /FAIL tests\/widget-shape\.test\.mts/)
    assert.doesNotMatch(plan.lease.tail, /GATE_FILE_MS/, 'inventory lines never reach the brief')
  })

  const refusals: Array<[string, string, string]> = [
    [
      '>= 4 failing tests',
      'too_many_failing_tests',
      gateLog(...['a', 'b', 'c', 'd'].map(x => `FAIL tests/${x}.test.ts`)),
    ],
    [
      'a clipped failed= list',
      'truncated_failure_list',
      gateLog(`PRE_ENQUEUE_FAIL job=s failed=${TS},+4 first_error="x"`),
    ],
    [
      'a src/ failure beside a test',
      'non_test_failure',
      gateLog(`FAIL ${TS}`, 'src/server/app.ts(3,7): error TS2322: bad'),
    ],
    [
      'a src/ path in failed=',
      'non_test_failure',
      gateLog(`PRE_ENQUEUE_FAIL job=s failed=src/server/app.ts,${TS}`),
    ],
    [
      'a non-test FAILED_PHASES phase',
      'non_test_failure',
      gateLog('worker-gate: FAILED_PHASES=typecheck;fast behavioral suites', `FAIL ${TS}`),
    ],
    ['tests/parity/**', 'kernel_test_path', gateLog('FAIL tests/parity/corpus-replay.test.ts')],
    [
      'tests/kernel-parity-pin.test.ts',
      'kernel_test_path',
      gateLog('FAIL tests/kernel-parity-pin.test.ts'),
    ],
    ['no failing test named', 'no_failing_tests', gateLog('merge-stream: GATE_FAILED agents/s')],
  ]
  for (const [what, reason, log] of refusals) {
    it(`refuses ${what} (${reason})`, async () => {
      const plan = await planAutoSalvage({ kind: 'merge_gate', log }, free)
      assert.equal(plan.kind, 'refused')
      if (plan.kind === 'refused') assert.equal(plan.reason, reason)
    })
  }

  it('refuses a test file another live stream holds, and an unreadable holder set', async () => {
    const log = gateLog(`FAIL ${TS}`)
    const held = await planAutoSalvage(
      { kind: 'merge_gate', log },
      async () => new Map([[TS, ['run:other']]]),
    )
    assert.deepEqual(held, { kind: 'refused', reason: 'leased_elsewhere', files: [TS] })
    const unknown = await planAutoSalvage({ kind: 'merge_gate', log }, async () => null)
    assert.equal(unknown.kind === 'refused' && unknown.reason, 'lease_holds_unreadable')
    const noLog = await planAutoSalvage({ kind: 'merge_gate', log: null }, free)
    assert.equal(noLog.kind === 'refused' && noLog.reason, 'no_gate_log')
  })
})

describe('settleAndRepairRows auto-salvage (real classifier + live-lease reader)', () => {
  it('an unknown 1-test bounce is salvaged: AUTO_SALVAGE_TESTS, its file in the brief, repaired', async t => {
    const state = stateDir(t)
    const env = { KOVO_STATE_DIR: state }
    // Our own stream's live lease never counts as another holder.
    liveDagRun(state, [{ stream: 's', lease: ['tests/**'] }])
    const row = bouncedRow(state, gateLog(...failBlock(MTS, ['shape keeps ids'])))
    const { said, briefs, rows } = await salvage(row, env)
    assert.deepEqual(salvageLines(said), [`[kovo-dispatch] AUTO_SALVAGE_TESTS job=s files=${MTS}`])
    assert.equal(rows[0]!.exit, 0)
    assert.equal(briefs.length, 1, 'a fast-test salvage is a worker repair, never a bare re-merge')
    assert.match(briefs[0]!, /first-failing-test: tests\/widget-shape\.test\.mts/)
    assert.ok(!said.some(l => l.includes('AUTO_REPAIR_STOP')), said.join('\n'))
    assert.ok(
      said.some(l => l.includes('AUTO_REPAIR job=s attempt=1/1 reason=fast-test')),
      said.join('\n'),
    )
    assert.match(
      briefs[0]!,
      /## Auto-salvage: 1 failing test file\(s\) appended to this repair's lease/,
    )
    assert.match(
      briefs[0]!,
      /- `tests\/widget-shape\.test\.mts`\n {2}- failing case: shape keeps ids/,
    )
  })

  it('a test file another live stream leases fails closed: AUTO_SALVAGE_REFUSED, then AUTO_REPAIR_STOP', async t => {
    const state = stateDir(t)
    liveDagRun(state, [{ stream: 'other', lease: ['tests/widget-*.test.mts'] }])
    const row = bouncedRow(state, gateLog(...failBlock(MTS, ['shape keeps ids'])))
    const { said, briefs, rows } = await salvage(row, { KOVO_STATE_DIR: state })
    assert.ok(
      said.includes(
        `[kovo-dispatch] AUTO_SALVAGE_REFUSED job=s reason=leased_elsewhere files=${MTS}`,
      ),
      said.join('\n'),
    )
    assert.deepEqual(briefs, [])
    assert.equal(rows[0]!.merge, row.merge, 'a refused bounce keeps its merge result')
    assert.ok(
      // unclassified bounce -> gate-repair classifier: an unleased job never gets the bounded round
      said.some(l => l.includes('AUTO_REPAIR_STOP job=s reason=unleased_branch')),
      said.join('\n'),
    )
  })

  it('a run whose recorded owner is another boot (reused live pid) holds no lease: salvaged', async t => {
    const state = stateDir(t)
    const otherBoot = { host: hostname(), bootId: 'boot-before-power-cut', pidStart: null }
    liveDagRun(state, [{ stream: 'other', lease: ['tests/widget-*.test.mts'] }], otherBoot)
    const row = bouncedRow(state, gateLog(...failBlock(MTS, ['shape keeps ids'])))
    const { said } = await salvage(row, { KOVO_STATE_DIR: state })
    assert.ok(
      said.includes(`[kovo-dispatch] AUTO_SALVAGE_TESTS job=s files=${MTS}`),
      said.join('\n'),
    )
  })

  it('afterBranchWaiters: only a run whose boot-safe owner is alive waits on the branch', async t => {
    const node = { stream: 'w', lease: [], status: 'pending', afterBranches: ['agents/s'] }
    const waiters = async (owner: object | null) => {
      const state = stateDir(t)
      liveDagRun(state, [node], owner)
      return afterBranchWaiters('agents/s', { env: { KOVO_STATE_DIR: state }, say: () => {} })
    }
    const live = [{ runId: 'run-live', id: 'n0' }]
    assert.deepEqual(await waiters(null), live, 'a pre-boot-id descriptor keeps the PID probe')
    const otherBoot = { host: hostname(), bootId: 'boot-before-power-cut', pidStart: null }
    assert.deepEqual(await waiters(otherBoot), [], 'a reused pid of another boot never waits')
  })

  it('>= 4 failing tests, a src/ failure or a kernel test never expand the lease', async t => {
    const state = stateDir(t)
    const env = { KOVO_STATE_DIR: state }
    const cases: Array<[string, string]> = [
      [
        gateLog(
          ...['a', 'b', 'c', 'd'].map(x => `  FAIL tests/${x}.test.mts (1 unlisted / 0 listed)`),
        ),
        'too_many_failing_tests',
      ],
      [
        gateLog(
          `  FAIL ${MTS} (1 unlisted / 0 listed)`,
          'src/server/x.ts(1,1): error TS1005: oops',
        ),
        'non_test_failure',
      ],
      [gateLog('  FAIL tests/parity/replay.test.mts (1 unlisted / 0 listed)'), 'kernel_test_path'],
    ]
    for (const [i, [log, reason]] of cases.entries()) {
      const { said, briefs } = await salvage(bouncedRow(state, log, `s${i}`), env)
      assert.ok(
        said.some(l =>
          l.startsWith(`[kovo-dispatch] AUTO_SALVAGE_REFUSED job=s${i} reason=${reason}`),
        ),
        said.join('\n'),
      )
      assert.deepEqual(briefs, [])
    }
  })

  it('a hard stop (kernel review) or a red main is never salvaged and logs nothing', async t => {
    const state = stateDir(t)
    for (const [stream, status] of [
      ['k', 'GATE_FAILED'],
      ['r', 'MAIN_RED'],
    ] as const) {
      const row = bouncedRow(state, gateLog(`  FAIL ${TS} (1 unlisted / 0 listed)`), stream)
      const merge = {
        ...row.merge,
        status,
        line: `merge-train: ${status} agents/${stream}`,
        summary: stream === 'k' ? 'BLOCKED_KERNEL_REVIEW' : '',
      }
      const { said, briefs } = await salvage({ ...row, merge }, { KOVO_STATE_DIR: state })
      assert.deepEqual(salvageLines(said), [])
      assert.deepEqual(briefs, [])
    }
  })

  it('an unreadable gate log is surfaced and fails closed (no_gate_log)', async t => {
    const state = stateDir(t)
    const row = bouncedRow(state, '')
    const merge = { ...row.merge, logPath: join(state, 'missing.log') }
    const { said } = await salvage({ ...row, merge }, { KOVO_STATE_DIR: state })
    assert.ok(
      said.some(l => /AUTO_SALVAGE_LOG_UNREADABLE job=s .*error=ENOENT/.test(l)),
      said.join('\n'),
    )
    assert.ok(
      said.includes('[kovo-dispatch] AUTO_SALVAGE_REFUSED job=s reason=no_gate_log'),
      said.join('\n'),
    )
  })
})

/**
 * Timeouts and unrelated flakes (zero subprocesses). A merge gate re-runs a timed-out file on another host itself
 * (sharded-gate-cross-host-retry.mts), so a GATE_FAILED timeout is never re-merged on top: it reaches the worker repair.
 * A `fast-test` bounce with other flake evidence (an open-handle hang, an isolated pass) on files the branch never
 * touched re-merges unchanged once ($0, AUTO_REPAIR_REMERGE_FLAKE). A structured pre-enqueue bounce always reaches the
 * worker repair: its isolated recheck already ran, and the train refuses a same-head re-merge on the ledgered FAIL.
 */
type Classify = (merge: object, scope: object, branchFiles: () => object) => { reason: string }
const results = (await import(
  new URL('../scripts/lib/kovo-dispatch-results.mjs', import.meta.url).href
)) as { classifyMergeResult: Classify; preEnqueueMerge: (s: string, pre: object) => object }

const SLOW = 'tests/slow-table.test.ts'
const timeoutTail = (...extra: string[]) =>
  [
    `GATE_FILE_VERDICT {"file":"${SLOW}","verdict":"timeout"}`,
    'Fast-test summary (61s): 9/10 files passed, 1 failed',
    'Failing test files (unlisted failures):',
    `  FAIL ${SLOW} (3 unlisted / 4 cases, 55000ms) — TIMEOUT (>55s)`,
    `    - [unlisted] <timeout> (${SLOW})`,
    '      TIMEOUT (>55s)',
    `    - [unlisted] renders big table (${SLOW}:12)`,
    "      error: 'test timed out after 25000ms'",
    `    - [unlisted] spawns the cli (${SLOW}:30)`,
    '      Error: spawnSync node ETIMEDOUT',
    ...extra,
  ].join('\n')
const preFail = (detail: string, failedFiles = [SLOW]) => ({
  ok: false,
  reason: 'fast-test',
  detail,
  failedFiles,
  firstError: 'renders big table',
  elapsedMs: 1,
  selected: 10,
  deferredBuild: 0,
  selection: 'scoped',
})
const preRow = (detail: string, failedFiles?: string[]) => ({
  stream: 's',
  mode: 'implement',
  model: 'opus',
  branch: 'agents/s',
  exit: 1,
  detail: 'merge-failed',
  merge: results.preEnqueueMerge('s', preFail(detail, failedFiles)),
})
const gateMerge = (detail: string) => ({
  exit: 1,
  status: 'GATE_FAILED',
  line: 'merge-train: GATE_FAILED agents/s',
  summary: `worker-gate: FAILED_PHASES=fast behavioral suites\n${detail}`,
})
const OWN = { kind: 'known', files: ['scripts/widget.mts'] } as const
const classify = (merge: object, files: object = OWN) =>
  results.classifyMergeResult(merge, { touchesKernel: false }, () => files).reason

async function repairLoop(row: object) {
  const log: string[] = []
  const calls = { remerge: 0, redispatch: 0 }
  const briefs: string[] = []
  const bounce = (row as { merge: object }).merge
  const out = await runAutoRepair(row, {
    attempts: 1,
    rebase: async () => ({ ok: true, conflict: false, note: 'rebased onto main' }),
    remerge: async (_r: unknown, req: { flakeRetry: boolean }) => {
      assert.equal(req.flakeRetry, true, 'a flake re-merge is the unchanged flake re-arm')
      calls.remerge += 1
      return { exit: 1, detail: 'merge-failed', merge: bounce }
    },
    redispatch: async (_r: unknown, brief: string) => {
      calls.redispatch += 1
      briefs.push(brief)
      return { exit: 0, detail: null, merge: { exit: 0, status: 'MERGED', line: 'MERGED' } }
    },
    reformat: async () => null,
    kernelScope: { touchesKernel: false },
    branchFiles: () => OWN,
    leaseHolders: free,
    mainRedLocked: () => false,
    lease: ['scripts/widget.mts'],
    say: (l: string) => log.push(l),
  })
  return { log, calls, out, briefs }
}

describe('timeouts go to repair, other unrelated flakes re-merge unchanged once', () => {
  it('PRE_ENQUEUE_FAIL timeout stays a repairable fast-test bounce: worker repair, 0 same-head re-merges', async () => {
    const row = preRow(timeoutTail())
    assert.equal(classify(row.merge), 'fast-test')
    const { log, calls } = await repairLoop(row)
    assert.deepEqual(calls, { remerge: 0, redispatch: 1 }, log.join('\n'))
    assert.ok(!log.some(l => l.includes('AUTO_REPAIR_REMERGE_FLAKE')))
  })

  it('a slow test file of the branch reaches the repair brief as a warning, never as a failing test', async () => {
    const slow = { file: 'tests/mine.test.ts', ms: 40_000, limitMs: 55_000, loadPerCore: null }
    const pre = { ...preFail(timeoutTail()), slowTests: [slow] }
    const row = { ...preRow(timeoutTail()), merge: results.preEnqueueMerge('s', pre) }
    const { briefs } = await repairLoop(row)
    const line =
      'PRE_ENQUEUE_SLOW_TEST job=s file=tests/mine.test.ts took=40.0s limit=55s load_per_core=unknown '
    assert.equal(briefs.length, 1)
    assert.ok(briefs[0]!.includes(`\n${line}(warning only: `), briefs[0])
    assert.ok(!repairFailureFingerprint(row).tests.includes(slow.file))
    const plain = await repairLoop(preRow(timeoutTail()))
    assert.doesNotMatch(plain.briefs[0]!, /[Ss]low test|SLOW_TEST/)
  })

  it('a test file that is refused as too slow reaches the repair brief with the line that refused it', async () => {
    const file = 'tests/mine.test.ts'
    const line =
      `PRE_ENQUEUE_TEST_TOO_SLOW file=${file} check=61.0s alone=59.1s limit=55.0s main=56.2s ` +
      'Too much processor time: make it faster or split it.'
    const pre = { ...preFail(line), failedFiles: [file], firstError: line }
    const merge = results.preEnqueueMerge('s', pre)
    assert.equal(classify(merge), 'fast-test')
    const { briefs, calls } = await repairLoop({ ...preRow(line), merge })
    assert.deepEqual(calls, { remerge: 0, redispatch: 1 })
    assert.ok(briefs[0]!.includes(`| ${line}\n`), briefs[0])
    assert.match(briefs[0]!, /may pass already: it needs too much processor time/)
  })

  it('a GATE_FAILED timeout is not re-merged: the gate already retried it on another host', async () => {
    const merge = gateMerge(timeoutTail())
    assert.equal(classify(merge), 'fast-test')
    const { calls, log } = await repairLoop({ ...preRow(''), merge })
    assert.deepEqual(calls, { remerge: 0, redispatch: 1 }, log.join('\n'))
    assert.ok(!log.some(l => l.includes('AUTO_REPAIR_REMERGE_FLAKE')))
  })

  const hang = `OPEN_HANDLE_HANG ${SLOW}: all 4 test(s) passed but process stayed alive past 55s`
  for (const [what, evidence] of [
    ['an open-handle hang', hang],
    [
      'an isolated pass',
      `FLAKY_PASS: ${SLOW} — failed under concurrency=4, passed its isolated retry`,
    ],
  ] as const) {
    it(`a GATE_FAILED bounce with ${what} re-merges unchanged once, then stops`, async () => {
      const merge = gateMerge(`  FAIL ${SLOW} (1 unlisted / 4 cases, 900ms) — x\n${evidence}`)
      assert.equal(classify(merge), 'unrelated_gate_flake')
      const { calls, log } = await repairLoop({ ...preRow(''), merge })
      assert.deepEqual(calls, { remerge: 1, redispatch: 0 }, log.join('\n'))
      assert.ok(log.some(l => l.includes('AUTO_REPAIR_STOP job=s reason=unrelated_gate_flake')))
      assert.equal(classify(merge, { kind: 'known', files: [SLOW] }), 'fast-test')
      assert.equal(classify(merge, { kind: 'unknown' }), 'fast-test')
      const hard = gateMerge(`${evidence}\nTEST_FAIL ${SLOW}: 1 of 4 test(s) failed: x`)
      assert.equal(classify(hard), 'fast-test')
    })
  }
})

/** The pre-enqueue recheck's timing-only rule: what may defer to the merge gate when the pool is saturated. */
describe('a pre-enqueue timeout is timing only when nothing else failed', () => {
  const timing = (detail: string) => preEnqueueTimingOnly(preFail(detail))
  const killed = (name: string) =>
    `TEST_TIMEOUT ${SLOW}: suite still running at the 55s wall cap (killed); 1 case(s) failed before the kill: ${name}`

  it('an all-timeout FAIL row, also beside a kill whose earlier cases all timed out', () => {
    assert.deepEqual(timing(timeoutTail()), [SLOW])
    assert.deepEqual(timing(timeoutTail(killed('renders big table'))), [SLOW])
  })

  const failClosed: Array<[string, string]> = [
    ['an AssertionError', timeoutTail('      AssertionError [ERR_ASSERTION]: 1 !== 2')],
    ['a TEST_FAIL line', timeoutTail(`TEST_FAIL ${SLOW}: 1 of 4 test(s) failed: x`)],
    ['ENOBUFS (maxBuffer)', timeoutTail('Error: spawnSync /bin/sh ENOBUFS')],
    ['a case that failed before the kill with no timeout of its own', killed('keeps ids')],
    [
      'a FAIL row listing a non-timeout case',
      timeoutTail().replace("error: 'test timed out after 25000ms'", 'expected 3 rows, got 2'),
    ],
  ]
  for (const [what, detail] of failClosed)
    it(`fails closed on ${what}`, async () => {
      assert.equal(timing(detail), null)
      const { calls, log } = await repairLoop({ ...preRow(''), merge: gateMerge(detail) })
      assert.deepEqual(calls, { remerge: 0, redispatch: 1 }, log.join('\n'))
    })
})

/** The files a brief's salvage section adds: failing now, and allowed by an earlier repair. Null = no section. */
function salvageFiles(brief: string): { failing: string[]; earlier: string[] } | null {
  const [, section] = brief.split('\n## Auto-salvage: ')
  if (section === undefined) return null
  const [now, before = ''] = section.split('\nTest files an earlier repair')
  const names = (text: string) => [...text.matchAll(/^- `(.+)`$/gm)].map(m => m[1]!)
  return { failing: names(now!), earlier: names(before) }
}
const TESTS = 'AUTO_SALVAGE_TESTS'
const REFUSED = 'AUTO_SALVAGE_REFUSED'
const line = (tag: string, rest: string) => `[kovo-dispatch] ${tag} job=s ${rest}`

describe('every repair attempt gets the salvage of its own failure', () => {
  const gateBounce = (state: string, file: string, at: string) =>
    bouncedRow(state, gateLog(...failBlock(file, ['keeps ids'])), `s-${at}`).merge
  const preBounce = (files: string[], reason = 'fast-test') =>
    results.preEnqueueMerge('s', {
      ...preFail(files.map(f => `  FAIL ${f} (1 unlisted / 0 listed)`).join('\n'), files),
      reason,
    })
  const row = (merge: object): Row => ({
    stream: 's',
    mode: 'implement',
    model: 'opus',
    branch: 'agents/s',
    exit: 1,
    detail: 'merge-failed',
    merge,
  })

  it('attempt 1 fails on A, attempt 2 on B: the second brief allows B, and A only as an earlier file', async t => {
    const state = stateDir(t)
    const { said, briefs } = await salvage(
      row(gateBounce(state, MTS, 'a')),
      { KOVO_STATE_DIR: state },
      { attempts: 2, next: k => (k === 1 ? gateBounce(state, TS, 'b') : null) },
    )
    assert.deepEqual(briefs.map(salvageFiles), [
      { failing: [MTS], earlier: [] },
      { failing: [TS], earlier: [MTS] },
    ])
    assert.deepEqual(salvageLines(said), [line(TESTS, `files=${MTS}`), line(TESTS, `files=${TS}`)])
    for (const brief of briefs) {
      assert.match(brief, /The merge gate failed ONLY in these/)
      assert.equal(brief.match(/\b(?:edit only|may edit exactly)\b/gi)?.length, 1, brief)
      assert.match(brief, /branch already changes and the test files listed under\n"Auto-salvage"/)
      assert.match(brief, /never delete, skip or quarantine a test case/)
    }
  })

  it('a pre-queue failure without a gate log is salvaged for 1 to 3 files, refused for 4', async t => {
    const state = stateDir(t)
    const env = { KOVO_STATE_DIR: state }
    for (const files of [[MJS], [MJS, TS], [MJS, TS, MTS]]) {
      const { said, briefs } = await salvage(row(preBounce(files)), env)
      assert.deepEqual(briefs.map(salvageFiles), [{ failing: [...files].sort(), earlier: [] }])
      assert.deepEqual(salvageLines(said), [line(TESTS, `files=${[...files].sort().join(',')}`)])
      assert.match(briefs[0]!, /The pre-queue check failed ONLY in these/)
      assert.doesNotMatch(briefs[0]!, /The merge gate failed/)
    }
    const four = ['a', 'b', 'c', 'd'].map(x => `tests/${x}.test.ts`)
    const { said, briefs } = await salvage(row(preBounce(four)), env)
    assert.deepEqual(briefs.map(salvageFiles), [null])
    assert.deepEqual(salvageLines(said), [
      line(REFUSED, `reason=too_many_failing_tests files=${four.join(',')}`),
    ])
  })

  it('a pre-queue failure is refused on a kernel test, a src/ file, a held file or an incomplete list', async t => {
    const state = stateDir(t)
    liveDagRun(state, [{ stream: 'other', lease: [MTS] }])
    const { preEnqueueFailedFiles: _, ...unnamed } = preBounce([TS]) as Record<string, unknown>
    const kernel = 'tests/kernel-parity-pin.test.ts'
    const cases: Array<[object, string]> = [
      [preBounce([TS, kernel]), `reason=kernel_test_path files=${kernel},${TS}`],
      [
        preBounce([TS, 'src/server/app.ts']),
        `reason=non_test_failure files=src/server/app.ts,${TS}`,
      ],
      [preBounce([MTS, TS]), `reason=leased_elsewhere files=${MTS}`],
      [preBounce([TS, '+2']), `reason=truncated_failure_list files=${TS}`],
      [unnamed, 'reason=truncated_failure_list'],
    ]
    for (const [merge, why] of cases) {
      const { said, briefs } = await salvage(row(merge), { KOVO_STATE_DIR: state })
      assert.deepEqual(salvageLines(said), [line(REFUSED, why)])
      assert.deepEqual(briefs.map(salvageFiles), [null])
      assert.match(briefs[0]!, /Edit only files this branch already changes \(including/)
    }
  })

  it('a file another live stream takes between the two attempts is refused in the second', async t => {
    const state = stateDir(t)
    const { said, briefs } = await salvage(
      row(preBounce([TS])),
      { KOVO_STATE_DIR: state },
      {
        attempts: 2,
        next: k => {
          if (k > 1) return null
          liveDagRun(state, [{ stream: 'other', lease: [TS] }])
          return preBounce([TS])
        },
      },
    )
    assert.deepEqual(briefs.map(salvageFiles), [{ failing: [TS], earlier: [] }, null])
    assert.deepEqual(salvageLines(said), [
      line(TESTS, `files=${TS}`),
      line(REFUSED, `reason=leased_elsewhere files=${TS}`),
    ])
  })

  it('attempt 2 fails on types or a conflict: no salvage section and no salvage line', async t => {
    const state = stateDir(t)
    const conflict = {
      exit: 1,
      status: 'CONFLICT',
      line: 'merge-stream: CONFLICT agents/s',
      summary: `CONFLICT (content): Merge conflict in ${TS}`,
    }
    for (const second of [preBounce(['scripts/widget.mts'], 'tsc'), conflict]) {
      const { said, briefs } = await salvage(
        row(gateBounce(state, MTS, 'a')),
        { KOVO_STATE_DIR: state },
        { attempts: 2, next: k => (k === 1 ? second : null) },
      )
      assert.deepEqual(briefs.map(salvageFiles), [{ failing: [MTS], earlier: [] }, null])
      assert.deepEqual(salvageLines(said), [line(TESTS, `files=${MTS}`)])
    }
  })
})

/**
 * `--dag` salvage of a transient post-agent `preflight-infra-fault` (dag-runner.mts): a worker that exited 0 with own
 * commits on a pulled branch, whose job-done preflight gate faulted (pool saturation / `remote wait deadline`), gets
 * the ONE bounded landing (`land()`: re-enqueue of the unchanged tip, so the merge train re-runs preflight + the
 * merged-tree gate), never a second LLM coding session. Every preflight VERDICT and a zero-commit branch fail closed.
 */
const INFRA = 'preflight-infra-fault'
const okLand = async () => ({ exit: 0, detail: null })

describe('dag salvageDecision: preflight-infra-fault', () => {
  it('retries a no-verdict preflight fault on a branch with own commits', () => {
    assert.deepEqual(salvageDecision({ detail: INFRA, land: okLand }, 2), {
      kind: 'retry',
      reason: 'transient:preflight-infra-fault',
    })
  })
  it('fails closed on zero commits, an unknown count, or nothing to land', () => {
    assert.deepEqual(salvageDecision({ detail: INFRA, land: okLand }, 0), {
      kind: 'skip',
      reason: 'no-own-commits',
    })
    assert.equal(salvageDecision({ detail: INFRA, land: okLand }, null).kind, 'skip')
    assert.equal(salvageDecision({ detail: INFRA, land: null }, 3).kind, 'skip')
  })
  it('never salvages a genuine preflight / contract verdict', () => {
    const verdicts = [
      'preflight-review-failed',
      'preflight-gate-failed',
      'premerge-head-unattested',
      'kernel-review-failed',
      'NON_REPRO_FP_GUARD',
    ]
    for (const detail of verdicts)
      assert.deepEqual(salvageDecision({ detail, land: okLand }, 4), {
        kind: 'skip',
        reason: `not-transient:${detail}`,
      })
  })
})

const TIP = 'a'.repeat(40)
const BASE = 'b'.repeat(40)

/** In-process git facts: `agents/s1` resolves to TIP with `ownCommits` commits past BASE. */
function preflightFixture(t: TestContext, ownCommits: number) {
  const root = mkdtempSync(join(tmpdir(), 'dag-preflight-salvage-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const env = { KOVO_STATE_DIR: join(root, 'state'), HOME: root }
  const git: GitRun = args => {
    if (args[0] === 'rev-parse') return { status: 0, stdout: `${TIP}\n`, stderr: '' }
    if (args[0] === 'rev-list' && args.at(-1) === `${BASE}..${TIP}`)
      return { status: 0, stdout: `${ownCommits}\n`, stderr: '' }
    return { status: 128, stdout: '', stderr: `unexpected git ${args.join(' ')}` }
  }
  const lines: string[] = []
  const landings: string[] = []
  const failure = (detail: string): NodeFailure => ({
    exit: 1,
    detail,
    branch: 'agents/s1',
    baseSha: BASE,
    landedOnMainline: false,
    verdict: null,
    land: async () => {
      landings.push(detail)
      return { exit: 0, detail: null }
    },
    resumeJobDone: null,
  })
  const nodes = [
    { id: 's1', dependsOn: [] },
    { id: 's2', dependsOn: ['s1'] },
  ]
  const deps = { nodes, runId: () => 'run-1', git, env, say: (l: string) => lines.push(l) }
  return { env, lines, landings, failure, deps }
}

describe('dag onDagNodeFailed: preflight-infra-fault salvage', () => {
  it('re-lands the pulled tip once (no LLM session) and turns the node ok', async t => {
    const fx = preflightFixture(t, 2)
    const out = await onDagNodeFailed('s1', fx.failure(INFRA), fx.deps)
    assert.deepEqual(out, { exit: 0, detail: null, salvaged: true })
    assert.deepEqual(fx.landings, [INFRA])
    const log = fx.lines.join('\n')
    assert.match(log, /salvage=retry:transient:preflight-infra-fault/)
    assert.match(
      log,
      /PREFLIGHT_INFRA_SALVAGE_RETRY id=s1 branch=agents\/s1 sha=a{12} commits_ahead=2/,
    )
    const ledger = readFileSync(join(fx.env.KOVO_STATE_DIR, DAG_EARLY_FAILURES_FILE), 'utf8')
    assert.equal(JSON.parse(ledger.trim()).reason, INFRA)
  })
  it('keeps the node failed when the retried landing is red', async t => {
    const fx = preflightFixture(t, 1)
    const red = { ...fx.failure(INFRA), land: async () => ({ exit: 1, detail: 'merge-failed' }) }
    const out = await onDagNodeFailed('s1', red, fx.deps)
    assert.deepEqual(out, { exit: 1, detail: INFRA, salvaged: false })
  })
  it('a zero-commit branch is never salvaged (fail closed)', async t => {
    const fx = preflightFixture(t, 0)
    const out = await onDagNodeFailed('s1', fx.failure(INFRA), fx.deps)
    assert.deepEqual(out, { exit: 1, detail: INFRA, salvaged: false })
    assert.deepEqual(fx.landings, [])
    assert.match(fx.lines.join('\n'), /salvage=skip:no-own-commits/)
    assert.doesNotMatch(fx.lines.join('\n'), /PREFLIGHT_INFRA_SALVAGE_RETRY/)
  })
  it('a genuine preflight-review failure is never salvaged', async t => {
    const fx = preflightFixture(t, 3)
    const out = await onDagNodeFailed('s1', fx.failure('preflight-review-failed'), fx.deps)
    assert.deepEqual(out, { exit: 1, detail: 'preflight-review-failed', salvaged: false })
    assert.deepEqual(fx.landings, [])
    assert.match(fx.lines.join('\n'), /salvage=skip:not-transient:preflight-review-failed/)
  })
})
