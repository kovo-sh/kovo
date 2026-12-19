/**
 * Auto-salvage of near-miss merge bounces (SPEED-PROCESS-V2 d): a bounce whose FULL merge-gate log names only 1..3
 * failing non-kernel `tests/**` files that no other live stream holds is repaired with those files appended to the
 * repair brief's lease (AUTO_SALVAGE_TESTS) instead of AUTO_REPAIR_STOP reason=unknown. Every other shape fails
 * closed (AUTO_SALVAGE_REFUSED) and keeps today's path.
 *
 * Hermetic: temp KOVO_STATE_DIR (repair claims, `--dag` run descriptors, no worker registry) + temp gate logs; the
 * real settleAndRepairRows -> classifyMergeResult -> planAutoSalvage -> runAutoRepair -> buildRepairPrompt chain.
 */
import { describe, it, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { planAutoSalvage, type LeaseHolders } from '../scripts/lib/kovo-dispatch-repair-brief.mts'
import { settleAndRepairRows } from '../scripts/lib/kovo-dispatch-repair-claim.mts'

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

function liveDagRun(state: string, nodes: { stream: string; lease: string[] }[]): void {
  const dir = join(state, 'dag-runs', 'run-live')
  mkdirSync(dir, { recursive: true })
  const meta = {
    version: 1,
    runId: 'run-live',
    pid: process.pid,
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

type Row = ReturnType<typeof bouncedRow>
async function salvage(row: Row, env: Record<string, string>) {
  const said: string[] = []
  const repaired: Record<string, any>[] = []
  const rows = await settleAndRepairRows([row], {
    env,
    say: l => said.push(l),
    attempts: 1,
    settle: async r => r,
    repairRow: async r => {
      repaired.push(r)
      return { repaired: 1 }
    },
  })
  return { said, repaired, rows }
}

describe('planAutoSalvage (pure, fail closed)', () => {
  it('salvages 1..3 failing non-kernel tests/*.test.{ts,mts,mjs} with their failing cases', async () => {
    const log = gateLog(...failBlock(MTS, ['shape keeps ids']), ...failBlock(TS, []), `FAIL ${MJS}`)
    const plan = await planAutoSalvage(log, free)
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
      const plan = await planAutoSalvage(log, free)
      assert.equal(plan.kind, 'refused')
      if (plan.kind === 'refused') assert.equal(plan.reason, reason)
    })
  }

  it('refuses a test file another live stream holds, and an unreadable holder set', async () => {
    const log = gateLog(`FAIL ${TS}`)
    const held = await planAutoSalvage(log, async () => new Map([[TS, ['run:other']]]))
    assert.deepEqual(held, { kind: 'refused', reason: 'leased_elsewhere', files: [TS] })
    const unknown = await planAutoSalvage(log, async () => null)
    assert.equal(unknown.kind === 'refused' && unknown.reason, 'lease_holds_unreadable')
    const noLog = await planAutoSalvage(null, free)
    assert.equal(noLog.kind === 'refused' && noLog.reason, 'no_gate_log')
  })
})

describe('settleAndRepairRows auto-salvage (real classifier + live-lease reader)', () => {
  it('an unknown 1-test bounce is salvaged: AUTO_SALVAGE_TESTS, lease attached, runAutoRepair repairs it', async t => {
    const state = stateDir(t)
    const env = { KOVO_STATE_DIR: state }
    // Our own stream's live lease never counts as another holder.
    liveDagRun(state, [{ stream: 's', lease: ['tests/**'] }])
    const row = bouncedRow(state, gateLog(...failBlock(MTS, ['shape keeps ids'])))
    const { said, repaired } = await salvage(row, env)
    assert.ok(
      said.includes(`[kovo-dispatch] AUTO_SALVAGE_TESTS job=s files=${MTS}`),
      said.join('\n'),
    )
    const salvaged = repaired[0]
    assert.deepEqual(salvaged.autoSalvage.files, [MTS])
    assert.match(salvaged.merge.summary, /first-failing-test: tests\/widget-shape\.test\.mts/)

    const log: string[] = []
    const prompts: string[] = []
    const out = await runAutoRepair(salvaged, {
      attempts: 1,
      rebase: async () => ({ ok: true, conflict: false, note: 'rebased onto main' }),
      remerge: async () =>
        assert.fail('a fast-test salvage is a worker repair, never a bare re-merge'),
      redispatch: async (_r: unknown, prompt: string) => {
        prompts.push(prompt)
        return {
          exit: 0,
          detail: null,
          merge: { exit: 0, status: 'MERGED', line: 'merge-train: MERGED' },
        }
      },
      reformat: async () => null,
      kernelScope: { touchesKernel: false },
      branchFiles: () => ({ kind: 'known', files: ['scripts/widget.mts'] }),
      mainRedLocked: () => false,
      lease: ['scripts/widget.mts'],
      say: (l: string) => log.push(l),
    })
    assert.equal(out.exit, 0)
    assert.ok(!log.some(l => l.includes('AUTO_REPAIR_STOP')), log.join('\n'))
    assert.ok(
      log.some(l => l.includes('AUTO_REPAIR job=s attempt=1/1 reason=fast-test')),
      log.join('\n'),
    )
    assert.match(
      prompts[0],
      /## Auto-salvage: 1 failing test file\(s\) appended to this repair's lease/,
    )
    assert.match(
      prompts[0],
      /- `tests\/widget-shape\.test\.mts`\n {2}- failing case: shape keeps ids/,
    )
  })

  it('a test file another live stream leases fails closed: AUTO_SALVAGE_REFUSED, then AUTO_REPAIR_STOP', async t => {
    const state = stateDir(t)
    liveDagRun(state, [{ stream: 'other', lease: ['tests/widget-*.test.mts'] }])
    const row = bouncedRow(state, gateLog(...failBlock(MTS, ['shape keeps ids'])))
    const { said, repaired } = await salvage(row, { KOVO_STATE_DIR: state })
    assert.ok(
      said.includes(
        `[kovo-dispatch] AUTO_SALVAGE_REFUSED job=s reason=leased_elsewhere files=${MTS}`,
      ),
      said.join('\n'),
    )
    assert.equal('autoSalvage' in repaired[0], false)
    assert.equal(repaired[0].merge, row.merge, 'a refused bounce is repaired exactly as before')
    const log: string[] = []
    await runAutoRepair(repaired[0], {
      attempts: 1,
      rebase: async () => assert.fail('unreachable'),
      remerge: async () => assert.fail('unreachable'),
      redispatch: async () => assert.fail('unreachable'),
      reformat: async () => null,
      kernelScope: { touchesKernel: false },
      branchFiles: () => ({ kind: 'known', files: [] }),
      mainRedLocked: () => false,
      say: (l: string) => log.push(l),
    })
    assert.ok(
      // unclassified bounce -> gate-repair classifier: an unleased job never gets the bounded round
      log.some(l => l.includes('AUTO_REPAIR_STOP job=s reason=unleased_branch')),
      log.join('\n'),
    )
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
      const { said, repaired } = await salvage(bouncedRow(state, log, `s${i}`), env)
      assert.ok(
        said.some(l =>
          l.startsWith(`[kovo-dispatch] AUTO_SALVAGE_REFUSED job=s${i} reason=${reason}`),
        ),
        said.join('\n'),
      )
      assert.equal('autoSalvage' in repaired[0], false)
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
      const { said, repaired } = await salvage({ ...row, merge }, { KOVO_STATE_DIR: state })
      assert.deepEqual(
        said.filter(l => l.includes('AUTO_SALVAGE')),
        [],
      )
      assert.equal('autoSalvage' in repaired[0], false)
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
