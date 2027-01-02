/**
 * The gate-host breaker (scripts/lib/gate-worker-health.mts) never blocks the last machine that can take a gate: a
 * draining node is none, `--status` says what the merge-gate pick does, and a timeout the cross-host retry clears is no
 * evidence against the machine. The pool cases run the real `pool-scheduler.mjs pick` and `--status`.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { formatFailCause } from '../scripts/lib/flake-ledger-sink.mts'
import { createGateHealthRecorder } from '../scripts/lib/gate-worker-health-evidence.mts'
import {
  drainUnhealthyGateNodes,
  gateWorkerHealthPath,
} from '../scripts/lib/gate-worker-health.mts'
import { crossHostRetryClears } from '../scripts/lib/sharded-gate-cross-host-retry.mts'
import { IDLE_PROBE, probeFixture } from './helpers/pool-probe-fixture.ts'

const ROOT = resolve(import.meta.dirname, '..')
const MIN = 60_000
const FILE = 'tests/slow.test.ts'
const NODES = ['a', 'b'].map(name => ({ name, host: name, online: true }))

/** What the runner prints for FILE failing with one case of this `failureType` and error text. */
const failLines = (
  verdict: 'fail' | 'timeout',
  failureType: string,
  name: string,
  error: string,
) => [
  `GATE_FILE_PLAN ${JSON.stringify({ files: [FILE] })}`,
  `GATE_FILE_VERDICT ${JSON.stringify({ file: FILE, verdict })}`,
  formatFailCause(FILE, [[{ failureType }]]),
  `  FAIL ${FILE} (1 unlisted / 1 cases, 60018ms) — ${name} — ${error}`,
  `    - [unlisted] ${name}`,
  `      ${error}`,
]
const gateLog = (a: readonly string[]) =>
  [
    'GATE_PLACEMENT node=sharded:a+b',
    '==== shard 1/2 @ a (exit 1)',
    ...a,
    '==== shard 1/2 @ b (exit 0, cross-host retry of a)',
    `GATE_FILE_VERDICT ${JSON.stringify({ file: FILE, verdict: 'pass' })}`,
    `GATE_FILE_MS ${JSON.stringify({ [FILE]: 900 })}`,
  ].join('\n')

/** One merge-batch run per entry of `minutes`, each with FILE red on `a` and green on `b`; then who takes a gate. */
function placeable(
  t: TestContext,
  a: readonly string[],
  minutes: readonly number[],
  nowMin: number,
) {
  const dir = mkdtempSync(join(tmpdir(), 'rv-gate-health-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const t0 = Date.parse('2026-12-31T00:00:00Z')
  const logPath = join(dir, 'gate.log')
  writeFileSync(logPath, gateLog(a))
  const say = () => {}
  for (const m of minutes) {
    const now = () => t0 + m * MIN
    const nodes = () => NODES
    const rec = createGateHealthRecorder({ stateDir: dir, dryRun: false, now, say, nodes })
    rec.gate({ host: 'sharded:a+b', sha: 'c'.repeat(40), logPath, unavailable: false })
    rec.flush()
  }
  const env = { KOVO_GATE_STATE_DIR: dir }
  return drainUnhealthyGateNodes(NODES, { env, say, now: t0 + nowMin * MIN }).map(n => n.name)
}

test('control: a machine that fails an assertion in three merge batches takes no more gates', t => {
  const asserted = failLines('fail', 'testCodeFailure', 'finds docker', 'spawn docker ENOENT')
  assert.deepEqual(placeable(t, asserted, [0, 10, 20], 21), ['b'])
})

for (const [what, error] of [
  ['a child spawn that timed out', 'spawnSync /usr/bin/node ETIMEDOUT'],
  ['a shard CPU budget overrun', 'cpu 9120ms > 6000ms budget (6000ms x1.00 calibration 44.00ms)'],
] as const)
  test(`${what}: the gate clears it as a timeout, so it is no evidence against the machine either`, t => {
    const lines = failLines('fail', 'testCodeFailure', 'runs in time', error)
    assert.equal(
      crossHostRetryClears(lines.join('\n'), [FILE], [FILE], true),
      true,
      'cleared as a timeout',
    )
    assert.deepEqual(placeable(t, lines, [0, 5, 10], 11), ['a', 'b'])
  })

/** Real `pick --job merge-gate` and real `--status` with three fresh ssh faults (or none) on kovo-test-a. */
function realPool(t: TestContext, other: object, faults: number) {
  const dir = mkdtempSync(join(tmpdir(), 'rv-gate-status-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  for (const d of ['state', 'gate']) mkdirSync(join(dir, d))
  const nodes = [
    { name: 'local', disabled: true },
    'kovo-test-a',
    { name: 'kovo-test-b', ...other },
  ]
  const probes = { local: null, 'kovo-test-a': IDLE_PROBE, 'kovo-test-b': IDLE_PROBE }
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: dir,
    KOVO_STATE_DIR: join(dir, 'state'),
    KOVO_GATE_STATE_DIR: join(dir, 'gate'),
    KOVO_TMPDIR: dir,
    KOVO_POOL_LEASES_PATH: join(dir, 'leases.json'),
    KOVO_COMPUTE_POOL: JSON.stringify({ nodes }),
    KOVO_POOL_PROBE_FIXTURE: probeFixture(probes),
  }
  delete env.NODE_TEST_CONTEXT
  const rows = Array.from({ length: faults }, (_, i) => ({
    kind: 'gate_infra',
    at: new Date(Date.now() - (faults - i) * MIN).toISOString(),
    node: 'kovo-test-a',
    reason: 'ssh_unreachable',
  }))
  const text = rows.map(r => `${JSON.stringify(r)}\n`).join('')
  writeFileSync(gateWorkerHealthPath(join(dir, 'gate')), text)
  const run = (...argv: string[]) =>
    spawnSync(process.execPath, argv, { cwd: ROOT, env, encoding: 'utf8' })
  const sched = 'scripts/pool-scheduler.mjs'
  const picked = run(sched, 'pick', '--job', 'merge-gate', '--dry-run', '--json')
  const pick = JSON.parse(picked.stdout.trim().split('\n').at(-1) ?? '') as Record<string, unknown>
  const status = run('scripts/lib/gate-worker-health.mts', '--status').stdout
  return { pick: [pick.action, pick.node], stderr: picked.stderr, status }
}
const PLACED = ['place', 'kovo-test-a']

test('the last host that can take a gate stays placeable when the other one is draining', t => {
  assert.deepEqual(realPool(t, { state: 'draining' }, 0).pick, PLACED, 'control: no faults')
  const r = realPool(t, { state: 'draining' }, 3)
  assert.deepEqual(r.pick, PLACED, r.stderr)
})

test('--status agrees with the merge-gate pick when the other host is gateDisabled', t => {
  const r = realPool(t, { gateDisabled: true }, 3)
  assert.deepEqual(r.pick, PLACED, r.stderr)
  assert.match(r.stderr, /POOL_HOST_QUARANTINE_FAIL_OPEN node=kovo-test-a /)
  assert.match(r.status, /node=kovo-test-a .*state=tripped_kept/)
})
