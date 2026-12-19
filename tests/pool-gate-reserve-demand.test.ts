/**
 * DEVEX-FRICTION-FIX b (lib/pool-gate-reserve-demand.mts): a live merge-gate lease reserves its node only while a
 * merge gate is waiting. Real process: `node scripts/pool-scheduler.mjs pick` against a fixed pool
 * (KOVO_POOL_PROBE_FIXTURE, no ssh), a temp lease ledger and a temp merge-train queue dir (KOVO_STATE_DIR).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { IDLE_PROBE, probeFixture } from './helpers/pool-probe-fixture.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCHEDULER = join(ROOT, 'scripts/pool-scheduler.mjs')
const NODE = 'kovo-test-node-a'
const QUEUE_SCHEMA = 'kovo.merge-train-queue/v1'

type Pick = {
  readonly decision: { action: string; reason?: string; node?: string }
  readonly stderr: string
}

function fixture(t: { after: (fn: () => void) => void }) {
  const dir = mkdtempSync(join(tmpdir(), 'gate-reserve-demand-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const state = join(dir, 'state')
  mkdirSync(state)
  writeFileSync(
    join(state, 'compute-pool.json'),
    JSON.stringify({ nodes: [{ name: 'local', disabled: true }, NODE] }),
  )
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: dir,
    KOVO_STATE_DIR: state,
    KOVO_TMPDIR: dir,
    KOVO_POOL_LEASES_PATH: join(dir, 'leases.json'),
    KOVO_POOL_PROBE_FIXTURE: probeFixture({ local: null, [NODE]: IDLE_PROBE }),
  }
  delete env.NODE_TEST_CONTEXT
  delete env.KOVO_JOB_PRIORITY
  const pick = (job: string, ...extra: string[]): Pick => {
    const r = spawnSync(process.execPath, [SCHEDULER, 'pick', '--job', job, '--json', ...extra], {
      cwd: ROOT,
      env,
      encoding: 'utf8',
    })
    const line = r.stdout.trim().split('\n').pop() ?? ''
    assert.ok(line.startsWith('{'), `pick ${job} printed no decision: ${r.stdout}\n${r.stderr}`)
    return { decision: JSON.parse(line) as Pick['decision'], stderr: r.stderr }
  }
  const writeQueue = (text: string) => writeFileSync(join(state, 'merge-train-queue.json'), text)
  return { pick, writeQueue }
}

const queue = (states: readonly string[]) =>
  JSON.stringify({
    schema: QUEUE_SCHEMA,
    entries: states.map((state, i) => ({ branch: `agents/s${i}`, sha: 'a'.repeat(40), state })),
  })

test('real process: a live gate lease with no gate waiting does not hold a pre-enqueue check', t => {
  const { pick, writeQueue } = fixture(t)
  const gate = pick('merge-gate', '--lease-pid', String(process.pid))
  assert.deepEqual([gate.decision.action, gate.decision.node], ['place', NODE])
  // Empty train (no queue file), then a train whose tickets are all past the queue (in flight / landed).
  for (const setup of [() => {}, () => writeQueue(queue(['in_flight', 'landed']))]) {
    setup()
    const check = pick('pre-enqueue-check', '--dry-run')
    assert.deepEqual([check.decision.action, check.decision.node], ['place', NODE])
    assert.match(
      check.stderr,
      /POOL_GATE_CORE_RESERVE_IDLE job=pre-enqueue-check gate_cores_leased=\d/,
    )
  }
})

test('real process: a queued merge-train ticket (or an unreadable queue) keeps the gate reservation', t => {
  const { pick, writeQueue } = fixture(t)
  assert.equal(pick('merge-gate', '--lease-pid', String(process.pid)).decision.action, 'place')
  writeQueue(queue(['in_flight', 'queued']))
  const held = pick('pre-enqueue-check', '--dry-run')
  assert.deepEqual([held.decision.action, held.decision.reason], ['wait', 'gate_cores_reserved'])
  assert.doesNotMatch(held.stderr, /POOL_GATE_CORE_RESERVE_IDLE/)
  writeQueue('{ torn')
  const failClosed = pick('pre-enqueue-check', '--dry-run')
  assert.deepEqual(
    [failClosed.decision.action, failClosed.decision.reason],
    ['wait', 'gate_cores_reserved'],
    'an unreadable queue fails closed to the reserving behavior',
  )
  // Merge gates never see the reservation, queued train or not.
  assert.equal(pick('merge-gate', '--dry-run').decision.action, 'place')
})
