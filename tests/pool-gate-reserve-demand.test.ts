/**
 * PREENQUEUE-GATE-RESERVE a (lib/pool-gate-reserve-demand.mts): a pre-enqueue check borrows a live merge-gate lease's
 * reserved cores only while no merge gate is waiting; a queued ticket counts only while it could claim a gate now (a
 * free train pipeline slot, narrowed to claimable queued tickets). A missing / unreadable queue, an uncountable claim
 * group and a coding worker keep the reservation; the merge_checks_first kovo-worker-3 follows the same rule for a check
 * and refuses a coding worker. Real process: `node scripts/pool-scheduler.mjs pick` against
 * a fixed pool (KOVO_POOL_PROBE_FIXTURE, no ssh), a temp lease ledger and a temp merge-train queue dir
 * (KOVO_STATE_DIR); the coding-worker rule also runs in process against `gateReserveInflight` directly.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { bootIdentity } from '../scripts/lib/boot-safe-lock.mts'
import { gateReserveInflight } from '../scripts/lib/pool-gate-reserve-demand.mts'
import { IDLE_PROBE, probeFixture } from './helpers/pool-probe-fixture.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCHEDULER = join(ROOT, 'scripts/pool-scheduler.mjs')
const NODE = 'kovo-test-node-a'
const QUEUE_SCHEMA = 'kovo.merge-train-queue/v1'

type Pick = {
  readonly decision: {
    action: string
    reason?: string
    node?: string
    rejected?: ReadonlyArray<{ node: string; reason: string }>
  }
  readonly stderr: string
}

function fixture(t: { after: (fn: () => void) => void }, node = NODE) {
  const dir = mkdtempSync(join(tmpdir(), 'gate-reserve-demand-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const state = join(dir, 'state')
  mkdirSync(state)
  writeFileSync(
    join(state, 'compute-pool.json'),
    JSON.stringify({ nodes: [{ name: 'local', disabled: true }, node] }),
  )
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: dir,
    KOVO_STATE_DIR: state,
    KOVO_TMPDIR: dir,
    KOVO_POOL_LEASES_PATH: join(dir, 'leases.json'),
    KOVO_POOL_PROBE_FIXTURE: probeFixture({ local: null, [node]: IDLE_PROBE }),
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
  return { pick, writeQueue, state }
}

/** A live claim of this test process (the queue's boot-safe owner): each `claimedAt` is its own claim group. */
const liveClaim = (claimedAt: string) => ({
  claimedBy: process.pid,
  claimOwner: bootIdentity(process.pid),
  claimedAt,
})

/** Queue entries in `states`; every `in_flight` entry is a live claim in a claim group of its own. */
const queue = (states: readonly string[], extra: readonly object[] = []) =>
  JSON.stringify({
    schema: QUEUE_SCHEMA,
    entries: [
      ...states.map((state, i) => ({
        branch: `agents/s${i}`,
        sha: 'a'.repeat(40),
        state,
        ...(state === 'in_flight'
          ? liveClaim(`2026-12-25T05:27:${String(i).padStart(2, '0')}Z`)
          : {}),
      })),
      ...extra,
    ],
  })

const IDLE_LINE = /POOL_GATE_CORE_RESERVE_IDLE job=pre-enqueue-check gate_cores_leased=\d/
const keepLine = (why: string) =>
  new RegExp(
    `^\\[pool-scheduler\\] POOL_GATE_CORE_RESERVE_KEEP job=pre-enqueue-check gate_cores_leased=\\d+(\\.\\d+)? why=${why}$`,
    'm',
  )

test("real process: a pre-enqueue check borrows a live gate lease's cores while no gate is queued", t => {
  const { pick, writeQueue } = fixture(t)
  const gate = pick('merge-gate', '--lease-pid', String(process.pid))
  assert.deepEqual([gate.decision.action, gate.decision.node], ['place', NODE])
  // An empty train, then a train whose tickets are all past the queue (in flight / landed).
  for (const states of [[], ['in_flight', 'landed']]) {
    writeQueue(queue(states))
    const check = pick('pre-enqueue-check', '--dry-run')
    assert.deepEqual(
      [check.decision.action, check.decision.node],
      ['place', NODE],
      `train ${states}`,
    )
    assert.match(check.stderr, IDLE_LINE)
  }
})

test('real process: a queued ticket, a missing queue or a corrupt queue keeps the gate reservation', t => {
  const { pick, writeQueue, state } = fixture(t)
  assert.equal(pick('merge-gate', '--lease-pid', String(process.pid)).decision.action, 'place')
  const held = (why: string) => {
    const check = pick('pre-enqueue-check', '--dry-run')
    assert.deepEqual(
      [check.decision.action, check.decision.reason],
      ['wait', 'gate_cores_reserved'],
      why,
    )
    assert.doesNotMatch(check.stderr, /POOL_GATE_CORE_RESERVE_IDLE/, why)
    return check.stderr
  }
  assert.match(
    held('a missing queue file fails closed (never read as an empty train)'),
    keepLine('queue_unreadable'),
  )
  writeQueue(queue(['in_flight', 'queued']))
  assert.match(held('a queued ticket claims the free speculative slot'), keepLine('train_queued'))
  writeQueue(queue(['queued']))
  assert.match(held('a queued ticket heads the next cycle'), keepLine('train_queued'))
  writeQueue(
    queue([], [{ branch: 'agents/dead', sha: 'b'.repeat(40), state: 'in_flight', claimedBy: 0 }]),
  )
  assert.match(
    held("a dead claimant's ticket is reclaimed by the next claim"),
    keepLine('train_queued'),
  )
  writeQueue('{ torn')
  assert.match(held('an unparsable queue fails closed'), keepLine('queue_unreadable'))
  writeQueue(JSON.stringify({ schema: QUEUE_SCHEMA }))
  assert.match(held('a queue without an entries array fails closed'), keepLine('queue_unreadable'))
  rmSync(join(state, 'merge-train-queue.json'))
  // Merge gates never see the reservation, queued train or not.
  assert.equal(pick('merge-gate', '--dry-run').decision.action, 'place')
})

test('real process: queued tickets behind a full train pipeline wait for a train slot, not for node cores', t => {
  const { pick, writeQueue } = fixture(t)
  assert.equal(pick('merge-gate', '--lease-pid', String(process.pid)).decision.action, 'place')
  const borrow = (why: string) => {
    const check = pick('pre-enqueue-check', '--dry-run')
    assert.deepEqual([check.decision.action, check.decision.node], ['place', NODE], why)
    assert.match(check.stderr, /POOL_GATE_CORE_RESERVE_IDLE .* reason=train_slots_busy$/m, why)
    assert.doesNotMatch(check.stderr, /POOL_GATE_CORE_RESERVE_KEEP/, why)
  }
  // Head + speculative candidate (two live claim groups) in flight, two tickets queued behind them.
  writeQueue(queue(['in_flight', 'in_flight', 'queued', 'queued']))
  borrow('all train pipeline slots busy')
  // A multi-ticket head (one claim group) plus a candidate is still two groups.
  const head = liveClaim('2026-12-25T05:20:00Z')
  writeQueue(
    queue(
      ['in_flight', 'queued'],
      [
        { branch: 'agents/h1', sha: 'c'.repeat(40), state: 'in_flight', ...head },
        { branch: 'agents/h2', sha: 'd'.repeat(40), state: 'in_flight', ...head },
      ],
    ),
  )
  borrow('a two-ticket head and one candidate')
})

test('real process: a ticket an operator holds reserves no cores; once released or beside another ticket they stay reserved', t => {
  const { pick, writeQueue } = fixture(t)
  assert.equal(pick('merge-gate', '--lease-pid', String(process.pid)).decision.action, 'place')
  const hold = (branch: string, untilLanded: string) => ({
    branch,
    untilLanded,
    reason: 'review before landing',
    at: '2026-12-25T05:00:00Z',
  })
  const check = (states: readonly string[], holds: readonly object[], extra: object[] = []) => {
    writeQueue(JSON.stringify({ ...JSON.parse(queue(states, extra)), holds }))
    return pick('pre-enqueue-check', '--dry-run')
  }
  const held = check(['in_flight', 'queued'], [hold('agents/s1', 'agents/manual-release')])
  assert.deepEqual([held.decision.action, held.decision.node], ['place', NODE])
  assert.match(held.stderr, /POOL_GATE_CORE_RESERVE_IDLE .* reason=no_gate_waiting$/m)

  const reserved = (why: string, got: Pick) => {
    assert.deepEqual(
      [got.decision.action, got.decision.reason],
      ['wait', 'gate_cores_reserved'],
      why,
    )
    assert.match(got.stderr, keepLine('train_queued'), why)
  }
  reserved(
    'a second ticket nobody holds can claim a gate',
    check(['in_flight', 'queued', 'queued'], [hold('agents/s1', 'agents/manual-release')]),
  )
  reserved(
    'the awaited branch landed after the hold was set, so the hold is over',
    check(
      ['in_flight', 'queued'],
      [hold('agents/s1', 'agents/first')],
      [
        {
          branch: 'agents/first',
          sha: 'e'.repeat(40),
          state: 'landed',
          updatedAt: '2026-12-25T05:10:00Z',
        },
      ],
    ),
  )
})

test('real process: an emergency ticket or an uncountable claim group keeps the reservation behind a busy pipeline', t => {
  const { pick, writeQueue } = fixture(t)
  assert.equal(pick('merge-gate', '--lease-pid', String(process.pid)).decision.action, 'place')
  const held = (why: string) => {
    const check = pick('pre-enqueue-check', '--dry-run')
    assert.deepEqual(
      [check.decision.action, check.decision.reason],
      ['wait', 'gate_cores_reserved'],
      why,
    )
    return check.stderr
  }
  const emergency = {
    branch: 'agents/red-fix',
    sha: 'e'.repeat(40),
    state: 'queued',
    priority: 'critical',
    laneAdmission: { kind: 'critical', via: { kind: 'main_red' } },
  }
  writeQueue(queue(['in_flight', 'in_flight'], [emergency]))
  assert.match(
    held('the critical lane claims an emergency ticket beside a busy pipeline'),
    keepLine('train_queued'),
  )
  const { claimedAt: _drop, ...noClaimedAt } = liveClaim('-')
  writeQueue(
    queue(
      ['in_flight', 'in_flight', 'queued'],
      [{ branch: 'agents/legacy', sha: 'f'.repeat(40), state: 'in_flight', ...noClaimedAt }],
    ),
  )
  assert.match(
    held('a live claim without claimedAt is never read as a busy slot'),
    keepLine('slots_unknown'),
  )
})

test('real process: the merge_checks_first kovo-worker-3 takes a pre-enqueue check beside its gate unless a gate is queued', t => {
  const GATE_NODE = 'kovo-worker-3'
  const { pick, writeQueue } = fixture(t, GATE_NODE)
  const gate = pick('merge-gate', '--lease-pid', String(process.pid))
  assert.deepEqual([gate.decision.action, gate.decision.node], ['place', GATE_NODE])
  for (const states of [[], ['queued']]) {
    writeQueue(queue(states))
    const check = pick('pre-enqueue-check', '--dry-run')
    if (states.length === 0)
      assert.deepEqual([check.decision.action, check.decision.node], ['place', GATE_NODE])
    else
      assert.deepEqual(
        [check.decision.action, check.decision.reason],
        ['wait', 'gate_cores_reserved'],
      )
    const coding = pick('coding-worker', '--dry-run')
    assert.equal(coding.decision.action, 'refuse', `train ${states}`)
    assert.equal(coding.decision.reason, 'node_role_gate_only')
  }
})

test('a coding worker keeps the gate reservation even with an idle train; a pre-enqueue check drops it', t => {
  const dir = mkdtempSync(join(tmpdir(), 'gate-reserve-demand-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  writeFileSync(join(dir, 'merge-train-queue.json'), queue(['landed']))
  const env = { KOVO_STATE_DIR: dir }
  const inflight = {
    [NODE]: { cores: 2, ramGb: 4, jobs: 1, gateCoresLeased: 8, gateCoresLaunch: 2 },
  }
  const coding = gateReserveInflight(inflight, {
    job: 'coding-worker',
    workloadClass: 'worker',
    yieldsGateNodes: false,
    gateDemand: null,
    env,
  })
  assert.equal(coding.inflight, inflight, 'coding-worker sees the live gate fold unchanged')
  assert.equal(coding.line, null)
  const check = gateReserveInflight(inflight, {
    job: 'pre-enqueue-check',
    workloadClass: 'static-check',
    yieldsGateNodes: true,
    gateDemand: null,
    env,
  })
  assert.deepEqual(check.inflight[NODE], {
    ...inflight[NODE],
    gateCoresLeased: 0,
    gateCoresLaunch: 0,
  })
  assert.match(check.line ?? '', IDLE_LINE)
})
