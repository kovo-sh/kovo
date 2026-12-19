/**
 * Speculative chaining (LAST-DATA-BACKED-FRUITS: a; scripts/lib/merge-train-critical-scope.mts): a critical ticket
 * that is NOT an emergency (train tooling, operator merge-infra) arriving while a healthy speculative gate is in
 * flight never preempts it (no critical-lane landing between the head and the speculation, so no
 * `SPECULATIVE_DISCARD reason=base_mismatch`): the speculation lands and the ticket chains onto the NEXT speculative
 * tip. An emergency (open P0, main-red, legacy critical without a typed admission) still preempts at once.
 * Hermetic: in-memory queue, gates the test releases; no repo, network or worker-gate.
 */
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import assert from 'node:assert/strict'
import { join } from 'node:path'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { after, describe, test } from 'node:test'
import {
  runSpeculativeBatches,
  type GateRequest,
  type GateResult,
  type QueueClaim,
  type SpeculativeIo,
} from '../scripts/lib/merge-train-speculative.mts'
import {
  admissionUrgency,
  inCriticalScope,
  type CriticalScope,
} from '../scripts/lib/merge-train-critical-scope.mts'

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})

interface Ticket extends QueueClaim {
  readonly priority: string
  readonly laneAdmission?: unknown
}
const ticket = (branch: string, priority = 'normal', laneAdmission?: unknown): Ticket => ({
  branch,
  sha: Buffer.from(branch).toString('hex').padEnd(40, '0').slice(0, 40),
  priority,
  ...(laneAdmission === undefined ? {} : { laneAdmission }),
})
const admitted = (via: unknown) => ({
  kind: 'critical',
  priority: 'critical',
  from: 'critical',
  via,
})
const TOOLING = admitted({ kind: 'train_tooling' })
const MERGE_INFRA = admitted({ kind: 'operator', reason: 'merge-infra' })
const OPEN_P0 = admitted({ kind: 'open_p0', id: 'pmr-1' })
const MAIN_RED = admitted({ kind: 'main_red' })

function held() {
  let release!: () => void
  const released = new Promise<void>(r => (release = r))
  return { release, released }
}

/** In-memory train: the head gate and every speculative / stacked gate wait for the test to release them. */
function harness() {
  const queue: Ticket[] = []
  const logs: string[] = []
  const specGates: string[][] = []
  const passBases: [string, readonly string[]][] = [] // each pass's base sha + branches
  const headGate = held()
  const specGate = held()
  let headEntered!: () => void
  const entered = new Promise<void>(r => (headEntered = r))
  let main = 'f'.repeat(40)
  let n = 0
  let pass = 0
  const sha = () => (++n).toString(16).padStart(40, '0')
  const take = (pick: (t: Ticket) => boolean, max = Infinity) => {
    const out = queue.filter(pick).slice(0, max)
    for (const c of out) queue.splice(queue.indexOf(c), 1)
    return out
  }
  const io: SpeculativeIo = {
    runMergeBatch: async (o, deps) => {
      const branches = o.branches as string[]
      const wrap = deps.wrapGate as (g: SpeculativeIo['gate']) => SpeculativeIo['gate']
      const inner =
        pass++ === 0
          ? async () => (headEntered(), await headGate.released, { ok: true })
          : async () => ({ ok: true })
      const tip = sha()
      passBases.push([main, branches])
      await wrap(inner)({
        baseSha: main,
        tipSha: tip,
        label: 'pass',
        hint: 'any',
        branches,
        priorityLane: 'landing',
        shardRequest: DEFAULT_SHARD_REQUEST,
      })
      main = tip
      const results = branches.map(branch => ({ branch, status: 'MERGED' }))
      return {
        base: 'main',
        baseSha: tip,
        gateCalls: 1,
        landings: 1,
        elapsedMs: 1,
        results,
        merged: branches,
        failed: [],
      }
    },
    gate: async (req: GateRequest): Promise<GateResult> => {
      specGates.push([...req.branches])
      await specGate.released
      return { ok: true }
    },
    buildTip: (_repo, _base, branches) => ({ tip: sha(), included: branches }),
    revParse: () => main,
    treeOf: (_repo, s) => `tree-${s}`,
    queue: {
      // The highest ready lane first, as merge-train-queue.mjs claims (critical tickets, else everything).
      dequeueReadyBatch: o =>
        o.criticalOnly
          ? take(t => inCriticalScope(t, o.criticalOnly as CriticalScope), o.max)
          : queue.some(t => t.priority === 'critical')
            ? take(t => t.priority === 'critical')
            : take(() => true),
      claimableCount: () => queue.length,
      criticalClaimable: (_file, scope) => queue.some(t => inCriticalScope(t, scope)),
      passRate: lane => ({ lane, p: null, samples: 0 }),
      releaseClaims: claims => queue.push(...(claims as Ticket[])),
      applyBatchResults: claims => ({
        landed: claims.map(c => c.branch),
        requeued: [],
        failed: [],
        stale: [],
      }),
    },
    redLockPath: join(mkdtempSync(join(tmpdir(), 'kovo-chain-red-')), 'main-red.lock'),
    recordCriticalLane: () => {},
    pollMs: 5,
    log: line => logs.push(line),
  }
  roots.push(join(io.redLockPath, '..'))
  const run = () => runSpeculativeBatches({ repo: '/nonexistent', base: 'main' }, {}, {}, io)
  return { queue, logs, specGates, passBases, headGate, specGate, entered, run, main: () => main }
}

async function waitFor(what: string, ok: () => boolean, logs: readonly string[]) {
  const end = Date.now() + 4000
  while (!ok()) {
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}\n${logs.join('\n')}`)
    await new Promise(r => setTimeout(r, 5))
  }
}
const sleep = (ms: number) => new Promise(r => setTimeout(r, ms))
const has = (logs: readonly string[], re: RegExp) => logs.some(l => re.test(l))

/** Head gating, then a healthy speculative gate for agents/b in flight, then `late` arrives. */
async function midFlight(late: Ticket) {
  const h = harness()
  h.queue.push(ticket('agents/head'))
  const run = h.run()
  await h.entered
  h.queue.push(ticket('agents/b'))
  await waitFor('speculative gate', () => h.specGates.length === 1, h.logs)
  h.queue.push(late)
  return { h, run }
}

describe('a non-emergency critical ticket chains onto the next speculative tip', () => {
  for (const [name, admission] of [
    ['train tooling', TOOLING],
    ['operator merge-infra', MERGE_INFRA],
  ] as const) {
    test(`${name}: the mid-flight speculative gate lands, the ticket rides the next tip`, async () => {
      const { h, run } = await midFlight(ticket('agents/tool', 'critical', admission))
      await sleep(40) // many lane / speculation polls while the head and the speculative gate run
      assert.ok(!has(h.logs, /CRITICAL_LANE start/), h.logs.join('\n'))
      assert.deepEqual(h.specGates, [['agents/b']])
      h.headGate.release()
      h.specGate.release()
      const s = await run
      // The healthy speculative gate was never discarded: it landed right after the head. Chained: the reused
      // speculative verdict settled at once, so the ticket gates as the very next head of the SAME cycle (the
      // pipeline stays open), on top of the landed speculative tip, never behind a discarded gate.
      assert.deepEqual(s?.merged, ['agents/head', 'agents/b', 'agents/tool'])
      assert.ok(!has(h.logs, /SPECULATIVE_DISCARD/), h.logs.join('\n'))
      assert.deepEqual(h.specGates, [['agents/b']])
      assert.deepEqual(h.queue, [])
      const [, specPass, toolPass] = h.passBases
      assert.deepEqual(toolPass?.[1], ['agents/tool'])
      assert.notEqual(toolPass?.[0], specPass?.[0]) // on the landed speculative tip
      assert.ok(
        has(
          h.logs,
          new RegExp(`^PIPELINE_CONTINUE gate=3 on=${toolPass?.[0]} branches=agents/tool$`),
        ),
      )
    })
  }

  test('with no speculative gate in flight it stacks on the head tip at once (no lane, no discard)', async () => {
    const h = harness()
    h.queue.push(ticket('agents/head'))
    const run = h.run()
    await h.entered
    h.queue.push(ticket('agents/tool', 'critical', TOOLING))
    await waitFor('critical wave', () => h.specGates.length === 1, h.logs)
    assert.ok(
      has(h.logs, /^SPECULATIVE_CRITICAL_WAVE gate=2 .*branches=agents\/tool$/),
      h.logs.join('\n'),
    )
    h.headGate.release()
    h.specGate.release()
    assert.deepEqual((await run)?.merged, ['agents/head', 'agents/tool'])
    assert.ok(!has(h.logs, /CRITICAL_LANE start|SPECULATIVE_DISCARD/), h.logs.join('\n'))
  })
})

describe('an emergency still preempts the mid-flight speculative gate', () => {
  for (const [name, admission] of [
    ['open P0 (fix-p0-*)', OPEN_P0],
    ['main-red fix-forward', MAIN_RED],
    ['legacy critical without a typed admission', undefined],
  ] as const) {
    test(`${name}: the critical lane lands it right after the head`, async () => {
      const { h, run } = await midFlight(ticket('agents/p0', 'critical', admission))
      await waitFor(
        'critical lane start',
        () => has(h.logs, /^CRITICAL_LANE start branch=agents\/p0 /),
        h.logs,
      )
      h.headGate.release()
      h.specGate.release()
      const s = await run
      assert.ok(
        has(
          h.logs,
          /^SPECULATIVE_DISCARD reason=base_mismatch:main=\S+ gate=2 .*branches=agents\/b$/,
        ),
      )
      // Released, then re-claimed as the next head of the same cycle (re-gated on the actual main).
      assert.deepEqual(s?.merged, ['agents/head', 'agents/p0', 'agents/b'])
      assert.ok(
        has(h.logs, /^PIPELINE_CONTINUE gate=2 on=\S+ branches=agents\/b$/),
        h.logs.join('\n'),
      )
      assert.deepEqual(h.queue, [])
    })
  }
})

test('admission urgency: only open P0 / main-red / operator p0|main-red (and unknown) preempt', () => {
  assert.equal(admissionUrgency(null), 'emergency')
  assert.equal(admissionUrgency({ kind: 'open_p0', id: 'x' }), 'emergency')
  assert.equal(admissionUrgency({ kind: 'main_red' }), 'emergency')
  assert.equal(admissionUrgency({ kind: 'operator', reason: 'p0' }), 'emergency')
  assert.equal(admissionUrgency({ kind: 'operator', reason: 'main-red' }), 'emergency')
  assert.equal(admissionUrgency({ kind: 'operator', reason: 'merge-infra' }), 'chained')
  assert.equal(admissionUrgency({ kind: 'train_tooling' }), 'chained')
  assert.equal(inCriticalScope(ticket('a', 'high', OPEN_P0), 'any'), false)
  assert.equal(inCriticalScope(ticket('a', 'critical', TOOLING), 'any'), true)
  assert.equal(inCriticalScope(ticket('a', 'critical', TOOLING), 'emergency'), false)
  assert.equal(inCriticalScope(ticket('a', 'critical'), 'emergency'), true)
})
