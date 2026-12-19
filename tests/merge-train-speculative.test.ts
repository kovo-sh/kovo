/**
 * Expected-value speculative batches (scripts/lib/merge-train-speculative.mts `SpeculationDecision`, wired through
 * merge-batch.mjs `observeShardedGate` + the queue's first-try pass rate, and merge-queue-daemon.mjs):
 *   - no speculative coalesce hold: a ticket arriving during the head gate gates speculatively at once, even with a
 *     live feeder lease and a long coalesce window (`SPECULATIVE_COALESCE` never appears);
 *   - no static full-lane freeze: a placed `full`-lane sharded head gate is overlapped like any other lane; only an
 *     in-flight gate's lane resolution / start placement defers a speculation;
 *   - speculation runs strictly while P(pass) * gain > P(fail) * rework, P(pass) being the product of the head
 *     tickets' lane first-try pass rates; otherwise `SPECULATIVE_HALT` and the tickets gate as the next head.
 * Hermetic: in-memory queue / gates. No network, no SSH, no worker-gate.
 */
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import {
  observeShardedGate,
  runSpeculativeBatches,
  SPECULATE_POLL_MS,
  speculatePollMsFromEnv,
  type GateRequest,
  type GateResult,
  type QueueClaim,
  type SpeculativeIo,
} from '../scripts/lib/merge-train-speculative.mts'
import type { PassRate, PassRateLane } from '../scripts/lib/merge-train-batch-size.mts'
import type {
  GateSelection,
  ShardedGateRequest,
  ShardLane,
  ShardNode,
  ShardPlacement,
} from '../scripts/lib/remote-sharded-gate.mts'

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})
const tmp = (prefix: string) => {
  const d = mkdtempSync(join(tmpdir(), prefix))
  roots.push(d)
  return d
}

async function waitFor(
  what: string,
  ok: () => boolean,
  logs: readonly string[] | (() => string),
  ms = 4000,
) {
  const end = Date.now() + ms
  while (!ok()) {
    if (Date.now() > end)
      throw new Error(
        `timed out waiting for ${what}\n${typeof logs === 'function' ? logs() : logs.join('\n')}`,
      )
    await new Promise(r => setTimeout(r, 5))
  }
}

interface Ticket extends QueueClaim {
  readonly priority: string
}
const ticket = (branch: string, priority = 'normal'): Ticket => ({
  branch,
  sha: Buffer.from(branch).toString('hex').padEnd(40, '0').slice(0, 40),
  priority,
  nonKernel: true,
})

type Rates = Partial<Record<PassRateLane, number>>
/** In-memory train: the first head pass gates through `headGate`; later passes and speculative gates pass at once. */
function harness(headGate: (req: GateRequest) => Promise<GateResult>, rates: Rates = {}) {
  const queue: Ticket[] = []
  const logs: string[] = []
  const specGates: string[][] = []
  const claimWindows: unknown[] = [] // LANDING_TIMING claim window handed to each pass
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
      claimWindows.push(deps.claimWindow)
      const wrap = deps.wrapGate as (g: typeof headGate) => typeof headGate
      const inner = pass++ === 0 ? headGate : async () => ({ ok: true })
      const tip = sha()
      await wrap(inner)({
        baseSha: main,
        tipSha: tip,
        label: 'head',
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
    gate: async req => {
      specGates.push([...req.branches])
      return { ok: true }
    },
    buildTip: (_repo, _base, branches) => ({ tip: sha(), included: branches }),
    revParse: () => main,
    treeOf: (_repo, s) => `tree-${s}`,
    queue: {
      dequeueReadyBatch: o =>
        o.criticalOnly ? take(t => t.priority === 'critical', o.max) : take(() => true),
      claimableCount: () => queue.length,
      criticalClaimable: () => queue.some(t => t.priority === 'critical'),
      passRate: (lane): PassRate => {
        const p = rates[lane] ?? null
        return { lane, p, samples: p === null ? 0 : 10 }
      },
      releaseClaims: claims => queue.push(...(claims as Ticket[])),
      applyBatchResults: claims => ({
        landed: claims.map(c => c.branch),
        requeued: [],
        failed: [],
        stale: [],
      }),
    },
    redLockPath: join(tmp('kovo-spec-red-'), 'main-red.lock'),
    recordCriticalLane: () => {},
    pollMs: 10,
    log: line => logs.push(line),
  }
  const run = () => runSpeculativeBatches({ repo: '/nonexistent', base: 'main' }, {}, {}, io)
  return { queue, logs, specGates, claimWindows, run }
}

/** A head gate the test releases; `started` resolves once the head pass entered it. */
function heldGate(inner: () => Promise<GateResult> = async () => ({ ok: true })) {
  let release!: () => void
  let started!: () => void
  const released = new Promise<void>(r => (release = r))
  const entered = new Promise<void>(r => (started = r))
  const gate = async () => {
    started()
    await released
    return inner()
  }
  return { gate, release, entered }
}

const has = (logs: readonly string[], re: RegExp) => logs.some(l => re.test(l))

/**
 * A head gate running through the observed sharded transport whose lane selection and start placement the test
 * resolves (`select`, then `place`), in the production order: selectFiles -> placeNodes -> the gate runs.
 */
function shardedHead() {
  let select!: (lane: 'full' | 'graph') => void
  let place!: () => void
  const lane = new Promise<'full' | 'graph'>(r => (select = r))
  const placed = new Promise<void>(r => (place = r))
  const held = heldGate()
  const transport = observeShardedGate(
    async (
      req: ShardedGateRequest,
      deps: {
        selectFiles(r: ShardedGateRequest): Promise<GateSelection>
        placeNodes(
          lane: ShardLane,
          maxShards: number,
          held: readonly ShardNode[],
        ): Promise<ShardPlacement>
      },
    ) => {
      const selection = await deps.selectFiles(req)
      if (selection.kind === 'selected')
        await deps.placeNodes(selection.lane, selection.files.length, [])
      return held.gate()
    },
    () => ({
      selectFiles: async (): Promise<GateSelection> => ({
        kind: 'selected',
        lane: await lane,
        reason: 'test',
        files: ['tests/a.test.ts'],
        total: 1,
      }),
      placeNodes: async (): Promise<ShardPlacement> => {
        await placed
        return { nodes: [], unplaced: [], demand: false }
      },
    }),
  )
  const gate = (req: GateRequest) =>
    transport({
      repo: '/nonexistent',
      baseSha: req.baseSha,
      tipSha: req.tipSha,
      baseRef: 'main',
      label: req.label,
      logPath: '/dev/null',
      gateCmd: 'true',
      timingsPath: '/dev/null',
      priorityLane: 'landing',
      shardRequest: DEFAULT_SHARD_REQUEST,
      placeFirst: async () => ({ kind: 'unavailable', host: '-', rc: 75 }),
    })
  return { gate, select, place, release: held.release, entered: held.entered }
}

test('a placed full-lane sharded head gate is overlapped: no static lane freeze, no coalesce hold', async () => {
  const head = shardedHead()
  const h = harness(head.gate)
  h.queue.push(ticket('agents/head'))
  const run = h.run()
  head.select('full')
  head.place()
  await head.entered
  h.queue.push(ticket('agents/b'))
  await waitFor('speculative gate', () => h.specGates.length > 0, h.logs)
  assert.deepEqual(h.specGates, [['agents/b']])
  assert.ok(!has(h.logs, /SPECULATIVE_COALESCE|full_lane_gate_in_flight/), h.logs.join('\n'))
  head.release()
  assert.deepEqual((await run)?.merged, ['agents/head', 'agents/b'])
})

test('a scoped (graph) head gate leaves headroom: speculation waits out its lane + node placement, then overlaps', async () => {
  const head = shardedHead()
  const h = harness(head.gate)
  h.queue.push(ticket('agents/head'))
  const run = h.run()
  h.queue.push(ticket('agents/b'))
  await waitFor(
    'resolving defer',
    () => has(h.logs, /^SPECULATIVE_DEFER reason=gate_lane_resolving gate=2/),
    h.logs,
  )
  assert.deepEqual(h.specGates, [])
  head.select('graph')
  // The head gate's start placement probe runs first: no speculative tip build / placement beside it (a synchronous
  // speculation stall past the probe's ssh timeout reads every remote offline -> 0 shard nodes, K=2 late join).
  await waitFor(
    'placing defer',
    () => has(h.logs, /^SPECULATIVE_DEFER reason=gate_placing gate=2 on=[0-9a-f]{40}$/),
    h.logs,
  )
  await new Promise(r => setTimeout(r, 50)) // ~5 more speculation polls
  assert.deepEqual(
    h.specGates,
    [],
    'no speculative gate while the head gate places its shard nodes',
  )
  head.place()
  await waitFor('speculative gate', () => h.specGates.length > 0, h.logs)
  assert.deepEqual(h.specGates, [['agents/b']])
  head.release()
  assert.deepEqual((await run)?.merged, ['agents/head', 'agents/b'])
})

/** Run one cycle: `heads` gate first (held), `late` arrive during the head gate; returns the harness + summary. */
async function evCycle(rates: Rates, heads: readonly Ticket[], late: readonly Ticket[]) {
  const gate = heldGate()
  const h = harness(gate.gate, rates)
  h.queue.push(...heads)
  const run = h.run()
  await gate.entered
  h.queue.push(...late)
  await waitFor(
    'speculation decision',
    () => h.specGates.length > 0 || has(h.logs, /^SPECULATIVE_HALT /),
    h.logs,
  )
  gate.release()
  return { h, s: await run }
}

test('LANDING_TIMING: the speculative pass carries its gate clock + the head settle time; the head pass claims only', async () => {
  const held = heldGate()
  const h = harness(held.gate)
  h.queue.push(ticket('head'))
  const done = h.run()
  await held.entered
  h.queue.push(ticket('late'))
  await waitFor('speculative gate', () => h.specGates.length === 1, h.logs)
  await new Promise(r => setTimeout(r, 30)) // the speculative PASS settles well before the head does
  held.release()
  await done
  assert.equal(h.claimWindows.length, 2, h.logs.join('\n'))
  assert.deepEqual(h.claimWindows[0], { kind: 'head' })
  const w = h.claimWindows[1] as {
    kind: string
    gateStartedAt: number
    gateSettledAt: number
    headSettledAt: number
  }
  assert.equal(w.kind, 'speculative')
  assert.ok(w.gateStartedAt <= w.gateSettledAt, JSON.stringify(w))
  assert.ok(w.headSettledAt - w.gateSettledAt >= 20, `waited on the head: ${JSON.stringify(w)}`)
})

test('expected value: speculation halts when P(pass) * gain <= P(fail) * rework (red-batch rework cascade)', async () => {
  // Two head tickets at a 0.6 first-try pass rate: P(head passes) = 0.36, 0.36 * 1 <= 0.64 * 1.
  const { h, s } = await evCycle(
    { rest: 0.6 },
    [ticket('agents/h1'), ticket('agents/h2')],
    [ticket('agents/b')],
  )
  assert.deepEqual(h.specGates, [], 'no speculative gate')
  assert.ok(
    has(
      h.logs,
      /^SPECULATIVE_HALT reason=expected_value p=0\.360 gain=1 rework=1 unsampled=- gate=2 on=[0-9a-f]{40}$/,
    ),
    h.logs.join('\n'),
  )
  // Never claimed speculatively: it gates as the next head (of the same cycle: the pipeline stays open).
  assert.ok(
    has(h.logs, /^PIPELINE_CONTINUE gate=2 on=[0-9a-f]{40} branches=agents\/b$/),
    h.logs.join('\n'),
  )
  assert.deepEqual(s?.merged, ['agents/h1', 'agents/h2', 'agents/b'])
  assert.deepEqual(h.queue, [])
  assert.equal(h.logs.filter(l => l.startsWith('SPECULATIVE_COALESCE')).length, 0)
})

test('expected value: the 1/2 boundary halts (strict inequality); a likely-green head speculates', async () => {
  const boundary = await evCycle({ rest: 0.5 }, [ticket('agents/h1')], [ticket('agents/b')])
  assert.deepEqual(boundary.h.specGates, [])
  assert.ok(has(boundary.h.logs, /^SPECULATIVE_HALT reason=expected_value p=0\.500 /))

  // 0.9^2 = 0.81 > 0.19: speculate.
  const green = await evCycle(
    { rest: 0.9 },
    [ticket('agents/h1'), ticket('agents/h2')],
    [ticket('agents/b')],
  )
  assert.deepEqual(green.h.specGates, [['agents/b']])
  assert.ok(!has(green.h.logs, /SPECULATIVE_HALT/), green.h.logs.join('\n'))
  assert.deepEqual(green.s?.merged, ['agents/h1', 'agents/h2', 'agents/b'])
})

test('expected value: unsampled lanes add no factor, so only the sampled lanes can halt', async () => {
  // No sample anywhere: P is unknown, its upper bound 1 speculates (the queue's empty-window rule).
  const fresh = await evCycle({}, [ticket('agents/h1')], [ticket('agents/b')])
  assert.deepEqual(fresh.h.specGates, [['agents/b']])
  // A critical head ticket (lane unsampled) beside a 0.8 rest ticket: bound 0.8 > 0.2 speculates.
  const mixed = await evCycle(
    { rest: 0.8 },
    [ticket('agents/hot', 'critical'), ticket('agents/h1')],
    [ticket('agents/b')],
  )
  assert.deepEqual(mixed.h.specGates, [['agents/b']])
  // The sampled rest lane alone already bounds P at 0.4: halt, naming the unsampled critical lane.
  const red = await evCycle(
    { rest: 0.4 },
    [ticket('agents/hot', 'critical'), ticket('agents/h1')],
    [ticket('agents/b')],
  )
  assert.deepEqual(red.h.specGates, [])
  assert.ok(
    has(
      red.h.logs,
      /^SPECULATIVE_HALT reason=expected_value p=0\.400 gain=1 rework=1 unsampled=critical /,
    ),
    red.h.logs.join('\n'),
  )
})

describe('speculatePollMsFromEnv: the consumer poll interval', () => {
  test('unset or empty -> SPECULATE_POLL_MS; a positive integer overrides it', () => {
    assert.equal(speculatePollMsFromEnv({}), SPECULATE_POLL_MS)
    assert.equal(speculatePollMsFromEnv({ KOVO_SPECULATE_POLL_MS: '' }), SPECULATE_POLL_MS)
    assert.equal(speculatePollMsFromEnv({ KOVO_SPECULATE_POLL_MS: '50' }), 50)
  })
  test('a malformed value fails fast instead of running at the default', () => {
    for (const raw of ['0', '-5', '1.5', 'abc', '50ms', ' 50'])
      assert.throws(
        () => speculatePollMsFromEnv({ KOVO_SPECULATE_POLL_MS: raw }),
        /KOVO_SPECULATE_POLL_MS/,
        raw,
      )
  })
})
