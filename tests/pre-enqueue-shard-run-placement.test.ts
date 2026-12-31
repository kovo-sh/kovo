/**
 * Pre-enqueue on the merge gate's shard engine (pre-enqueue-shard-run.mts), pure and in-process:
 *   - floor picks after the headroom pass refuses: every placement is a `pre-enqueue-check` transaction with
 *     `trackGateDemand: false` (never a merge-gate demand record), it waits while a merge-gate demand is fresh and
 *     never lands on a node holding a merge-gate lease;
 *   - the streamed run: a late joiner attaches while the tail queue would widen and steals tail batches from a slow
 *     shard; heads + finished batches stay an exact cover of the selection.
 */
import assert from 'node:assert/strict'
import { appendFileSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'

import type { DeliverBatch } from '../scripts/lib/gate-batch-dispatch.mts'
import { conclusive } from '../scripts/lib/merge-infra-verdict.mts'
import { newJobWait } from '../scripts/lib/pool-critical-waiter.mts'
import { memoryBoard } from '../scripts/lib/pool-scheduler-priority.mts'
import { joinShardLine } from '../scripts/lib/pre-enqueue-shard-line.mts'
import {
  placePreEnqueuePeers,
  runStreamedShards,
  type StreamShard,
  streamToken,
} from '../scripts/lib/pre-enqueue-shard-run.mts'

type Lib = Parameters<typeof placePreEnqueuePeers>[0]
type Row = Parameters<typeof placePreEnqueuePeers>[1][number]
type Tx = {
  jobKind: string
  trackGateDemand: boolean
  select: (state: object) => { action: string; node?: string }
}

const rows = [
  { name: 'n1', host: 'h1', online: true },
  { name: 'n2', host: 'h2', online: true },
] as unknown as Row[]

/** A shard line no other check stands in. */
const line = joinShardLine(memoryBoard(), {}, () => {})

function fakeLib(state: { gateDemand: unknown; leases: { node: string; jobKind: string }[] }) {
  const txs: Tx[] = []
  let leases = 0
  const lib = {
    SHARD_GATE_MIN_HEADROOM: 0.25,
    JOB_PROFILES: { 'pre-enqueue-check': { cores: 8, ramGb: 20, containers: 0 } },
    probePool: async () => ({ nodes: rows }),
    roleAdmittedNodes: (nodes: Row[]) => nodes,
    // The headroom pass refuses every node (busy pool): only floor picks can place.
    pickWithLeases: () => ({ decision: { action: 'wait', reason: 'headroom' }, lease: null }),
    openCriticalWait: () => () => {},
    shardFloorStragglerCheck: (n: { name: string }) => ({
      node: n.name,
      containers: null,
      cpuPsi: null,
      verdict: 'clean',
    }),
    shardForeignLoadCheck: (n: { name: string }) => ({
      node: n.name,
      foreignCores: null,
      withShardPerCore: null,
      verdict: 'unknown',
    }),
    withContainerReservations: (nodes: Row[]) => nodes,
    selectCheckFloorNode: (nodes: { name: string; host: string }[]) =>
      nodes.length
        ? {
            action: 'place',
            node: nodes[0].name,
            host: nodes[0].host,
            effectiveFreeRatio: 0.1,
            headroom: { usableCores: 16 },
          }
        : { action: 'wait', reason: 'no floor node' },
    leaseTtlMs: () => 60_000,
    parsePickDecision: (text: string) => JSON.parse(text),
    transactPlacement: (tx: Tx) => {
      txs.push(tx)
      const decision = tx.select({ ...state, inflightByNode: {}, lastPlacedAt: {} })
      return decision.action === 'place'
        ? { decision, lease: { id: `L${++leases}` } }
        : { decision, lease: null }
    },
  } as unknown as Lib
  return { lib, txs }
}

test('floor picks never emit merge-gate demand and avoid merge-gate lease holders', async () => {
  const { lib, txs } = fakeLib({
    gateDemand: null,
    leases: [{ node: 'n1', jobKind: 'merge-gate' }],
  })
  const placed = await placePreEnqueuePeers(
    lib,
    rows,
    [],
    1,
    line,
    () => undefined,
    newJobWait('pre-enqueue-check', false),
  )
  assert.deepEqual(
    placed.picks.map(p => [p.node, p.leaseId]),
    [['n2', 'L1']],
  )
  assert.ok(txs.length > 0)
  for (const tx of txs) {
    assert.equal(tx.jobKind, 'pre-enqueue-check')
    assert.equal(tx.trackGateDemand, false)
  }
  assert.equal(placed.unplaced, 1, 'the unpicked peer is a late-join slot')
})

test('a fresh merge-gate demand makes the floor pick wait: no lease, every peer left to late join', async () => {
  const { lib, txs } = fakeLib({ gateDemand: { at: 1 }, leases: [] })
  const lines: string[] = []
  const placed = await placePreEnqueuePeers(
    lib,
    rows,
    [],
    2,
    line,
    l => lines.push(l),
    newJobWait('pre-enqueue-check', false),
  )
  assert.deepEqual(placed.picks, [])
  assert.equal(placed.unplaced, 2)
  assert.equal(txs.length, 1)
  assert.equal(txs[0].trackGateDemand, false)
  assert.match(lines.join('\n'), /floor pick: none/)
})

test('a late joiner attaches and steals tail batches from a slow shard; the cover stays exact', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pe-stream-'))
  try {
    const tests = ['t/a', 't/b', 't/c', 't/d', 't/e', 't/f']
    const inbox = new Map<string, (files: readonly string[] | null) => void>()
    const delivered = new Map<string, readonly string[] | null>()
    const deliver: DeliverBatch = async (s, _inbox, n, files) => {
      const key = `${s.token}/${n}`
      const waiting = inbox.get(key)
      if (waiting) waiting(files)
      else delivered.set(key, files)
      return true
    }
    const next = (token: string, n: number) =>
      new Promise<readonly string[] | null>(resolveP => {
        const key = `${token}/${n}`
        if (delivered.has(key)) resolveP(delivered.get(key) ?? null)
        else inbox.set(key, resolveP)
      })
    /** A shard runs its head for `headMs`, then pulls batches (WANT / DONE in its log) until END. */
    const launch = (s: StreamShard, headMs: number) => {
      const done = (async () => {
        await delay(headMs)
        for (let n = 1; ; n++) {
          const box = `/wt/.kovo/gate-batches/${s.token}`
          appendFileSync(s.logPath, `[gate-batch] WANT ${s.token} ${n} ${box}\n`)
          const files = await next(s.token, n)
          if (files === null) return 0
          await delay(5)
          appendFileSync(s.logPath, `[gate-batch] DONE ${s.token} ${n}\n`)
        }
      })()
      return { done, cancel: () => undefined }
    }
    const probes: string[][] = []
    let stoppedWaiting = 0
    const lines: string[] = []
    const shard1: StreamShard = {
      node: { node: 'n0', host: 'h0' },
      leaseId: null,
      head: [tests[0]],
      token: streamToken('g1', 1),
      logPath: join(dir, 'shard-1.log'),
      checks: true,
    }
    const out = await runStreamedShards({
      gate: 'g1',
      shards: [shard1],
      batches: tests.slice(1).map(t => [t]),
      late: {
        slots: 1,
        pollMs: 5,
        probe: async held => {
          probes.push([...held])
          return { node: { node: 'n1', host: 'h1' }, leaseId: 'L9' }
        },
        release: () => assert.fail('the joiner was attached, never released'),
        done: () => void (stoppedWaiting += 1),
      },
      primary: null,
      dir,
      signal: new AbortController().signal,
      deliver,
      launch: s => launch(s, s.checks ? 250 : 5),
      refused: () => false,
      secondRun: () => null,
      verdict: (_s, status, attests) => {
        assert.equal(status, 0)
        return conclusive({
          ok: true,
          tsc: 'skipped:shard',
          ran: [...attests],
          elapsedMs: 1,
          selected: attests.length,
          deferredBuild: 0,
          selection: 'stream',
        })
      },
      say: l => lines.push(l),
    })
    assert.equal(out.joined, 1)
    assert.equal(stoppedWaiting, 1, 'the check leaves the shard line once no probe will run')
    assert.deepEqual(probes[0], ['n0'], 'the probe excludes the held nodes')
    assert.match(lines.join('\n'), /PRE_ENQUEUE_LATE_JOIN shard=2@n1/)
    assert.deepEqual(out.pending, [])
    const ran = out.settled.map(s =>
      s.result.kind === 'conclusive' && s.result.value.ok ? (s.result.value.ran ?? []) : [],
    )
    assert.deepEqual(ran.flat().sort(), tests, 'heads + finished batches cover the selection once')
    assert.ok(ran[1].length > ran[0].length, `the joiner stole the tail: ${JSON.stringify(ran)}`)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
