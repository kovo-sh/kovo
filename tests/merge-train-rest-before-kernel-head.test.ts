/**
 * REST-BEFORE-KERNEL-HEAD: inside one priority class a rest-lane (non-kernel) batch heads and the kernel-lane batch is
 * the speculative candidate stacked on that rest head, so the fast, likely-green rest work is never claimed behind
 * (and discarded with) a slow, likely-red kernel head. Higher priority classes keep their precedence, and a ready
 * kernel ticket waits behind one rest head (the candidate slot), oldest first inside its class.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import {
  composeClaim,
  HEAD_CLAIM,
  selectPriorityBatch,
  type ClaimRole,
} from '../scripts/lib/merge-train-priority.mts'
import {
  runSpeculativeBatches,
  type BatchSummary,
  type Gate,
  type QueueClaim,
  type SpeculativeIo,
} from '../scripts/lib/merge-train-speculative.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const QUEUE = resolve(
  dirname(fileURLToPath(import.meta.url)),
  '..',
  'scripts',
  'lib',
  'merge-train-queue.mjs',
)
// The untyped queue module (its .d.mts declares the public surface only).
const q = {
  ...(await import(pathToFileURL(QUEUE).href)),
  ...(await import(new URL('../scripts/lib/merge-train-queue-store.mts', import.meta.url).href)),
  ...(await import(new URL('../scripts/lib/merge-train-settlement.mts', import.meta.url).href)),
}
const MIN = 60_000
const NOW = Date.parse('2026-12-22T07:40:00Z')
const at = (minAgo: number) => new Date(NOW - minAgo * MIN).toISOString()
const NO_BOOST = { boostMs: 0, nowMs: NOW }
const sha = (i: number) => i.toString(16).padStart(40, 'b')

interface T {
  readonly branch: string
  readonly sha: string
  readonly priority: string
  readonly enqueuedAt: string
  readonly nonKernel: boolean
}
const ticket = (
  branch: string,
  i: number,
  priority: string,
  minAgo: number,
  nonKernel: boolean,
): T => ({
  branch,
  sha: sha(i),
  priority,
  enqueuedAt: at(minAgo),
  nonKernel,
})
const ON_REST: ClaimRole = { kind: 'stacked', on: 'rest' }
const ON_KERNEL: ClaimRole = { kind: 'stacked', on: 'kernel' }
const compose = (ready: readonly T[], role: ClaimRole, nonKernel = 0, boost = NO_BOOST) => {
  const sel = selectPriorityBatch(ready, null, Infinity, boost, null)
  const c = composeClaim(sel, { nonKernel, full: 0 }, role)
  return { lane: c.lane, branches: c.tickets.map(e => e.branch) }
}

test('equal priority: a rest batch heads, the kernel batch is the candidate stacked on the rest head', () => {
  // The kernel ticket is the oldest: age breaks ties only inside a pass-rate lane.
  const ready = [
    ticket('k1', 1, 'normal', 90, false),
    ticket('r1', 2, 'normal', 60, true),
    ticket('r2', 3, 'normal', 50, true),
    ticket('k2', 4, 'normal', 40, false),
  ]
  assert.deepEqual(compose(ready, HEAD_CLAIM), { lane: 'rest', branches: ['r1', 'r2'] })
  assert.deepEqual(compose(ready, ON_REST), { lane: 'kernel', branches: ['k1', 'k2'] })
  // Behind a kernel head the fast lane is unchanged: rest leads.
  assert.deepEqual(compose(ready, ON_KERNEL), { lane: 'rest', branches: ['r1', 'r2'] })
  // The existing claim-count starvation bound still turns a head claim to the kernel class.
  assert.deepEqual(compose(ready, HEAD_CLAIM, 2), { lane: 'kernel', branches: ['k1', 'k2'] })
})

test('priority classes keep their precedence over the rest-before-kernel tie-break', () => {
  const highKernel = [ticket('r1', 1, 'normal', 90, true), ticket('k-high', 2, 'high', 10, false)]
  assert.deepEqual(compose(highKernel, HEAD_CLAIM), { lane: 'kernel', branches: ['k-high'] })
  // A normal kernel ticket never jumps a higher rest class by being the candidate on a rest head.
  const highRest = [ticket('k1', 1, 'normal', 90, false), ticket('r-high', 2, 'high', 10, true)]
  assert.deepEqual(compose(highRest, ON_REST), { lane: 'rest', branches: ['r-high'] })
  // A critical claim ignores the role.
  const p0 = [ticket('r1', 1, 'normal', 90, true), ticket('c1', 2, 'critical', 5, false)]
  assert.deepEqual(compose(p0, ON_REST).branches[0], 'c1')
  assert.equal(compose(p0, ON_REST).lane, 'critical')
  // An age-boosted kernel ticket climbs into a higher class and heads.
  const aged = [ticket('k-old', 1, 'normal', 50, false), ticket('r1', 2, 'normal', 0, true)]
  const boost = { boostMs: 20 * MIN, nowMs: NOW }
  assert.deepEqual(compose(aged, HEAD_CLAIM, 0, boost), { lane: 'kernel', branches: ['k-old'] })
})

function queueFile(t: TestContext, entries: readonly T[]) {
  const dir = seedThisHostTrainRecord(mkdtempSync(join(tmpdir(), 'kovo-rest-before-kernel-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'merge-train-queue.json')
  const rows = entries.map(e => ({
    ...e,
    state: 'queued',
    attempts: 0,
    infraFaults: 0,
    updatedAt: e.enqueuedAt,
  }))
  writeFileSync(
    file,
    JSON.stringify({ schema: q.readQueue(join(dir, 'absent.json')).schema, entries: rows }),
  )
  return {
    dir,
    file,
    env: {
      ...process.env,
      KOVO_STATE_DIR: dir,
      KOVO_GATE_STATE_DIR: dir,
      KOVO_PRIORITY_AGE_BOOST_SEC: '0',
    },
  }
}

test('the real queue + pipeline: a kernel ticket stacks on the first rest head, never behind a second one', async t => {
  const { dir, file, env } = queueFile(t, [
    ticket('agents/k1', 1, 'normal', 100, false),
    ticket('agents/r1', 2, 'normal', 90, true),
    ticket('agents/r2', 3, 'normal', 80, true),
    ticket('agents/r3', 4, 'normal', 70, true),
    ticket('agents/r4', 5, 'normal', 60, true),
  ])
  const heads: string[][] = []
  const specGates: string[][] = []
  const claimLines: string[] = []
  let main = 'm0'
  const io: SpeculativeIo = {
    runMergeBatch: async (opts, deps) => {
      const branches = opts.branches as string[]
      heads.push(branches)
      const inner: Gate = async () => ({ ok: true })
      const gate = (deps.wrapGate as (g: Gate) => Gate)(inner)
      const base = main
      const tipSha = `tip-${branches.join('+')}`
      const r = gate({
        baseSha: base,
        tipSha,
        label: 'head',
        hint: 'any',
        branches,
        priorityLane: 'landing',
        shardRequest: DEFAULT_SHARD_REQUEST,
      })
      // The head settles once its candidate was claimed (or nothing is left to claim).
      while (specGates.length < heads.length && q.claimableCount(file) > 0) await delay(1)
      assert.equal((await r).ok, true)
      main = tipSha
      return {
        base: 'main',
        baseSha: base,
        gateCalls: 1,
        landings: 1,
        elapsedMs: 0,
        results: branches.map(branch => ({ branch, status: 'MERGED' })),
        merged: branches,
        failed: [],
      } satisfies BatchSummary
    },
    gate: async req => {
      specGates.push([...req.branches])
      return { ok: true }
    },
    selectMember: async () => ({ kind: 'unavailable', reason: 'loopback rig' }),
    buildTip: (_repo, onSha, branches) => ({
      tip: `${onSha}+${branches.map(b => b.name).join('+')}`,
      included: branches,
    }),
    revParse: () => main,
    treeOf: (_repo, s) => `tree:${s}`,
    queue: {
      dequeueReadyBatch: o => {
        const write = process.stderr.write.bind(process.stderr)
        process.stderr.write = ((chunk: string | Uint8Array) => {
          if (String(chunk).includes(' claimed ')) claimLines.push(String(chunk))
          return true
        }) as typeof process.stderr.write
        try {
          return q.dequeueReadyBatch({ ...o, file, env, soloSlots: 4 }) as QueueClaim[]
        } finally {
          process.stderr.write = write
        }
      },
      claimableTickets: () => q.claimableTickets(file),
      fitsNextBatch: o => q.fitsNextBatch({ ...o, file, env, soloSlots: 4 }),
      criticalClaimable: (_f, scope) => q.criticalClaimable(file, scope),
      batchPassRate: () => ({ p: 0.9, samples: 10 }),
      releaseClaims: claims => q.releaseClaims(claims, { file }),
      applyBatchResults: (claims, results, o) =>
        q.applyBatchResults(claims, results, { ...o, file }),
    },
    redLockPath: join(dir, 'main-red.lock'),
    codeFreshness: { check: () => ({ stale: false }) },
    recordCriticalLane: () => {},
    pollMs: 1,
    sleep: ms => delay(ms),
    log: () => {},
  }
  await runSpeculativeBatches({ repo: dir, base: 'main' }, {}, { file, max: 2 }, io)
  // Head r1+r2 (rest); k1 stacks on it and heads next; r3+r4 stacks on the kernel head (no rest left to head).
  assert.deepEqual(heads, [['agents/r1', 'agents/r2'], ['agents/k1'], ['agents/r3', 'agents/r4']])
  assert.deepEqual(specGates, [['agents/k1'], ['agents/r3', 'agents/r4']])
  assert.match(claimLines[1] ?? '', /claimed agents\/k1@.* stacked_on=rest/)
  assert.doesNotMatch(claimLines[0] ?? '', /stacked_on=/)
})
