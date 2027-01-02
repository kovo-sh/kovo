/**
 * SLO-E2L-1223-11 a + b: a ticket whose pre-enqueue check reached no verdict (`unverified`) no longer serializes the
 * train.
 *   (b) It still gates alone when it leads, but it holds no other claim: a verified batch claims as the speculative
 *       candidate stacked on it (merge-train-speculative.mts), and a red unverified head discards that candidate
 *       (released unpenalized) as any red head does. An emergency unverified ticket still claims alone at once.
 *   (a) Its re-check starts as soon as the queue holds it, before it leads and with no landing in between: the
 *       standing consumer's `onQueue` runs the REAL `merge-train-queued-recheck.mts --only unverified` child, once per
 *       head (a head that stays unverified never re-triggers it).
 * Waiting tickets one next batch takes whole (merge-train-speculative.mts `fits_next_batch`) gate once the head's gate
 * passed, not beside it.
 * Hermetic: temp queue dir, the real queue lib, a real git repo for the child; no pool, no network.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { bootIdentity } from '../scripts/lib/boot-safe-lock.mts'
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import type { BatchBand } from '../scripts/lib/merge-train-batch-size.mts'
import {
  runSpeculativeBatches,
  type BatchSummary,
  type Gate,
  type QueueClaim,
  type SpeculativeIo,
} from '../scripts/lib/merge-train-speculative.mts'
import { createPostLandingRecheck } from '../scripts/lib/merge-train-standing-consumer.mts'
import { recheckUnverifiedTickets } from '../scripts/lib/merge-train-unverified-recheck.mts'
import { deferredResult } from '../scripts/lib/pre-enqueue-deferral.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const GREEN_MAIN = async () => ({ kind: 'green', main: 'f'.repeat(40) }) as const

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
// The untyped queue module (its .d.mts declares the public surface only).
const q = {
  ...(await import(
    pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue-store.mts')).href
  )),
  ...(await import(pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')).href)),
  ...(await import(pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-settlement.mts')).href)),
}

const NOW = Date.parse('2026-12-23T14:00:00Z')
const sha = (i: number) => i.toString(16).padStart(40, 'c')
const UNVERIFIED = { kind: 'unverified', diagnostic: 'setup pre-enqueue unplaced: no free host' }
const VERIFIED = { kind: 'verified' }
const EMERGENCY = { kind: 'critical', via: { kind: 'main_red' } }

interface Row {
  readonly branch: string
  readonly preEnqueue: object
  readonly priority?: string
  readonly laneAdmission?: object
  readonly nonKernel?: boolean
  readonly state?: string
  readonly claimedBy?: number
}
type Entry = Row & { sha: string; state: string; attempts: number }

/** A temp queue dir holding `rows` (enqueue order = row order), queued unless a row says otherwise. */
function queueOf(t: TestContext, rows: readonly Row[], sizes: { batchBand?: BatchBand } = {}) {
  const dir = seedThisHostTrainRecord(mkdtempSync(join(tmpdir(), 'kovo-unverified-head-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'merge-train-queue.json')
  const entries = rows.map((r, i) => {
    const enqueuedAt = new Date(NOW - (rows.length - i) * 60_000).toISOString()
    const claim =
      r.state === 'in_flight'
        ? { claimOwner: bootIdentity(r.claimedBy!), claimedAt: enqueuedAt }
        : {}
    return {
      priority: 'normal',
      nonKernel: true,
      state: 'queued',
      ...r,
      ...claim,
      sha: sha(i + 1),
      attempts: r.state === 'in_flight' ? 1 : 0,
      infraFaults: 0,
      enqueuedAt,
      updatedAt: enqueuedAt,
    }
  })
  writeFileSync(
    file,
    JSON.stringify({ schema: q.readQueue(join(dir, 'absent.json')).schema, ...sizes, entries }),
  )
  const env = { ...process.env, KOVO_STATE_DIR: dir, KOVO_GATE_STATE_DIR: dir }
  return { dir, file, env }
}

const entriesOf = (file: string): Entry[] => q.readQueue(file).entries
const entry = (file: string, branch: string) => entriesOf(file).find(e => e.branch === branch)!

/** What a head pass waits on: `gating` runs inside its gate, `landing` between its verdict and its settle. */
interface HeadPhases {
  readonly gating: (s: PipelineState) => Promise<void>
  readonly landing: (s: PipelineState) => Promise<void>
}
interface PipelineState {
  readonly file: string
  readonly specGates: readonly string[][]
  readonly logs: readonly string[]
}
/** The head gate is in flight until a candidate stacked on it (or nothing is left to claim). */
const UNTIL_STACKED: HeadPhases = {
  gating: async s => {
    while (s.specGates.length === 0 && q.claimableCount(s.file) > 0) await delay(1)
  },
  landing: async () => {},
}
/** The train's current batch size in these rigs. */
const SIZE = 3
/** One more than a batch takes: the first three gate beside the running head. */
const WAITING = ['agents/v1', 'agents/v2', 'agents/v3', 'agents/v4']

/** The real queue + speculative pipeline: an unverified head (it gates alone), then the `waiting` verified tickets. */
async function pipeline(
  t: TestContext,
  headOk: boolean,
  waiting: readonly string[] = WAITING,
  phases: HeadPhases = UNTIL_STACKED,
  facts: Readonly<Record<string, object>> = {},
) {
  const { dir, file, env } = queueOf(
    t,
    [
      { branch: 'agents/u', preEnqueue: UNVERIFIED },
      ...waiting.map(branch => ({ branch, preEnqueue: VERIFIED, ...facts[branch] })),
    ],
    { batchBand: { min: SIZE, max: SIZE } },
  )
  const heads: string[][] = []
  const specGates: string[][] = []
  const queueLines: string[] = []
  const logs: string[] = []
  let main = 'm0'
  const io: SpeculativeIo = {
    runMergeBatch: async (opts, deps) => {
      const branches = opts.branches as string[]
      heads.push(branches)
      const first = heads.length === 1
      const inner: Gate = async () => {
        if (first) await phases.gating({ file, specGates, logs })
        return { ok: !first || headOk }
      }
      const gate = (deps.wrapGate as (g: Gate) => Gate)(inner)
      const base = main
      const tipSha = `tip-${branches.join('+')}`
      const r = await gate({
        baseSha: base,
        tipSha,
        label: 'head',
        hint: 'any',
        branches,
        priorityLane: 'landing',
        shardRequest: DEFAULT_SHARD_REQUEST,
      })
      if (first && r.ok) await phases.landing({ file, specGates, logs })
      if (r.ok) main = r.gatedTip ?? tipSha
      const status = r.ok ? 'MERGED' : 'GATE_FAILED'
      return {
        base: 'main',
        baseSha: base,
        gateCalls: 1,
        landings: r.ok ? 1 : 0,
        elapsedMs: 0,
        results: branches.map(branch => ({ branch, status })),
        merged: r.ok ? branches : [],
        failed: r.ok ? [] : branches,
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
          queueLines.push(String(chunk))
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
    log: line => void logs.push(line),
  }
  await runSpeculativeBatches({ repo: dir, base: 'main' }, {}, { file }, io)
  return { file, heads, specGates, queueLines, logs }
}

test('(1) an unverified lead claims solo and a verified batch claims stacked on it', async t => {
  const r = await pipeline(t, true)
  assert.deepEqual(r.heads[0], ['agents/u'], 'the unverified lead gates alone')
  assert.deepEqual(r.specGates[0], ['agents/v1', 'agents/v2', 'agents/v3'])
  assert.ok(
    r.logs.some(l => /^SPECULATIVE gate=2 on=tip-agents\/u tip=/.test(l)),
    r.logs.join('\n'),
  )
  assert.ok(r.queueLines.some(l => /claimed agents\/v1@/.test(l)))
  assert.ok(!r.queueLines.some(l => l.includes('unverified_in_flight')), 'no whole-train hold')
  assert.deepEqual(r.heads, [['agents/u'], ['agents/v1', 'agents/v2', 'agents/v3'], ['agents/v4']])
  for (const b of ['agents/u', ...WAITING]) assert.equal(entry(r.file, b).state, 'landed', b)
})

test('kernel and full-suite branches stack in one group with the others, oldest first', async t => {
  const r = await pipeline(t, true, WAITING, UNTIL_STACKED, {
    'agents/v2': { nonKernel: false, gateLane: 'full' },
    'agents/v3': { gateLane: 'scoped' },
  })
  assert.deepEqual(r.specGates[0], ['agents/v1', 'agents/v2', 'agents/v3'])
  for (const b of ['agents/u', ...WAITING]) assert.equal(entry(r.file, b).state, 'landed', b)
})

test('(2) a red unverified head discards its stacked candidate, whose tickets requeue unpenalized', async t => {
  const r = await pipeline(t, false)
  assert.deepEqual(r.specGates[0], ['agents/v1', 'agents/v2', 'agents/v3'])
  assert.ok(
    r.logs.some(l =>
      /^SPECULATIVE_DISCARD reason=head_not_landed gate=2 .*branches=agents\/v1,agents\/v2,agents\/v3$/.test(
        l,
      ),
    ),
    r.logs.join('\n'),
  )
  assert.notEqual(entry(r.file, 'agents/u').state, 'landed')
  // Released without charging an attempt: a later claim (the next head) is their first try.
  for (const b of ['agents/v1', 'agents/v2', 'agents/v3']) {
    const e = entry(r.file, b)
    assert.equal(
      e.attempts,
      e.state === 'queued' ? 0 : 1,
      `${b}: ${e.state} attempts=${e.attempts}`,
    )
  }
})

const DEFERRED = 'SPECULATIVE_DEFER reason=fits_next_batch gate=2 on=tip-agents/u'
const until = async (ready: () => boolean) => {
  while (!ready()) await delay(1)
}
/** A ticket that arrives while the head gates. */
const arrive = (file: string, row: Row) => {
  const at = new Date(NOW).toISOString()
  const rest = { state: 'queued', attempts: 0, infraFaults: 0, enqueuedAt: at, updatedAt: at }
  const ticket = { priority: 'normal', nonKernel: true, ...row, sha: sha(9), ...rest }
  q.withQueue(file, (doc: { entries: object[] }) => void doc.entries.push(ticket))
}

for (const waiting of [WAITING.slice(0, 1), WAITING.slice(0, SIZE)])
  test(`${waiting.length} waiting of a batch of ${SIZE}: they gate once the head gate passed, never beside it`, async t => {
    let beside = -1
    const r = await pipeline(t, true, waiting, {
      gating: async s => {
        await until(() => s.logs.includes(DEFERRED))
        await delay(20)
        beside = s.specGates.length
      },
      landing: s => until(() => s.specGates.length > 0), // the head still lands while the candidate starts on its tip
    })
    assert.equal(beside, 0)
    assert.deepEqual(r.specGates, [waiting], 'all of them in one candidate')
    assert.equal(r.logs.filter(l => l === DEFERRED).length, 1, 'logged once')
    assert.deepEqual(r.heads, [['agents/u'], waiting])
    for (const b of ['agents/u', ...waiting]) assert.equal(entry(r.file, b).state, 'landed', b)
  })

const LATE = { branch: 'agents/late', preEnqueue: VERIFIED }

test('one more than the batch takes ends the wait: a batch gates beside the running head', async t => {
  const waiting = WAITING.slice(0, SIZE)
  const r = await pipeline(t, true, waiting, {
    gating: async s => {
      await until(() => s.logs.includes(DEFERRED))
      arrive(s.file, LATE)
      await until(() => s.specGates.length > 0)
    },
    landing: async () => {},
  })
  assert.deepEqual(r.specGates[0], waiting)
  for (const b of [...waiting, LATE.branch]) assert.equal(entry(r.file, b).state, 'landed', b)
})

test('a kernel branch that still fits the next batch waits with the others and gates in it', async t => {
  const waiting = WAITING.slice(0, SIZE - 1)
  const r = await pipeline(t, true, waiting, {
    gating: async s => {
      await until(() => s.logs.includes(DEFERRED))
      arrive(s.file, { ...LATE, nonKernel: false })
      await delay(20)
      assert.deepEqual(s.specGates, [])
    },
    landing: s => until(() => s.specGates.length > 0),
  })
  assert.deepEqual(r.specGates, [[...waiting, LATE.branch]])
})

test('a lone critical branch never waits: it gates beside the running head', async t => {
  const r = await pipeline(t, true, [], {
    gating: async s => {
      arrive(s.file, { ...LATE, priority: 'critical' })
      await until(() => s.specGates.length > 0)
    },
    landing: async () => {},
  })
  assert.deepEqual(r.specGates, [['agents/late']])
  assert.ok(!r.logs.includes(DEFERRED), r.logs.join('\n'))
})

test('a head gate that fails while one branch waits wastes no candidate gate', async t => {
  const r = await pipeline(t, false, ['agents/v1'], {
    gating: s => until(() => s.logs.includes(DEFERRED)),
    landing: async () => {},
  })
  assert.deepEqual(r.specGates, [])
  assert.deepEqual(
    r.heads,
    [['agents/u'], ['agents/v1']],
    'the waiting branch gates as the next head',
  )
})

/** A real repo (main only) + the queue in the consumer's state dir, for the real recheck child. */
function recheckRig(t: TestContext, rows: readonly Row[]) {
  const rig = queueOf(t, rows)
  const repo = join(rig.dir, 'repo')
  mkdirSync(repo)
  const keys = ['KOVO_STATE_DIR', 'KOVO_GATE_STATE_DIR', 'KOVO_TMPDIR', 'KOVO_POOL_LEASES_PATH']
  const saved = Object.fromEntries(keys.map(k => [k, process.env[k]]))
  process.env.KOVO_STATE_DIR = rig.dir
  process.env.KOVO_GATE_STATE_DIR = rig.dir
  process.env.KOVO_TMPDIR = join(rig.dir, 'tmp')
  process.env.KOVO_POOL_LEASES_PATH = join(rig.dir, 'pool-leases.json')
  t.after(() => {
    for (const [k, v] of Object.entries(saved))
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
  })
  const env = {
    ...Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^GIT_/.test(k))),
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t',
  }
  for (const args of [
    ['init', '-q', '-b', 'main'],
    ['commit', '-q', '--allow-empty', '-m', 'base'],
  ]) {
    const g = spawnSync('git', args, { cwd: repo, env, encoding: 'utf8' })
    assert.equal(g.status, 0, g.stderr)
  }
  return { ...rig, repo }
}

test('(3) an unverified ticket queued behind others re-checks before it leads, with no landing', async t => {
  // Its head is no commit of the repo: the real check cannot run, so it stays unverified (no host, no network).
  const { file, repo } = recheckRig(t, [
    { branch: 'agents/v1', preEnqueue: VERIFIED },
    { branch: 'agents/v2', preEnqueue: VERIFIED },
    { branch: 'agents/u', preEnqueue: UNVERIFIED },
  ])
  const lines: string[] = []
  const summaries = () => lines.filter(l => l.startsWith('queued-recheck: '))
  const until = async (n: number) => {
    while (summaries().length < n) await delay(5)
  }
  const recheck = createPostLandingRecheck({ repo, base: 'main', file, log: l => lines.push(l) })
  recheck.onQueue(entriesOf(file)) // the queue gained the unverified ticket: no cycle, no landing
  await until(1)
  assert.match(summaries()[0]!, /only=unverified unverified_rechecked=1$/, lines.join('\n'))
  assert.ok(
    lines.some(l =>
      l.startsWith(`PRE_ENQUEUE_RECHECK start branch=agents/u sha=${sha(3).slice(0, 12)}`),
    ),
  )
  assert.ok(lines.some(l => l.startsWith('PRE_ENQUEUE_RECHECK still_unverified branch=agents/u ')))
  assert.ok(
    !lines.some(l => l.startsWith('QUEUED_RECHECK ')),
    'the unverified pass alone, no static recheck',
  )
  assert.equal((entry(file, 'agents/u').preEnqueue as { kind: string }).kind, 'unverified')
  assert.equal(entry(file, 'agents/u').state, 'queued', 'never claimed: only re-checked')
  // The same head again starts no pass; a NEW unverified head does (exactly one more).
  recheck.onQueue(entriesOf(file))
  q.withQueue(file, (s: { entries: Entry[] }) => {
    s.entries.push({ ...s.entries[2]!, branch: 'agents/u2', sha: sha(9) })
  })
  recheck.onQueue(entriesOf(file))
  await until(2)
  assert.equal(summaries().length, 2, lines.join('\n'))
  assert.match(summaries()[1]!, /only=unverified unverified_rechecked=2$/)
})

test('(4) an emergency unverified ticket still claims alone at once, never parked behind a re-check', async t => {
  const { file } = queueOf(t, [
    { branch: 'agents/gating', preEnqueue: UNVERIFIED, state: 'in_flight', claimedBy: process.pid },
    { branch: 'agents/v1', preEnqueue: VERIFIED },
    {
      branch: 'agents/fix',
      preEnqueue: UNVERIFIED,
      priority: 'critical',
      laneAdmission: EMERGENCY,
    },
  ])
  const checked: string[] = []
  await recheckUnverifiedTickets({
    file,
    mainHealth: GREEN_MAIN,
    mainSha: 'f'.repeat(40),
    say: () => {},
    check: h => {
      checked.push(h.branch)
      return deferredResult('setup', 'no host', 0)
    },
    flake: () => ({ kind: 'still-failing', files: [], detail: '' }),
  })
  assert.deepEqual(checked, [], 'the emergency ticket is not re-checked first')
  assert.equal(q.criticalClaimable(file, 'emergency'), true)
  const claimed = q.dequeueReadyBatch({ file, soloSlots: 16, criticalOnly: 'emergency', max: 1 })
  assert.deepEqual(
    claimed.map((e: Entry) => e.branch),
    ['agents/fix'],
  )
  // The verified ticket behind it still claims beside the in-flight unverified gate.
  assert.deepEqual(
    q.dequeueReadyBatch({ file, soloSlots: 16 }).map((e: Entry) => e.branch),
    ['agents/v1'],
  )
})
