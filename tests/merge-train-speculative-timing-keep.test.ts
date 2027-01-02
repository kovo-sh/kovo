/**
 * SPECULATIVE_KEEP (merge-train-speculative.mts): a head that fails its gate on timing evidence alone (a shard
 * CPU-budget overrun, merge-train-head-refusal.mts `timingOnlyGateLog`) is re-gated at once on the same main, and the
 * PASSED candidate stacked on it keeps its claims (no `released` requeue) until the re-gated head lands:
 *   - lands the same tip: the kept verdict is reused (`SPECULATIVE_REUSE`), the candidate never gates again;
 *   - a non-timing (assertion) failure: the candidate is discarded and released as before (`head_not_landed`);
 *   - the re-gate lands a different tip: the kept candidate is discarded (`base_mismatch`) and released;
 *   - an operator `--fast-lane` waits: no re-gate, the cycle ends with both tickets queued (pmr-d362f55edecd).
 * A candidate nothing can use any more, whatever dropped it, is cancelled with its gate still running (a real process
 * here): the next claim, or the end of the cycle, waits for that process to go, not for the gate to finish.
 * Hermetic: temp queue dir, the real queue lib, gate logs on disk; no git, pool or network.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { gateOutcome, runLogged } from '../scripts/lib/merge-batch-gate-exit.mts'
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import { createCycleLanding, withCycleLanding } from '../scripts/lib/merge-batch-ticket-landing.mts'
import { clearFastLaneWait, writeFastLaneWait } from '../scripts/lib/merge-train-fast-lane-wait.mts'
import { TRAIN_CHILD_KILL_AFTER_MS } from '../scripts/lib/merge-train-kernel-review-child.mts'
import {
  runSpeculativeBatches,
  type BatchSummary,
  type Gate,
  type QueueClaim,
  type SpeculativeIo,
} from '../scripts/lib/merge-train-speculative.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
// The untyped queue module (its .d.mts declares the public surface only).
const q = {
  ...(await import(
    pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue-store.mts')).href
  )),
  ...(await import(pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')).href)),
  ...(await import(pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-settlement.mts')).href)),
}

const NOW = Date.parse('2026-12-25T01:36:00Z')
const sha = (i: number) => i.toString(16).padStart(40, 'd')
const HEAD = 'agents/head'
const CAND = 'agents/cand'
const QUIRK = 'tests/quirk-matrix-shard-authz.test.ts'
/** The 2026-12-25 head failure: a shard CPU-budget overrun, nothing else. */
const TIMING_LOG =
  `  FAIL ${QUIRK} (1 unlisted / 6 cases, 17938ms) — quirk matrix shard authz part 1/2 > finishes inside its ` +
  'CPU budget — cpu 17152ms > 16187ms budget (wall 18100ms, not asserted)\n'
const ASSERT_LOG = [
  '  FAIL tests/some-other-suite.test.ts (1 unlisted / 4 cases, 210ms) — returns the row — Expected values equal',
  '      AssertionError [ERR_ASSERTION]: Expected values to be strictly equal:',
  '',
].join('\n')

type Entry = {
  branch: string
  state: string
  infraFaults?: number
  requeues?: { cause: { kind: string } }[]
}

interface Scenario {
  readonly headLog: string
  /** The re-gated head lands a different commit than the one its candidate stacked on. */
  readonly regateMovesTip: boolean
  /** When an operator fast lane starts waiting: never, or while the candidate gates before / after the head settled. */
  readonly fastLane: 'none' | 'before_head_settles' | 'after_head_settles'
  /** Merge-train code is replaced on main once the candidate gated. */
  readonly codeReplaced?: true
  /** The head lands; a landing check failed on the candidate's own tip, which ended its gate. */
  readonly candidateRefused?: true
  /** The candidate's gate is a process that never ends by itself; what the first head pass does to it. */
  readonly hangs?: Drop
  /** The head's tip is refused while the candidate is still being composed on it: its gate ends at once. */
  readonly refusedWhileComposing?: true
}
type Drop =
  | 'head_not_landed'
  /** A landing check fails on the head's tip after its gate passed. */
  | 'head_refused'
  | 'base_mismatch'
  | 'main_red_lock'
  | 'head_pass_error'
  /** The candidate becomes the head, whose own pass then composes another tree. */
  | 'dropUnused'
  /** The candidate is a red-main fix, stacked on the head by the critical lane: the head goes red. */
  | 'critical_lane'

async function pipeline(t: TestContext, sc: Scenario) {
  const dir = seedThisHostTrainRecord(mkdtempSync(join(tmpdir(), 'kovo-spec-timing-keep-')))
  t.after(() => {
    clearFastLaneWait(dir)
    rmSync(dir, { recursive: true, force: true })
  })
  const file = join(dir, 'merge-train-queue.json')
  const logPath = join(dir, 'head-gate.log')
  writeFileSync(logPath, sc.headLog)
  const entries = [HEAD, CAND].map((branch, i) => {
    const enqueuedAt = new Date(NOW - (2 - i) * 60_000).toISOString()
    return {
      branch,
      sha: sha(i + 1),
      priority: 'normal',
      nonKernel: true,
      preEnqueue: { kind: 'verified' },
      state: 'queued',
      attempts: 0,
      infraFaults: 0,
      enqueuedAt,
      updatedAt: enqueuedAt,
    }
  })
  const { schema } = q.readQueue(join(dir, 'absent.json'))
  const late = sc.hangs === 'critical_lane' ? entries.splice(1) : [] // it comes while the head gates
  writeFileSync(file, JSON.stringify({ schema, entries }))
  const env = { ...process.env, KOVO_STATE_DIR: dir, KOVO_GATE_STATE_DIR: dir }
  const heads: string[][] = []
  const innerGates: string[][] = []
  const specGates: string[][] = []
  const dropped: AbortSignal[] = []
  const logs: string[] = []
  const seenAt: number[] = [] // when each log line came
  const pidFile = join(dir, 'candidate.pids')
  const candidatePids = () =>
    existsSync(pidFile) ? readFileSync(pidFile, 'utf8').trim().split(' ').filter(Boolean) : []
  const left = () => candidatePids().filter(pid => existsSync(`/proc/${pid}`))
  const entry = (b: string): Entry => q.readQueue(file).entries.find((e: Entry) => e.branch === b)
  /** Started, and written whole. */
  const candidateRuns = () => candidatePids().length === 2
  let main = 'm0'
  let headSettled = false
  let composing = false
  let tipRefused = false
  const io: SpeculativeIo = {
    runMergeBatch: async (opts, deps) => {
      const branches = opts.branches as string[]
      const pass = heads.push(branches)
      const first = pass === 1
      const inner: Gate = async () => {
        innerGates.push(branches)
        if (first && late.length)
          q.withQueue(file, (doc: { entries: object[] }) => {
            const via = { kind: 'main_red' }
            const fix = { priority: 'critical', laneAdmission: { kind: 'critical', via } }
            doc.entries.push(...late.map(e => ({ ...e, ...fix })))
          })
        if (!first && sc.hangs === 'critical_lane') assert.equal(dropped[0]!.aborted, true)
        // The head's first gate stays in flight until the candidate stacked on it gated (and passed).
        while (first && specGates.length === 0 && !composing) await delay(1)
        while (first && sc.hangs && !candidateRuns()) await delay(1)
        if (first && sc.hangs === 'main_red_lock') writeFileSync(join(dir, 'main-red.lock'), '{}')
        if (first && sc.hangs === 'head_pass_error') throw new Error('the head pass broke')
        const passes = ['base_mismatch', 'dropUnused', 'head_refused'].includes(sc.hangs ?? '')
        return first && !passes && !sc.candidateRefused ? { ok: false, logPath } : { ok: true }
      }
      const gate = (deps.wrapGate as (g: Gate) => Gate)(inner)
      const base = main
      const other = sc.hangs === 'dropUnused' && !first ? '+other' : ''
      const tipSha = `${base}+${branches.join('+')}${other}`
      const gated = await gate({
        baseSha: base,
        tipSha,
        label: 'head',
        hint: 'any',
        branches,
        priorityLane: 'landing',
        shardRequest: DEFAULT_SHARD_REQUEST,
      })
      const refused = first && sc.hangs === 'head_refused'
      if (refused) {
        ;(deps.tipRefused as (tip: string) => void)('another tip')
        assert.equal(dropped[0]!.aborted, false)
        ;(deps.tipRefused as (tip: string) => void)(tipSha)
        // The pass goes on (base re-run, split): the candidate does not wait for its end.
        while (entry(CAND).state !== 'queued' || left().length) await delay(1)
      }
      if (first && sc.refusedWhileComposing) {
        ;(deps.tipRefused as (tip: string) => void)(tipSha)
        tipRefused = true
        while (entry(CAND).state !== 'queued') await delay(1)
      }
      const r = refused ? { ok: false, logPath } : gated
      if (r.ok)
        main =
          (sc.regateMovesTip && pass === 2) || (sc.hangs === 'base_mismatch' && first)
            ? `${tipSha}+recomposed`
            : (r.gatedTip ?? tipSha)
      const claims = new Map(entries.map(e => [e.branch, e.sha]))
      // A timing-only failure names no verdict (GATE_UNAVAILABLE infra fault: re-queued free); an assertion fails.
      const rows = branches.map(branch =>
        r.ok
          ? { branch, status: 'MERGED', sha: main, outcome: 'pass' }
          : sc.headLog === TIMING_LOG
            ? {
                branch,
                status: 'GATE_UNAVAILABLE',
                sha: claims.get(branch),
                outcome: 'infra_fault',
                fault: 'no_verdict',
                logPath,
              }
            : {
                branch,
                status: 'GATE_FAILED',
                sha: claims.get(branch),
                outcome: 'violation',
                logPath,
              },
      )
      return {
        base: 'main',
        baseSha: main,
        gateCalls: 1,
        landings: r.ok ? 1 : 0,
        elapsedMs: 0,
        results: rows,
        merged: r.ok ? branches : [],
        failed: r.ok ? [] : branches,
      } satisfies BatchSummary
    },
    gate: async req => {
      dropped.push(req.dropped!)
      if (sc.fastLane === 'after_head_settles') {
        specGates.push([...req.branches])
        while (!headSettled) await delay(1)
        await delay(20) // the pipeline now awaits this verdict to decide on the timing re-gate
      }
      if (sc.fastLane !== 'none')
        writeFastLaneWait(dir, {
          since: new Date(NOW).toISOString(),
          branches: ['agents/fast'],
          holderPid: process.pid,
        })
      if (sc.fastLane !== 'after_head_settles') specGates.push([...req.branches])
      if (sc.candidateRefused) return { ok: false, unavailable: true, refused: true, logPath }
      if (sc.hangs) {
        const hang = `sleep 1000 & echo "$$ $!" >"$0"; wait`
        const at = { cwd: dir, env: {}, logPath: join(dir, 'spec.log'), dropped: req.dropped! }
        return gateOutcome(await runLogged('bash', ['-c', hang, pidFile], at), 'local')
      }
      return { ok: true }
    },
    selectMember: async () => ({ kind: 'unavailable', reason: 'loopback rig' }),
    buildTip: async (_repo, onSha, branches) => {
      composing = sc.refusedWhileComposing === true
      while (composing && !tipRefused) await delay(1)
      return { tip: `${onSha}+${branches.map(b => b.name).join('+')}`, included: branches }
    },
    revParse: () => main,
    treeOf: (_repo, s) => `tree:${s}`,
    queue: {
      dequeueReadyBatch: o =>
        q.dequeueReadyBatch({ ...o, file, env, soloSlots: 4, max: 1 }) as QueueClaim[],
      claimableTickets: () => q.claimableTickets(file),
      fitsNextBatch: () => false, // more waits than one batch takes: the candidate gates beside the running head
      criticalClaimable: (_f, scope) => q.criticalClaimable(file, scope),
      batchPassRate: () => ({ p: 0.9, samples: 10 }),
      releaseClaims: claims => q.releaseClaims(claims, { file }),
      applyBatchResults: (claims, results, o) => {
        const settled = q.applyBatchResults(claims, results, { ...o, file })
        headSettled = true
        return settled
      },
    },
    redLockPath: join(dir, 'main-red.lock'),
    codeFreshness: {
      check: () =>
        sc.codeReplaced && specGates.length > 0
          ? { stale: true, old: 'old', new: 'new' }
          : { stale: false },
    },
    recordCriticalLane: () => {},
    pollMs: 1,
    sleep: ms => delay(ms),
    log: line => {
      logs.push(line)
      seenAt.push(Date.now())
    },
  }
  const cycle = runSpeculativeBatches({ repo: dir, base: 'main' }, {}, { file }, io)
  if (sc.hangs === 'head_pass_error') await assert.rejects(cycle, /the head pass broke/)
  else await cycle
  const released = (b: string) =>
    (entry(b).requeues ?? []).filter(r => r.cause.kind === 'released').length
  const drops = dropped.map(s => s.aborted) // a dropped candidate's checks are stopped
  const candidateLeft = left()
  const tickets: Entry[] = q.readQueue(file).entries
  return {
    ...{ heads, innerGates, specGates, drops, logs, seenAt, entry, released },
    ...{ tickets, candidateLeft, candidateRan: candidateRuns() },
  }
}

test('timing-only head failure, re-gate lands the same tip: the kept candidate verdict is reused', async t => {
  const r = await pipeline(t, { headLog: TIMING_LOG, regateMovesTip: false, fastLane: 'none' })
  const text = r.logs.join('\n')
  assert.ok(
    r.logs.includes(
      `SPECULATIVE_KEEP reason=head_timing_regate gate=2 on=m0+${HEAD} tip=m0+${HEAD}+${CAND}`,
    ),
    text,
  )
  assert.ok(!r.logs.some(l => l.startsWith('SPECULATIVE_DISCARD')), text)
  assert.ok(
    r.logs.some(l => l.startsWith(`SPECULATIVE_REUSE gate=2 on=m0+${HEAD} ok=true`)),
    text,
  )
  assert.deepEqual(r.heads, [[HEAD], [HEAD], [CAND]], 'the head re-gates, then the candidate lands')
  assert.deepEqual(r.specGates, [[CAND]], 'the candidate gated once')
  assert.deepEqual(
    r.innerGates,
    [[HEAD], [HEAD]],
    'the candidate pass reused its verdict: no fresh gate',
  )
  assert.equal(r.released(CAND), 0, 'no released requeue of the kept candidate')
  assert.deepEqual(r.drops, [false])
  assert.equal(r.entry(HEAD).state, 'landed')
  assert.equal(r.entry(CAND).state, 'landed')
})

test('non-timing head failure: the candidate is discarded and released as before', async t => {
  const r = await pipeline(t, { headLog: ASSERT_LOG, regateMovesTip: false, fastLane: 'none' })
  const text = r.logs.join('\n')
  assert.ok(!r.logs.some(l => l.startsWith('SPECULATIVE_KEEP')), text)
  assert.ok(
    r.logs.some(l =>
      /^SPECULATIVE_DISCARD reason=head_not_landed gate=2 .*branches=agents\/cand$/.test(l),
    ),
    text,
  )
  assert.equal(r.released(CAND), 1)
  assert.deepEqual(r.drops, [true])
  assert.deepEqual(
    r.innerGates.at(-1),
    [CAND],
    'the released candidate re-gates fresh as the next head',
  )
  assert.notEqual(r.entry(HEAD).state, 'landed')
})

test('timing-only head failure whose re-gate lands a different tip: the kept candidate is discarded', async t => {
  const r = await pipeline(t, { headLog: TIMING_LOG, regateMovesTip: true, fastLane: 'none' })
  const text = r.logs.join('\n')
  assert.ok(
    r.logs.some(l => l.startsWith('SPECULATIVE_KEEP reason=head_timing_regate gate=2')),
    text,
  )
  assert.ok(
    r.logs.some(l =>
      /^SPECULATIVE_DISCARD reason=base_mismatch:main=\S+ gate=2 .*branches=agents\/cand$/.test(l),
    ),
    text,
  )
  assert.ok(!r.logs.some(l => l.startsWith('SPECULATIVE_REUSE')), text)
  assert.equal(r.released(CAND), 1, 'released once the re-gate landed elsewhere')
  assert.deepEqual(r.drops, [true])
  assert.equal(r.entry(HEAD).state, 'landed')
})

for (const fastLane of ['before_head_settles', 'after_head_settles'] as const)
  test(`timing-only head failure with a fast lane waiting (${fastLane}): no re-gate, the fast lane goes next`, async t => {
    const r = await pipeline(t, { headLog: TIMING_LOG, regateMovesTip: false, fastLane })
    const text = r.logs.join('\n')
    assert.deepEqual(r.heads, [[HEAD]], `the flock is released after the failed head pass\n${text}`)
    assert.deepEqual(r.specGates, [[CAND]])
    assert.ok(!r.logs.some(l => l.startsWith('SPECULATIVE_KEEP')), text)
    assert.ok(
      r.logs.some(l => l.startsWith('PIPELINE_END reason=fast_lane_wait gate=2')),
      text,
    )
    assert.equal(r.released(CAND), 1, 'the candidate went back to the queue uncharged')
    assert.equal(r.entry(HEAD).state, 'queued')
    assert.equal(r.entry(CAND).state, 'queued')
  })

test('timing-only head failure on replaced merge-train code: no re-gate, both go back to the queue', async t => {
  const sc = { headLog: TIMING_LOG, regateMovesTip: false, fastLane: 'none' } as const
  const r = await pipeline(t, { ...sc, codeReplaced: true })
  const text = r.logs.join('\n')
  assert.deepEqual(r.heads, [[HEAD]], text)
  assert.ok(r.logs.includes('PIPELINE_END reason=code_stale gate=2 old=old new=new'), text)
  assert.deepEqual([r.entry(HEAD).state, r.entry(CAND).state], ['queued', 'queued'])
})

test('a candidate its own landing check refused is settled on that when it is the head, never gated again', async t => {
  const sc = { headLog: ASSERT_LOG, regateMovesTip: false, fastLane: 'none' } as const
  const r = await pipeline(t, { ...sc, candidateRefused: true })
  const text = r.logs.join('\n')
  assert.deepEqual(r.heads, [[HEAD], [CAND]], text)
  assert.deepEqual(r.innerGates, [[HEAD]], 'no second gate for a tip that cannot land')
  assert.ok(
    r.logs.some(l => l.startsWith(`SPECULATIVE_REUSE gate=2 on=m0+${HEAD} ok=false`)),
    text,
  )
  assert.deepEqual([r.entry(HEAD).state, r.entry(CAND).state], ['landed', 'failed'])
})

test('a candidate still being composed when its head is refused is dropped as soon as it is built', async t => {
  const sc = { headLog: ASSERT_LOG, regateMovesTip: false, fastLane: 'none' } as const
  const r = await pipeline(t, { ...sc, refusedWhileComposing: true })
  const text = r.logs.join('\n')
  assert.deepEqual(r.drops, [true], text)
  assert.ok(
    r.logs.some(l => l.startsWith('SPECULATIVE_DISCARD reason=head_refused gate=2')),
    text,
  )
  assert.equal(r.released(CAND), 1)
  assert.equal(r.entry(CAND).state, 'landed', 'it gates as the next head')
})

for (const [hangs, reason, candidate] of [
  ['head_not_landed', 'head_not_landed', 'landed'],
  ['head_refused', 'head_refused', 'landed'],
  ['base_mismatch', 'base_mismatch:main=', 'landed'],
  ['main_red_lock', 'main_red_lock', 'queued'],
  ['head_pass_error', 'head_pass_error', 'queued'],
  ['dropUnused', null, 'landed'],
  ['critical_lane', null, 'landed'],
] as const satisfies readonly (readonly [Drop, string | null, string])[])
  test(`a dropped candidate's running gate is cancelled, never waited for (${hangs})`, async t => {
    const sc = { headLog: ASSERT_LOG, regateMovesTip: false, fastLane: 'none' } as const
    const r = await pipeline(t, { ...sc, hangs })
    const text = r.logs.join('\n')
    assert.ok(r.candidateRan, text)
    assert.deepEqual(r.candidateLeft, [], 'no process of it is left')
    assert.equal(r.drops[0], true)
    const at = r.logs.findIndex(l => l.startsWith(`SPECULATIVE_DISCARD reason=${reason}`))
    assert.equal(at === -1, reason === null, text)
    assert.equal(r.entry(CAND).state, candidate, text)
    // It never counts: no fault of the ticket, and no batch that went red.
    const cand = r.entry(CAND)
    const why = (cand.requeues ?? []).map(q => q.cause.kind)
    assert.deepEqual([cand.infraFaults, why], [0, reason === null ? [] : ['released']])
    assert.ok(r.tickets.every(e => e.state !== 'failed' || e.branch === HEAD))
    if (reason === null || candidate === 'queued') return
    const next = r.logs.findIndex(l => l.startsWith('PIPELINE_CONTINUE gate=2'))
    assert.ok(next > at, text)
    const ms = r.seenAt[next]! - r.seenAt[at]!
    t.diagnostic(`discard to next claim: ${ms} ms`)
    assert.ok(ms < TRAIN_CHILD_KILL_AFTER_MS, `ended by SIGTERM: ${ms} ms`)
  })

// The production io (merge-batch.mjs `withCycleLanding`) must AND the re-gate's exact-head `admit` with the cycle
// landing filter, never replace it (post-merge review pmr-cb898319d53a).
const shaE = (i: number) => i.toString(16).padStart(40, 'e')
type Claim = { branch: string; sha: string; landing: unknown }

test('a caller admit survives the cycle landing admission: the re-claim is exactly the admitted head', t => {
  const dir = seedThisHostTrainRecord(mkdtempSync(join(tmpdir(), 'kovo-spec-admit-landing-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'merge-train-queue.json')
  const branches = ['agents/first', 'agents/sibling', 'agents/head']
  const entries = branches.map((branch, i) => {
    const enqueuedAt = new Date(NOW - (3 - i) * 60_000).toISOString()
    return {
      branch,
      sha: shaE(i + 1),
      priority: 'normal',
      nonKernel: true,
      preEnqueue: { kind: 'verified' },
      state: 'queued',
      attempts: 0,
      infraFaults: 0,
      enqueuedAt,
      updatedAt: enqueuedAt,
    }
  })
  writeFileSync(
    file,
    JSON.stringify({ schema: q.readQueue(join(dir, 'absent.json')).schema, entries }),
  )
  const env = { ...process.env, KOVO_STATE_DIR: dir, KOVO_GATE_STATE_DIR: dir }
  const lines: string[] = []
  const landing = createCycleLanding(
    { push: false, remoteGate: 'auto', syncWarmFarm: false },
    l => lines.push(l),
    { localCeiling: 8 },
  )
  const io = withCycleLanding(
    {
      runMergeBatch: async () => null,
      queue: {
        dequeueReadyBatch: (o: Record<string, unknown>) =>
          q.dequeueReadyBatch({ ...o, env, now: () => NOW }) as Claim[],
        fitsNextBatch: (o: Record<string, unknown>) =>
          q.fitsNextBatch({ ...o, env, now: () => NOW }) as boolean,
        releaseClaims: (claims: readonly Claim[], o: Record<string, unknown>) =>
          q.releaseClaims(claims, { ...o, env }),
      },
    },
    landing,
  )
  // The head claim fixes the cycle landing.
  const first = io.queue.dequeueReadyBatch({ file, max: 1 })
  assert.deepEqual(
    first.map(c => c.branch),
    ['agents/first'],
  )
  // A timing re-gate's exact-head admit: the older same-landing sibling must stay unclaimed.
  const want = new Map([['agents/head', shaE(3)]])
  const claims = io.queue.dequeueReadyBatch({
    file,
    admit: (e: Claim) => want.get(e.branch) === e.sha,
  })
  assert.deepEqual(
    claims.map(c => c.branch),
    ['agents/head'],
  )
  const sibling = q.readQueue(file).entries.find((e: Claim) => e.branch === 'agents/sibling')
  assert.equal(sibling.state, 'queued')
  assert.equal(sibling.requeues, undefined)
  // Whether the waiting tickets fit the next batch is asked of this cycle's own tickets, under the caller's `max`.
  assert.equal(io.queue.fitsNextBatch({ file, max: 1 }), true, 'the lone sibling')
  q.withQueue(file, (doc: { entries: object[] }) => {
    const landing = { remoteGate: 'local', push: 'push', syncWarmFarm: false }
    doc.entries.push({ ...sibling, branch: 'agents/other-landing', sha: shaE(4), landing })
  })
  assert.equal(
    io.queue.fitsNextBatch({ file, max: 1 }),
    true,
    'another landing waits for its own cycle',
  )
  q.withQueue(file, (doc: { entries: object[] }) => {
    doc.entries.push({ ...sibling, branch: 'agents/second', sha: shaE(5) })
  })
  assert.equal(
    io.queue.fitsNextBatch({ file, max: 1 }),
    false,
    'one claim leaves the second behind',
  )
  assert.equal(io.queue.fitsNextBatch({ file }), true)
})
