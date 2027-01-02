/**
 * A branch re-armed after two gate failures in a row gates solo; after one it groups like a fresh ticket. A branch that kept failing the same tests was
 * re-enqueued by its repair loop and grouped like a fresh ticket: every red gate ejected it and released its riders
 * (~40 min first-enqueue-to-land each). Now:
 *   - claim: a re-armed lead claims alone; a re-armed rider is left queued while the others group (the
 *     `isolateUnverified` path); a flake re-arm, an infra retry and a critical ticket keep batching as before;
 *   - speculation: the waiting tickets gate stacked on it, as on any head (most re-armed heads pass); if it fails
 *     again they are released uncharged and gate as the next head.
 *   - tickets whose pre-enqueue check never ran (no free node) share a batch, also while a re-check is to come, but never
 *     with checked ones; a check that ran to no verdict still isolates its ticket.
 * Hermetic: temp queue dir and the real queue lib (real enqueue -> gate failure -> repair re-enqueue for the record).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { bootIdentity } from '../scripts/lib/boot-safe-lock.mts'
import { noteWholePass } from '../scripts/lib/branch-failure-record.mts'
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import {
  batchPassRate,
  firstTryPassRate,
  isolateUnverified,
  mayJoinRetest,
} from '../scripts/lib/merge-train-batch-size.mts'
import type { PreEnqueueResult } from '../scripts/lib/pre-enqueue-check.mts'
import { recordPreEnqueueVerdict } from '../scripts/lib/pre-enqueue-deferral.mts'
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
  ...(await import(
    pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue-store.mts')).href
  )),
  ...(await import(pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-settlement.mts')).href)),
}

const NOW = Date.parse('2026-12-24T19:40:00Z')
const sha = (i: number) => i.toString(16).padStart(40, 'd')
const VERIFIED = { kind: 'verified' }
const PASS: PreEnqueueResult = {
  ...{ ok: true, tsc: 'ok', elapsedMs: 0, selected: 0, deferredBuild: 0, selection: 'test' },
}

/** One enqueue-time requeue row (merge-train-first-enqueue.mts `carryFirstEnqueue`) over a failed earlier head. */
const enqueueRow = (cause: string, prevStatus = 'GATE_FAILED') => ({
  sha: sha(90),
  at: new Date(NOW - 30 * 60_000).toISOString(),
  prevSha: sha(91),
  prevState: 'failed',
  prevStatus,
  cause: { kind: cause },
  prevClaimedAt: new Date(NOW - 50 * 60_000).toISOString(),
  prevSettledAt: new Date(NOW - 35 * 60_000).toISOString(),
})
const settleRow = (cause: string) => ({ ...enqueueRow(cause, 'INFRA'), prevState: 'in_flight' })
/** A queue dir without a failure record (branch-failure-record.mts). */
const NO_RECORDS = join(tmpdir(), 'kovo-solo-after-fail-no-records')
/** A queue dir in which the head of `gatesSolo`'s lead passed a whole check after every failure its rows show. */
const PASSED_SINCE = mkdtempSync(join(tmpdir(), 'kovo-solo-after-fail-passed-'))
after(() => rmSync(PASSED_SINCE, { recursive: true, force: true }))
const inAMinute = () => new Date(Date.now() + 60_000).toISOString()
noteWholePass(PASSED_SINCE, 'agents/lead', { sha: sha(1), at: inAMinute() })
/** Does a claim led by `t` take it alone, with a verified ticket waiting behind it? */
const gatesSolo = (t: { readonly requeues?: unknown; readonly priority?: unknown }): boolean =>
  isolateUnverified(
    [
      { ...t, branch: 'agents/lead', sha: sha(1), preEnqueue: VERIFIED },
      { branch: 'agents/v', sha: sha(2), preEnqueue: VERIFIED },
    ],
    false,
    PASSED_SINCE,
  ).isSolo
const FAILED_ONCE = [enqueueRow('repair')]
const REARMED = [enqueueRow('repair'), enqueueRow('repair')]
const FLAKE_REARMED = [enqueueRow('flake')]

interface Row {
  readonly branch: string
  readonly requeues?: readonly object[]
  readonly priority?: string
  readonly laneAdmission?: object
  readonly preEnqueue?: object
}

function queueOf(t: TestContext, rows: readonly Row[]) {
  const dir = seedThisHostTrainRecord(mkdtempSync(join(tmpdir(), 'kovo-solo-after-fail-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'merge-train-queue.json')
  const entries = rows.map((r, i) => {
    const enqueuedAt = new Date(NOW - (rows.length - i) * 60_000).toISOString()
    return {
      priority: 'normal',
      nonKernel: true,
      state: 'queued',
      preEnqueue: VERIFIED,
      ...r,
      // A re-arm stamps the ticket's `enqueuedAt` and its row's `at` together (enqueueBranch).
      requeues: (r.requeues ?? []).map(row => ({ ...row, at: enqueuedAt })),
      sha: sha(i + 1),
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
  // A `verified` head passed a whole check since the failures its rows show.
  for (const e of entries)
    if (e.preEnqueue === VERIFIED) noteWholePass(dir, e.branch, { sha: e.sha, at: inAMinute() })
  const env = { ...process.env, KOVO_STATE_DIR: dir, KOVO_GATE_STATE_DIR: dir }
  return { dir, file, env }
}

const leadsOf = (got: readonly QueueClaim[]): string[] =>
  got.filter(c => c.drumLead === true).map(c => c.branch)

/** One real claim; returns the claimed branches and the queue's log lines. */
function claim(f: ReturnType<typeof queueOf>) {
  const lines: string[] = []
  const write = process.stderr.write.bind(process.stderr)
  process.stderr.write = ((chunk: string | Uint8Array) => {
    lines.push(String(chunk))
    return true
  }) as typeof process.stderr.write
  try {
    const got = q.dequeueReadyBatch({ file: f.file, env: f.env, soloSlots: 4 }) as QueueClaim[]
    return { branches: got.map(c => c.branch), leads: leadsOf(got), lines }
  } finally {
    process.stderr.write = write
  }
}
const stateOf = (file: string, branch: string): string =>
  q.readQueue(file).entries.find((e: { branch: string }) => e.branch === branch).state

test('a re-armed-after-failure lead claims alone; the verified tickets behind it stay queued', t => {
  const f = queueOf(t, [
    { branch: 'agents/r', requeues: REARMED },
    { branch: 'agents/v1' },
    { branch: 'agents/v2' },
  ])
  const c = claim(f)
  assert.deepEqual(c.branches, ['agents/r'])
  assert.ok(
    c.lines.some(l =>
      /CLAIM_SOLO_UNVERIFIED branch=agents\/r reason=rearmed_after_failure failed=d{12} status=GATE_FAILED/.test(
        l,
      ),
    ),
    c.lines.join(''),
  )
  assert.equal(stateOf(f.file, 'agents/v1'), 'queued')
  assert.equal(stateOf(f.file, 'agents/v2'), 'queued')
})

test('two isolated leads never gate in a row while checked tickets wait', t => {
  const noVerdict = { preEnqueue: { kind: 'unverified' }, requeues: FAILED_ONCE }
  const f = queueOf(t, [
    { branch: 'agents/u1', ...noVerdict },
    { branch: 'agents/u2', ...noVerdict },
    { branch: 'agents/v1' },
    { branch: 'agents/v2' },
    { branch: 'agents/u3', ...noVerdict },
  ])
  assert.deepEqual(claim(f).branches, ['agents/u1'])
  const second = claim(f)
  assert.deepEqual(second.branches, ['agents/v1', 'agents/v2'])
  assert.ok(
    second.lines.some(l =>
      l.includes('CLAIM_UNVERIFIED_LEFT_QUEUED branches=agents/u2,agents/u3 '),
    ),
    second.lines.join(''),
  )
  // Its turn comes with the next claim; and with nothing checked waiting, the last one follows at once.
  assert.deepEqual(claim(f).branches, ['agents/u2'])
  assert.deepEqual(claim(f).branches, ['agents/u3'])
})

test('a re-armed rider is left queued while the verified tickets around it group', t => {
  const f = queueOf(t, [
    { branch: 'agents/v1' },
    { branch: 'agents/r', requeues: REARMED },
    { branch: 'agents/v2' },
  ])
  const c = claim(f)
  assert.deepEqual(c.branches, ['agents/v1', 'agents/v2'])
  assert.ok(
    c.lines.some(l =>
      l.includes('CLAIM_UNVERIFIED_LEFT_QUEUED branches=agents/r reasons=rearmed_after_failure '),
    ),
    c.lines.join(''),
  )
  assert.equal(stateOf(f.file, 'agents/r'), 'queued')
  // Next claim: it leads, and gates solo.
  assert.deepEqual(claim(f).branches, ['agents/r'])
})

test('one failure keeps batching; the second in a row isolates, a conflict between them or not', t => {
  const f = queueOf(t, [
    { branch: 'agents/v1' },
    { branch: 'agents/once', requeues: FAILED_ONCE },
    { branch: 'agents/v2' },
  ])
  assert.deepEqual(claim(f).branches, ['agents/v1', 'agents/once', 'agents/v2'])
  const conflict = enqueueRow('conflict', 'CONFLICT_DEFERRED')
  assert.equal(gatesSolo({ requeues: [...FAILED_ONCE, conflict] }), false)
  assert.equal(gatesSolo({ requeues: [...FAILED_ONCE, conflict, ...FAILED_ONCE] }), true)
  assert.equal(gatesSolo({ requeues: [...REARMED, conflict] }), true, 'a conflict clears nothing')
  assert.equal(gatesSolo({ requeues: [...FAILED_ONCE, ...FLAKE_REARMED, ...FAILED_ONCE] }), false)
})

test('a flake re-arm, a critical ticket and an infra retry after a flake keep batching', t => {
  const f = queueOf(t, [
    { branch: 'agents/f', requeues: FLAKE_REARMED },
    { branch: 'agents/v1' },
    { branch: 'agents/v2', requeues: [enqueueRow('conflict', 'CONFLICT_DEFERRED')] },
  ])
  assert.deepEqual(claim(f).branches, ['agents/f', 'agents/v1', 'agents/v2'])
  assert.equal(gatesSolo({ requeues: REARMED, priority: 'critical' }), false)
  assert.equal(gatesSolo({ requeues: [...FLAKE_REARMED, settleRow('infra_retry')] }), false)
  // Settle-time re-queues after the re-arm (infra retry, speculative release) keep the standing.
  assert.equal(
    gatesSolo({
      requeues: [...REARMED, settleRow('infra_retry'), settleRow('released')],
    }),
    true,
  )
  assert.equal(gatesSolo({}), false, 'a legacy ticket without rows groups')
})

test('a critical ticket whose last gate reached no verdict claims without riders until a gate decides', t => {
  const claimed = (requeues: readonly object[], priority = 'critical') =>
    claim(queueOf(t, [{ branch: 'agents/c', priority, requeues }, { branch: 'agents/v1' }]))
  const solo = claimed([settleRow('infra_retry'), settleRow('released')])
  assert.deepEqual(solo.branches, ['agents/c'], 'a speculative release keeps the standing')
  assert.ok(
    solo.lines.some(l => l.includes('branch=agents/c reason=critical_gate_no_verdict ')),
    solo.lines.join(''),
  )
  const both = ['agents/c', 'agents/v1']
  assert.deepEqual(claimed([]).branches, both)
  assert.deepEqual(claimed([settleRow('infra_retry'), enqueueRow('new_head')]).branches, both)
  // A shared fault marks a whole batch: its ordinary members keep grouping.
  assert.deepEqual(claimed([settleRow('infra_retry')], 'high').branches, both)
})

test('a no-verdict critical ticket behind another critical lead is claimed with it, never passed by a normal one', t => {
  const noVerdict = [settleRow('infra_retry')]
  const operator = { kind: 'critical', via: { kind: 'operator', reason: 'campaign' } }
  // The no-verdict ticket is the oldest, but the operator admission class leads the claim.
  const f = queueOf(t, [
    { branch: 'agents/b', priority: 'critical', requeues: noVerdict },
    { branch: 'agents/a', priority: 'critical', laneAdmission: operator },
    { branch: 'agents/v' },
  ])
  const c = claim(f)
  assert.deepEqual(c.branches, ['agents/a', 'agents/b', 'agents/v'], c.lines.join(''))
  assert.ok(!c.lines.some(l => l.includes('CLAIM_UNVERIFIED_LEFT_QUEUED')), c.lines.join(''))
  // Leading, the same ticket still gates alone, ahead of a clean critical one.
  const led = queueOf(t, [
    { branch: 'agents/b', priority: 'critical', requeues: noVerdict },
    { branch: 'agents/a', priority: 'critical' },
    { branch: 'agents/v' },
  ])
  assert.deepEqual(claim(led).branches, ['agents/b'])
})

test('a new-head push over the re-armed ticket keeps the standing until a gate passes', t => {
  // [GATE_FAILED, new_head]: the push over the still queued / in-flight re-armed head records no verdict.
  const newHead = (prevState: string) => ({
    ...enqueueRow('new_head', 'QUEUED'),
    prevState,
    prevSettledAt: null,
  })
  assert.equal(gatesSolo({ requeues: [...REARMED, newHead('queued')] }), true)
  assert.equal(
    gatesSolo({
      requeues: [
        ...FAILED_ONCE,
        enqueueRow('gate_failure'),
        newHead('in_flight'),
        settleRow('infra_retry'),
      ],
    }),
    true,
  )
  assert.equal(gatesSolo({ requeues: [newHead('queued')] }), false)
  // Real queue: enqueue -> GATE_FAILED -> repair head -> a second push while it is queued -> still solo; a pass clears.
  const f = queueOf(t, [])
  const enq = (s: string) =>
    q.enqueueBranch({ branch: 'agents/y', sha: s, nonKernel: true }, { file: f.file, env: f.env })
  const entryY = () =>
    q.readQueue(f.file).entries.find((e: { branch: string }) => e.branch === 'agents/y')
  for (const head of [20, 21]) {
    enq(sha(head))
    const claimed = q.dequeueReadyBatch({ file: f.file, env: f.env, soloSlots: 4 })
    q.applyBatchResults(claimed, [{ branch: 'agents/y', status: 'GATE_FAILED' }], {
      file: f.file,
      mainSha: sha(60),
    })
  }
  enq(sha(22))
  enq(sha(23))
  const kinds = entryY().requeues.map((r: { cause: { kind: string } }) => r.cause.kind)
  assert.equal(kinds.at(-1), 'new_head')
  assert.equal(gatesSolo(entryY()), true, 'no gate passed since the second GATE_FAILED')
  const again = q.dequeueReadyBatch({ file: f.file, env: f.env, soloSlots: 4 })
  q.applyBatchResults(again, [{ branch: 'agents/y', status: 'MERGED', sha: sha(23) }], {
    file: f.file,
    mainSha: sha(61),
  })
  enq(sha(24))
  assert.equal(gatesSolo(entryY()), false, 'passing a gate clears it')
})

test('the real enqueue -> gate failure -> repair re-enqueue records the standing; landing clears it', t => {
  const f = queueOf(t, [])
  const enq = (s: string) =>
    q.enqueueBranch({ branch: 'agents/x', sha: s, nonKernel: true }, { file: f.file, env: f.env })
  const entryX = () =>
    q.readQueue(f.file).entries.find((e: { branch: string }) => e.branch === 'agents/x')
  enq(sha(11))
  assert.equal(gatesSolo(entryX()), false, 'a fresh ticket groups')
  const failGate = () => {
    const claimed = q.dequeueReadyBatch({ file: f.file, env: f.env, soloSlots: 4 })
    q.applyBatchResults(claimed, [{ branch: 'agents/x', status: 'GATE_FAILED' }], {
      file: f.file,
      mainSha: sha(50),
    })
  }
  failGate()
  enq(sha(10)) // the repair loop's new head
  assert.equal(gatesSolo(entryX()), false, 'one red gate keeps a head grouping whose check passed')
  assert.equal(entryX().preEnqueue.kind, 'unverified', 'but nothing has checked this one')
  enq(sha(14)) // pushed over it while it waits
  assert.equal(entryX().preEnqueue.kind, 'unverified')
  failGate()
  enq(sha(12))
  assert.equal(entryX().state, 'queued')
  assert.equal(gatesSolo(entryX()), true, 'the second red gate in a row isolates')
  const again = q.dequeueReadyBatch({ file: f.file, env: f.env, soloSlots: 4 })
  q.applyBatchResults(again, [{ branch: 'agents/x', status: 'MERGED', sha: sha(12) }], {
    file: f.file,
    mainSha: sha(51),
  })
  enq(sha(13)) // the landed branch re-used for new work starts clean
  assert.equal(gatesSolo(entryX()), false, 'passing a gate clears it')
})

test('a repaired head that nothing checked never rides in a batch; one whose check passed does', t => {
  const claimedWith = (checked: boolean): readonly string[] => {
    const f = queueOf(t, [])
    const at = { file: f.file, env: f.env }
    const enq = (branch: string, s: string) =>
      q.enqueueBranch({ branch, sha: s, nonKernel: true }, at)
    const passed = (branch: string, s: string) =>
      recordPreEnqueueVerdict(f.dir, {
        ...{ branch, sha: s },
        result: PASS,
        askedAt: new Date().toISOString(),
      })
    enq('agents/x', sha(11))
    const first = q.dequeueReadyBatch({ ...at, soloSlots: 4 })
    const failed = [{ branch: 'agents/x', status: 'GATE_FAILED' }]
    q.applyBatchResults(first, failed, { file: f.file, mainSha: sha(50) })
    for (const [branch, s] of [
      ['agents/v1', sha(31)],
      ['agents/v2', sha(32)],
    ] as const)
      enq(branch, s)
    if (checked) passed('agents/x', sha(12))
    enq('agents/x', sha(12))
    return claim(f).branches
  }
  assert.deepEqual(claimedWith(false), ['agents/v1', 'agents/v2'])
  assert.deepEqual(claimedWith(true), ['agents/v1', 'agents/v2', 'agents/x'])
})

/** The real queue + speculative pipeline over [re-armed head, v1, v2]; the head gate stays in flight a while. */
async function pipeline(t: TestContext, headOk: boolean) {
  const f = queueOf(t, [
    { branch: 'agents/r', requeues: REARMED },
    { branch: 'agents/v1' },
    { branch: 'agents/v2' },
  ])
  const heads: string[][] = []
  const specGates: string[][] = []
  const logs: string[] = []
  let main = 'm0'
  const io: SpeculativeIo = {
    runMergeBatch: async (opts, deps) => {
      const branches = opts.branches as string[]
      heads.push(branches)
      const first = heads.length === 1
      const inner: Gate = async () => {
        // The head gate stays in flight long enough for a speculation to claim.
        if (first) for (let i = 0; i < 40 && specGates.length === 0; i++) await delay(1)
        return { ok: !first || headOk }
      }
      const gate = (deps.wrapGate as (g: Gate) => Gate)(inner)
      const base = main
      const tipSha = `${base}+${branches.join('+')}`
      const r = await gate({
        baseSha: base,
        tipSha,
        label: 'head',
        hint: 'any',
        branches,
        priorityLane: 'landing',
        shardRequest: DEFAULT_SHARD_REQUEST,
      })
      if (r.ok) main = tipSha
      return {
        base: 'main',
        baseSha: base,
        gateCalls: 1,
        landings: r.ok ? 1 : 0,
        elapsedMs: 0,
        results: branches.map(branch => ({ branch, status: r.ok ? 'MERGED' : 'GATE_FAILED' })),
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
        process.stderr.write = (() => true) as typeof process.stderr.write
        try {
          return q.dequeueReadyBatch({ ...o, file: f.file, env: f.env, soloSlots: 4 })
        } finally {
          process.stderr.write = write
        }
      },
      claimableTickets: () => q.claimableTickets(f.file),
      fitsNextBatch: () => false, // the waiting tickets overflow the next batch: they gate beside the head
      criticalClaimable: (_f, scope) => q.criticalClaimable(f.file, scope),
      batchPassRate: () => ({ p: 0.9, samples: 10 }),
      releaseClaims: claims => q.releaseClaims(claims, { file: f.file }),
      applyBatchResults: (claims, results, o) =>
        q.applyBatchResults(claims, results, { ...o, file: f.file }),
    },
    redLockPath: join(f.dir, 'main-red.lock'),
    codeFreshness: { check: () => ({ stale: false }) },
    recordCriticalLane: () => {},
    pollMs: 1,
    sleep: ms => delay(ms),
    log: line => void logs.push(line),
  }
  await runSpeculativeBatches({ repo: f.dir, base: 'main' }, {}, { file: f.file }, io)
  const attempts = ['agents/v1', 'agents/v2'].map(
    b => q.readQueue(f.file).entries.find((e: { branch: string }) => e.branch === b).attempts,
  )
  return { heads, specGates, logs, attempts }
}

test('the waiting tickets gate stacked on a re-armed head and land right after it', async t => {
  const r = await pipeline(t, true)
  assert.deepEqual(r.specGates, [['agents/v1', 'agents/v2']], r.logs.join('\n'))
  assert.deepEqual(r.heads, [['agents/r'], ['agents/v1', 'agents/v2']])
  assert.ok(
    r.logs.some(l => l.startsWith('SPECULATIVE_REUSE gate=2')),
    r.logs.join('\n'),
  )
})

test('a re-armed head that fails again releases the tickets stacked on it uncharged; they gate next', async t => {
  const r = await pipeline(t, false)
  assert.deepEqual(r.heads.flat(), ['agents/r', 'agents/v1', 'agents/v2'], r.logs.join('\n'))
  assert.ok(
    r.logs.some(l => l.startsWith('SPECULATIVE_DISCARD reason=head_not_landed')),
    r.logs.join('\n'),
  )
  assert.deepEqual(r.attempts, [1, 1], 'only the gate that decided them is charged')
})

test('the batch pass rate is counted per claimed batch, through the real queue, not multiplied per ticket', t => {
  const f = queueOf(t, [])
  const members = ['a', 'b', 'c', 'd', 'e'].map(b => `agents/${b}`)
  let n = 100
  /** Enqueue all five branches at new heads, claim them in batches of at most `max` and settle them; `red` fails its gate. */
  const batch = (red: string | null, max: number) => {
    for (const branch of members)
      q.enqueueBranch({ branch, sha: sha(n++), nonKernel: true }, { file: f.file, env: f.env })
    const claims: QueueClaim[] = []
    while (claims.length < members.length)
      claims.push(...q.dequeueReadyBatch({ file: f.file, env: f.env, soloSlots: 4, max }))
    const rows = claims.map(c => ({
      branch: c.branch,
      status: c.branch === red ? 'GATE_FAILED' : 'MERGED',
      ...(c.branch === red ? {} : { sha: c.sha }),
    }))
    q.applyBatchResults(claims, rows, { file: f.file, mainSha: sha(1) })
    return q.readQueue(f.file).entries
  }
  const now = () => Date.now() + 1
  assert.deepEqual(batchPassRate([], now()), { p: null, samples: 0 })
  assert.deepEqual(batchPassRate(batch(null, 5), now()), { p: 1, samples: 1 })
  const entries = batch('agents/b', 4)
  assert.deepEqual(
    batchPassRate(entries, now()),
    { p: 0.5, samples: 2 },
    'one red member makes one red batch beside the green one',
  )
  assert.equal(
    firstTryPassRate(entries, now(), 'rest').p,
    0.8,
    'the per-ticket rate is another number',
  )
  // The re-queue row keeps an earlier claim's verdict; a claim outside the window is not counted.
  const at = (min: number) => new Date(NOW - min * 60_000).toISOString()
  const ticket = (claimedAt: string, status: string, requeues: object[] = []) => ({
    ...{ sha: sha(2), priority: 'normal', attempts: 1, updatedAt: claimedAt, failure: null },
    ...{ state: 'landed', status, claimedAt, requeues },
  })
  const repaired = [{ prevClaimedAt: at(30), prevStatus: 'GATE_FAILED' }]
  const history = [
    ticket(at(5), 'MERGED', repaired),
    ticket(at(5), 'MERGED'),
    ticket(at(30), 'MERGED'),
    ticket(at(40), 'MERGED'),
    ticket(at(90), 'GATE_FAILED'),
  ]
  assert.deepEqual(batchPassRate(history, NOW), { p: 2 / 3, samples: 3 })
})

test('a head put back from a failed group gates alone, critical or not, until the branch has a new head', t => {
  const putBack = (prevSha: string, more: object = {}) => ({
    ...settleRow('neutral'),
    ...{ prevStatus: 'GATE_ALONE', prevSha, sha: prevSha },
    ...more,
  })
  const own = [putBack(sha(1))]
  for (const priority of ['normal', 'critical'])
    assert.equal(gatesSolo({ requeues: own, priority }), true, `${priority}: its own head`)
  assert.equal(gatesSolo({ requeues: [...own, settleRow('released')] }), true, 'released since')
  assert.equal(gatesSolo({ requeues: [putBack(sha(7))] }), false, 'an earlier head of the branch')
  const waiting = { branch: 'agents/lead', sha: sha(1), preEnqueue: VERIFIED }
  assert.equal(mayJoinRetest(waiting, PASSED_SINCE), true)
  assert.equal(mayJoinRetest({ ...waiting, requeues: own }, PASSED_SINCE), false)
  // One that had joined another batch's retest is counted with that batch.
  const at = (min: number) => new Date(NOW - min * 60_000).toISOString()
  const queued = (row: object) => ({
    ...{ sha: sha(1), priority: 'normal', attempts: 0, updatedAt: at(1), failure: null },
    ...{ state: 'queued', status: 'GATE_ALONE', requeues: [putBack(sha(1), row)] },
  })
  const rows = [
    queued({ prevClaimedAt: at(9) }),
    queued({ prevClaimedAt: at(5), prevJoinedBatch: at(9) }),
  ]
  assert.deepEqual(batchPassRate(rows, NOW), { p: 0, samples: 1 })
})

/** `fact`'s ticket while a live pass is to re-check it (this process owns the re-check). */
const rechecking = ({ diagnostic }: { readonly diagnostic: string }) => ({
  kind: 'recheck_pending',
  since: new Date().toISOString(),
  pid: process.pid,
  owner: bootIdentity(process.pid),
  diagnostic,
})

test('tickets no node checked share a batch, also while their re-check is to come, and never with checked ones', t => {
  const neverRan = {
    kind: 'unverified',
    diagnostic: 'unplaced local_disabled (pick: pool_saturated); remote wait deadline',
  }
  const noVerdict = { kind: 'unverified', diagnostic: 'timeout pre-enqueue fanout: timed out' }
  const rows = [
    { branch: 'agents/u1', preEnqueue: neverRan },
    { branch: 'agents/v1' },
    { branch: 'agents/u2', preEnqueue: rechecking(neverRan) },
    { branch: 'agents/hung', preEnqueue: noVerdict },
    { branch: 'agents/hung2', preEnqueue: rechecking(noVerdict) },
    { branch: 'agents/v2' },
  ]
  const f = queueOf(t, rows)
  const c = claim(f)
  assert.deepEqual(c.branches, ['agents/u1', 'agents/u2'], c.lines.join(''))
  assert.deepEqual(c.leads, [], 'they are alike: none is set apart as the rider that leaves first')
  assert.ok(
    c.lines.some(l =>
      l.includes('LEFT_QUEUED branches=agents/hung reasons=pre_enqueue_no_verdict '),
    ),
    c.lines.join(''),
  )
  // The one whose check ran to no verdict waits for its re-check, and the checked ones make the next batch.
  assert.equal(stateOf(f.file, 'agents/hung2'), 'queued')
  assert.deepEqual(claim(f).branches, ['agents/v1', 'agents/v2'])
  assert.deepEqual(claim(f).branches, ['agents/hung'])
  // Led by a checked ticket, the same queue gives the checked batch first; a critical one does not change that.
  const checkedFirst = (lead: object) =>
    claim(queueOf(t, [{ branch: 'agents/v0', ...lead }, ...rows]))
  for (const lead of [{}, { priority: 'critical' }])
    assert.deepEqual(checkedFirst(lead).branches, ['agents/v0', 'agents/v1', 'agents/v2'])
  // None of them joins the retest of a red batch.
  for (const preEnqueue of [neverRan, rechecking(neverRan)])
    assert.equal(mayJoinRetest({ branch: 'agents/w', sha: sha(9), preEnqueue }, NO_RECORDS), false)
  // A check that ran to no verdict, and an unchecked ticket re-armed after two failures, still gate alone.
  const solo = (row: object) =>
    claim(queueOf(t, [{ branch: 'agents/x', ...row }, { branch: 'agents/v1' }])).branches
  assert.deepEqual(solo({ preEnqueue: noVerdict }), ['agents/x'])
  assert.deepEqual(solo({ preEnqueue: neverRan, requeues: REARMED }), ['agents/x'])
})

test('tickets whose container suites alone gave way group like checked ones, as many as there are', t => {
  const preEnqueue = { kind: 'containers_left', diagnostic: 'containers_left docker suites: log=x' }
  const noVerdict = (why: string) => ({ kind: 'unverified', diagnostic: `${why} no result` })
  const f = queueOf(t, [
    { branch: 'agents/c1', preEnqueue },
    { branch: 'agents/v' },
    { branch: 'agents/hung', preEnqueue: noVerdict('timeout') },
    { branch: 'agents/setup', preEnqueue: noVerdict('setup') },
    { branch: 'agents/rearmed', preEnqueue, requeues: REARMED },
    { branch: 'agents/c2', preEnqueue },
  ])
  const c = claim(f)
  assert.deepEqual(c.branches, ['agents/c1', 'agents/v', 'agents/c2'], c.lines.join(''))
  assert.deepEqual(c.leads, [], 'no member is set apart as the rider that leaves first')
  for (const branch of ['agents/hung', 'agents/setup', 'agents/rearmed'])
    assert.equal(stateOf(f.file, branch), 'queued')
  // Leading, the re-armed one still gates alone.
  const rearmed = { branch: 'agents/rearmed', preEnqueue, requeues: REARMED }
  assert.deepEqual(claim(queueOf(t, [rearmed, { branch: 'agents/v' }])).branches, [rearmed.branch])
  // The retest of a red batch takes one too, but not the re-armed one.
  const waiting = { branch: 'agents/w', sha: sha(9), preEnqueue }
  assert.equal(mayJoinRetest(waiting, NO_RECORDS), true)
  assert.equal(mayJoinRetest({ ...waiting, requeues: REARMED }, NO_RECORDS), false)
})

test('a critical ticket left queued is never passed by a normal rider', t => {
  const neverRan = { kind: 'unverified', diagnostic: 'unplaced pool_saturated' }
  const noVerdict = { kind: 'unverified', diagnostic: 'timeout pre-enqueue fanout: timed out' }
  const priority = 'critical'
  const f = queueOf(t, [
    { branch: 'agents/v' },
    { branch: 'agents/u1', priority, preEnqueue: neverRan },
    { branch: 'agents/u2', priority, preEnqueue: neverRan },
  ])
  const c = claim(f)
  assert.deepEqual(c.branches, ['agents/u1', 'agents/u2'], c.lines.join(''))
  assert.deepEqual(claim(f).branches, ['agents/v'])

  // A check that ran to no verdict is left queued behind a critical lead too: same order. Checked criticals still group.
  const hung = queueOf(t, [
    { branch: 'agents/v' },
    { branch: 'agents/c1', priority },
    { branch: 'agents/hung', priority, preEnqueue: noVerdict },
    { branch: 'agents/c2', priority },
  ])
  assert.deepEqual(claim(hung).branches, ['agents/c1', 'agents/c2'])
  assert.deepEqual(claim(hung).branches, ['agents/hung'])
  assert.deepEqual(claim(hung).branches, ['agents/v'])

  // Critical tickets ride together, checked or not; the first one decides which normal ones ride with them.
  const both = [
    { branch: 'agents/u1', priority, preEnqueue: neverRan },
    { branch: 'agents/c1', priority },
    { branch: 'agents/v' },
    { branch: 'agents/u3', preEnqueue: neverRan },
  ]
  assert.deepEqual(claim(queueOf(t, both)).branches, ['agents/u1', 'agents/c1', 'agents/u3'])
})
