/**
 * Critical lane never-reject contract (scripts/lib/merge-train-critical-lane.mts): every io call of the lane runs
 * inside one try boundary, so a throw from any of them resolves the lane with a typed `fault` outcome, logged as
 * `CRITICAL_LANE fault`, and the claimed critical ticket is released back to `queued` (never landed, never marked
 * failed by the lane). Hermetic stub io over an in-memory ticket table; no git, no network.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  type CriticalLaneIo,
  criticalLaneFaultRecord,
  criticalLaneStatusLines,
  runCriticalLane,
} from '../scripts/lib/merge-train-critical-lane.mts'

interface Ticket {
  readonly branch: string
  readonly sha: string
  readonly priority: string
}
interface Summary {
  readonly results: readonly { branch: string; status: string; sha?: string }[]
}
type Stage = Exclude<keyof CriticalLaneIo<Ticket, Summary, null>, 'pollMs'>

const FIX: Ticket = { branch: 'agents/fix', sha: 'f'.repeat(40), priority: 'critical' }
const HEAD: readonly Ticket[] = [{ branch: 'agents/a', sha: 'a'.repeat(40), priority: 'normal' }]

/** Stub io whose `stage` throws on its `nth` call (1-based); `state` is the critical ticket's queue state. */
function harness(stage: Stage | null, nth = 1, alsoThrow: Stage | null = null) {
  let state: 'queued' | 'in_flight' | 'landed' | 'failed' = 'queued'
  const logs: string[] = []
  const calls = new Map<Stage, number>()
  const hit = (s: Stage) => {
    const n = (calls.get(s) ?? 0) + 1
    calls.set(s, n)
    if ((s === stage && n === nth) || s === alsoThrow) throw new Error(`boom:${s}#${n}`)
  }
  const io: CriticalLaneIo<Ticket, Summary, null> = {
    criticalClaimable: () => (hit('criticalClaimable'), state === 'queued'),
    claimCritical: () => {
      hit('claimCritical')
      if (state !== 'queued') return []
      state = 'in_flight'
      return [FIX]
    },
    stack: () => (hit('stack'), null),
    runPass: async () => {
      hit('runPass')
      return {
        s: { results: [{ branch: FIX.branch, status: 'MERGED', sha: 'b'.repeat(40) }] },
        gate: 'stacked',
      }
    },
    settle: (_c, s) => {
      hit('settle')
      if (state === 'in_flight') state = s.results[0].status === 'MERGED' ? 'landed' : 'failed'
    },
    release: () => {
      hit('release')
      if (state === 'in_flight') state = 'queued'
    },
    redLocked: () => (hit('redLocked'), false),
    record: () => hit('record'),
    now: () => (hit('now'), 1_000),
    pollMs: 1,
    log: line => (hit('log'), logs.push(line)),
  }
  return { io, logs, state: () => state }
}

/** The head settles right after the lane gated stacked on it (the original `stack` runs first, throws included). */
async function run(h: ReturnType<typeof harness>) {
  let settleHead = (): void => {}
  const headSettled = new Promise<void>(res => (settleHead = res))
  const stack: typeof h.io.stack = claims => {
    const stacked = h.io.stack(claims)
    settleHead()
    return stacked
  }
  return runCriticalLane(HEAD, headSettled, new Set(HEAD.map(c => c.branch)), { ...h.io, stack })
}

const unhandled: unknown[] = []
process.on('unhandledRejection', err => unhandled.push(err))

// Every io call a throw can come from before the claim is settled: the ticket goes back to `queued`.
const PRE_SETTLE: readonly [Stage, number, boolean][] = [
  ['redLocked', 1, false],
  ['criticalClaimable', 1, false],
  ['claimCritical', 1, false],
  ['now', 1, true],
  ['log', 1, true], // CRITICAL_LANE start
  ['record', 1, true], // start record
  ['stack', 1, true], // stacked gate on the head's candidate
  ['runPass', 1, true],
  ['settle', 1, true],
]

for (const [stage, nth, claimed] of PRE_SETTLE) {
  test(`${stage} throws -> lane resolves with a fault, ticket stays queued`, async () => {
    const h = harness(stage, nth)
    const end = await run(h)
    assert.equal(end.kind, 'fault')
    assert.ok(end.kind === 'fault' && end.error.includes(`boom:${stage}#${nth}`))
    assert.equal(end.kind === 'fault' && end.released, claimed ? 1 : 0)
    assert.equal(end.kind === 'fault' && end.branch, claimed ? FIX.branch : '-')
    assert.equal(h.state(), 'queued', 'never landed, never marked failed')
    assert.ok(
      h.logs.some(l => l.startsWith(`CRITICAL_LANE fault branch=${claimed ? FIX.branch : '-'} `)),
    )
    assert.ok(!h.logs.some(l => l.startsWith('CRITICAL_LANE land ')))
  })
}

// After settle the pass verdict stands (the lane neither re-lands nor re-fails it); nothing is still held.
for (const [stage, nth] of [
  ['now', 2],
  ['log', 2], // CRITICAL_LANE land
  ['record', 2], // land record
] as const) {
  test(`${stage} #${nth} throws after settle -> fault, settled verdict stands, nothing released`, async () => {
    const h = harness(stage, nth)
    const end = await run(h)
    assert.equal(end.kind, 'fault')
    assert.equal(end.kind === 'fault' && end.released, 0)
    assert.equal(h.state(), 'landed', 'the pass itself landed; the lane fault does not touch it')
  })
}

test('release throws during the fault boundary -> still resolves, reports both errors, ticket in_flight', async () => {
  const h = harness('runPass', 1, 'release')
  const end = await run(h)
  assert.equal(end.kind, 'fault')
  assert.ok(end.kind === 'fault' && /boom:runPass#1; release: boom:release#1/.test(end.error))
  assert.equal(end.kind === 'fault' && end.released, 0)
  assert.equal(
    h.state(),
    'in_flight',
    'unreleased claim: re-claimed by the next cycle, never landed/failed',
  )
})

test('branch_in_cycle release throws -> fault outcome, never rejects', async () => {
  const h = harness(null, 1, 'release')
  const headSettled = new Promise<void>(res => setTimeout(res, 200).unref())
  const end = await runCriticalLane(
    HEAD,
    headSettled,
    new Set([...HEAD.map(c => c.branch), FIX.branch]),
    h.io,
  )
  assert.equal(end.kind, 'fault')
  assert.equal(h.state(), 'in_flight')
})

test('log throws on every call (fault line included) -> lane still resolves; line goes to stderr', async () => {
  const h = harness(null, 1, 'log')
  const writes: string[] = []
  const orig = process.stderr.write.bind(process.stderr)
  process.stderr.write = ((chunk: string | Uint8Array) => (
    writes.push(String(chunk)),
    true
  )) as typeof orig
  try {
    const end = await run(h)
    assert.equal(end.kind, 'fault')
  } finally {
    process.stderr.write = orig
  }
  assert.ok(
    writes.some(w => w.startsWith('CRITICAL_LANE fault branch=agents/fix released=1 ')),
    writes.join(''),
  )
  assert.equal(h.state(), 'queued')
})

test('no io throw -> lane ends normally after landing the critical ticket', async () => {
  const h = harness(null)
  const end = await run(h)
  assert.deepEqual(end, { kind: 'ended' })
  assert.equal(h.state(), 'landed')
  assert.ok(
    h.logs.some(l =>
      /^CRITICAL_LANE land branch=agents\/fix status=MERGED .* gate=stacked /.test(l),
    ),
  )
})

test('the critical pass runs only after the head settled (never lands beside the head)', async () => {
  const h = harness(null)
  let headDone = false
  const order: string[] = []
  const runPass = h.io.runPass
  const io = {
    ...h.io,
    stack: () => (order.push(`stack head=${headDone}`), null),
    runPass: (c: readonly Ticket[], k: null) => (
      order.push(`pass head=${headDone}`),
      runPass(c, k)
    ),
  }
  const headSettled = new Promise<void>(res =>
    setTimeout(() => ((headDone = true), res()), 60).unref(),
  )
  const end = await runCriticalLane(HEAD, headSettled, new Set(HEAD.map(c => c.branch)), io)
  assert.deepEqual(end, { kind: 'ended' })
  assert.deepEqual(order, ['stack head=false', 'pass head=true'])
})

test('no unhandled rejection escaped any lane run', async () => {
  await new Promise(res => setImmediate(res))
  assert.deepEqual(unhandled, [])
})

test('a lane fault is persisted to the --status record, never dropped (pmr-8b90649137ae)', async () => {
  const h = harness('runPass', 1)
  const end = await run(h)
  assert.equal(end.kind, 'fault')
  if (end.kind !== 'fault') return
  const rec = criticalLaneFaultRecord(end, '2026-12-13T00:00:00.000Z')
  assert.deepEqual(rec.fault, {
    branch: end.branch,
    error: end.error,
    released: 1,
    at: '2026-12-13T00:00:00.000Z',
  })
  const [line] = criticalLaneStatusLines(rec)
  assert.match(
    line!,
    /^ {2}CRITICAL_LANE fault branch=\S+ released=1 at=\S+ reason=".*boom:runPass#1/,
  )
})
