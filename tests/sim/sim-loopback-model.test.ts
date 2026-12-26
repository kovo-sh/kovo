/**
 * Gate G2: can the real-socket Synth-LLM server on a scan's virtual clock replace the in-process `fetch` lane?
 *
 *   - Every fault that answers at once settles: whole scans with no `sim:foreign_async`, a repeat run identical.
 *   - Every fault that stalls the server does not. The stall waits for virtual time, virtual time waits for quiescence,
 *     and the open connection is in-flight I/O until the stall ends. The in-process lane has no connection to wait on.
 *
 * So both lanes stay. `KOVO_G2_SEEDS=50` runs the gate's 100 scans; the default is one seed per fault family.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { scriptedPolicy } from '../../scripts/lib/synth-llm/replay-policies.ts'
import type { SynthClock } from '../../scripts/lib/synth-llm/server.ts'
import type { FaultPlan } from '../../scripts/lib/synth-llm/types.ts'
import { type LoopbackModel, openLoopbackModel } from './sim-loopback-edge.ts'
import { inProcessModel, modelClockOf, type SimModel } from './sim-provider.ts'
import { createSimRuntime } from './sim-runtime.ts'
import { assertSound, type SimScan, simulateScan } from './sim-scan.ts'

/** Stall-free fault families, by the lead profile's `n`-th request. */
const FAMILIES: readonly (readonly [string, (n: number) => FaultPlan | undefined])[] = [
  ['clean', () => undefined],
  ['6-drop burst', n => (n <= 6 ? { sse: { kind: 'tcp_reset' } } : undefined)],
  [
    'rate limit',
    n => (n === 2 ? { http: { kind: 'http_429', retryAfter: 'date', seconds: 7 } } : undefined),
  ],
  ['truncated stream', n => (n === 3 ? { sse: { kind: 'incomplete_truncated' } } : undefined)],
]
const SEEDS = Number(process.env['KOVO_G2_SEEDS'] ?? FAMILIES.length)

const scheduleOf = (s: SimScan) => ({
  trace: s.runtime.trace(),
  target: s.targetRequests,
  model: s.modelRequests,
  events: s.events.map(e => `${e.atMs} ${e.kind}`),
  confirmed: s.confirmedRows,
})

/** One scan whose model is a real `127.0.0.1` listener on the scan's own clock. */
async function socketScan(seed: number, fault: (n: number) => FaultPlan | undefined) {
  await using cleanup = new AsyncDisposableStack()
  const scan = await simulateScan({
    ...{ seed, twin: 'vulnerable', budgetUsd: 5, maxDurationMs: 3_600_000 },
    profiles: [{ id: 'lead', fault }],
    openModel: async clock => cleanup.use(await openLoopbackModel(clock)),
  })
  assertSound(scan)
  return scan
}

describe('G2: the real-socket model on the virtual clock', () => {
  for (let seed = 1; seed <= SEEDS; seed += 1) {
    const [family, fault] = FAMILIES[(seed - 1) % FAMILIES.length]!
    test(`seed ${seed} (${family}): settles with no foreign async, twice alike`, async () => {
      const first = await socketScan(seed, fault)
      assert.ok(first.confirmedRows.length > 0, 'the scan proved something')
      assert.deepEqual(scheduleOf(await socketScan(seed, fault)), scheduleOf(first))
    })
  }

  const STALL_MS = 5_000
  /** Turns after which a quiescent process would have settled many times over (it takes 8 idle ones). */
  const FROZEN_TURNS = 1_000
  const stalls: readonly FaultPlan[] = [
    { http: { kind: 'ttfb_stall', ms: STALL_MS } },
    { sse: { kind: 'idle_stall', ms: STALL_MS } },
  ]

  interface Frozen {
    readonly atMs: number
    readonly resources: readonly string[]
  }

  /**
   * Read one reply stalled by `plan` and return when it ended. If virtual time stops passing once the stall has begun,
   * `onFrozen` is told and must release the connection.
   */
  async function stalledReply(
    plan: FaultPlan,
    open: (clock: SynthClock) => SimModel | Promise<SimModel>,
    onFrozen: (frozen: Frozen) => Promise<void>,
  ): Promise<number> {
    const runtime = createSimRuntime(1)
    const clock = modelClockOf(runtime)
    let stalledAtTurn: number | null = null
    const model = await open({
      ...clock,
      sleep: ms => {
        stalledAtTurn = runtime.stats().busyTurns
        return clock.sleep(ms)
      },
    })
    const reply = { kind: 'text', text: 'late', label: 'late', faults: plan } as const
    model.sessions.registerSession('lead', { policy: scriptedPolicy([reply]), seed: 1 })
    // Armed before the run, so the runtime counts it as part of the baseline and not as foreign.
    const watch = setInterval(() => {
      if (stalledAtTurn === null || runtime.stats().busyTurns - stalledAtTurn < FROZEN_TURNS) return
      clearInterval(watch)
      void onFrozen({
        atMs: runtime.monotonicNow(),
        resources: process.getActiveResourcesInfo(),
      })
    })
    try {
      await runtime.run(async () => {
        const body = JSON.stringify({ model: 'm', stream: true, input: 'go' })
        const url = 'http://model.invalid/s/lead/v1/responses'
        // A released connection fails the read; when it ended is what counts.
        await model
          .send(url, { method: 'POST', body })
          .then(res => res.text())
          .catch(() => undefined)
      })
      return runtime.monotonicNow()
    } finally {
      clearInterval(watch)
    }
  }

  for (const plan of stalls) {
    const kind = plan.http?.kind ?? plan.sse?.kind
    test(`${kind}: passes in-process, and never over a socket`, async () => {
      const endedAt = await stalledReply(plan, inProcessModel, () =>
        Promise.reject(new Error('the in-process lane froze')),
      )
      assert.equal(endedAt, STALL_MS)

      let lane: LoopbackModel | undefined
      let frozen: Frozen | undefined
      await stalledReply(
        plan,
        async clock => (lane = await openLoopbackModel(clock)),
        async seen => {
          frozen = seen
          await lane![Symbol.asyncDispose]()
        },
      )
      assert.equal(frozen?.atMs, 0, 'virtual time never moved')
      assert.ok(frozen.resources.includes('TCPSocketWrap'), `held by ${frozen.resources}`)
    })
  }
})
