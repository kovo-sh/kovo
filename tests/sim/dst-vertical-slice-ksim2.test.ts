/**
 * The `ksim2_` replay token over whole simulated scans (`sim-scan.ts`): a scan's drawn choices replay its schedule, and a
 * planted scan failure shrinks to its one fault. Split from `dst-vertical-slice.test.ts` because every shrink trial is a
 * full scan, and scans cannot overlap in one process.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { FaultPlan } from '../../scripts/lib/synth-llm/types.ts'
import { createSimTapes, overridesOf, type SimProfile, type SimTapes } from './sim-provider.ts'
import { assertSound, type SimScan, type SimScanOptions, simulateScan } from './sim-scan.ts'
import { check, runStatefulSim, type SimReport, type StatefulModel } from './stateful-sim.ts'

const RATE_LIMITED: FaultPlan = {
  http: { kind: 'http_429', retryAfter: 'numeric', seconds: 7 },
}

/** Run one scan and hold it to the invariants every simulated scan owes, whatever its schedule. */
async function scan(options: SimScanOptions): Promise<SimScan> {
  const s = await simulateScan(options)
  assertSound(s)
  return s
}

/** Everything a seed decides; ids minted by the store and the kernel are random by design and absent here. */
const scheduleOf = (s: SimScan) => ({
  timers: s.runtime.trace(),
  target: s.targetRequests,
  model: s.modelRequests,
  events: s.events.map(e => `${e.atMs} ${e.kind}`),
  confirmed: s.confirmedRows,
  stopReason: s.stopReason,
})

const at = (s: SimScan, kind: string): number[] =>
  s.events.filter(e => e.kind === kind).map(e => e.atMs)

const only = <T>(items: readonly T[], what: string): T => {
  assert.equal(items.length, 1, `exactly one ${what}`)
  return items[0]!
}

function assertFailed(report: SimReport): asserts report is Extract<SimReport, { kind: 'failed' }> {
  assert.equal(report.kind, 'failed')
}

describe('ksim2 over whole scans', () => {
  /** Any of the first four model requests may be rate limited. */
  const flaky: SimProfile = {
    id: 'p1',
    fault: (n, pick) => (n <= 4 && pick(2) === 1 ? RATE_LIMITED : undefined),
  }
  const options: SimScanOptions = {
    seed: 3,
    twin: 'vulnerable',
    profiles: [flaky],
    budgetUsd: 5,
    maxDurationMs: 600_000,
  }

  test('forcing the drawn choices over a canonical world replays the seeded schedule', async () => {
    const tapes = createSimTapes(options.seed)
    const seeded = await scan({ ...options, tapes })
    const forced = new Map(overridesOf(tapes).map(o => [o.key, o.value]))
    assert.ok([...forced.keys()].some(key => key.startsWith('target\0')))
    assert.ok([...forced.keys()].some(key => key.endsWith('\0fault.model')))
    const replayed = createSimTapes(options.seed, { forced, canonicalDefault: true })
    assert.deepEqual(scheduleOf(await scan({ ...options, tapes: replayed })), scheduleOf(seeded))
    assert.deepEqual(overridesOf(replayed), overridesOf(tapes))
  })

  test('a planted scan failure shrinks to its one fault and replays from the token', async () => {
    interface ScanWorld {
      readonly tapes: SimTapes
      scan: SimScan | null
    }
    const model: StatefulModel<ScanWorld> = {
      name: 'dst-scan',
      worldConfig: { seed: options.seed, twin: options.twin, faults: 'model requests 1-4: 429' },
      actions: [
        {
          name: 'scan',
          run: async world => void (world.scan = await scan({ ...options, tapes: world.tapes })),
        },
      ],
      setup: replay => ({
        tapes: createSimTapes(options.seed, { ...replay, canonicalDefault: replay !== undefined }),
        scan: null,
      }),
      teardown: () => {},
      overridesOf: world => overridesOf(world.tapes),
      invariants: world => {
        const waits = world.scan === null ? [] : at(world.scan, 'v9.option7.provider_retry_after')
        check(waits.length === 0, 'inv:planted_never_rate_limited', () => `${waits.length} wait(s)`)
      },
    }
    const search = { seed: 1n, trials: 1, stepsPerTrial: 1 } as const
    const report = await runStatefulSim(model, { ...search, replay: null })
    assertFailed(report)
    assert.equal(report.origin.id, 'inv:planted_never_rate_limited')
    const kept = only(report.trace.overrides ?? [], 'kept override')
    assert.match(kept.key, /^latency\0p1\0[1-4]\x000\0fault\.model$/)
    assert.equal(kept.value, 1)
    const again = await runStatefulSim(model, {
      ...search,
      replay: report.token,
      shrinkBudget: { maxShrinkTrials: 0, maxShrinkStalls: 0 },
    })
    assertFailed(again)
    assert.deepEqual([again.origin, again.token], [report.origin, report.token])
  })
})
