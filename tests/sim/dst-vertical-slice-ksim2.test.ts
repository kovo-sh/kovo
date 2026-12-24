/**
 * The `ksim2_` replay token over whole simulated scans (`sim-scan.ts`): a scan's drawn choices replay its schedule, and a
 * planted scan failure shrinks to its one fault. Split from `dst-vertical-slice.test.ts` because every shrink trial is a
 * full scan, and scans cannot overlap in one process.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { isDeepStrictEqual } from 'node:util'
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

  type Forced = ReadonlyMap<string, number>
  interface ScanWorld {
    readonly tapes: SimTapes
    /** This world's one scan: a later call returns the first one's result. */
    readonly run: () => Promise<SimScan>
    /** Set once a case has seen the scan finish. */
    scan: SimScan | null
  }
  const createWorld = (forced?: Forced): ScanWorld => {
    const tapes = createSimTapes(
      options.seed,
      forced === undefined ? {} : { forced, canonicalDefault: true },
    )
    let running: Promise<SimScan> | undefined
    return { tapes, run: () => (running ??= scan({ ...options, tapes })), scan: null }
  }
  const forcedOf = (world: ScanWorld): Forced =>
    new Map(overridesOf(world.tapes).map(o => [o.key, o.value]))

  /**
   * The two worlds both cases start from: the seeded one, and the canonical one with every choice the seed drew forced.
   * Each is scanned once per file. Every other world, the token's replays included, is always scanned afresh.
   */
  const seededWorld = createWorld()
  let forcedWorld: ScanWorld | undefined
  /** Needs the seeded scan to have finished: only then are its choices drawn. */
  const everyChoiceForced = (): ScanWorld => (forcedWorld ??= createWorld(forcedOf(seededWorld)))

  test('forcing the drawn choices over a canonical world replays the seeded schedule', async () => {
    const seeded = await seededWorld.run()
    const forced = forcedOf(seededWorld)
    assert.ok([...forced.keys()].some(key => key.startsWith('target\0')))
    assert.ok([...forced.keys()].some(key => key.endsWith('\0fault.model')))
    const replayed = everyChoiceForced()
    assert.deepEqual(scheduleOf(await replayed.run()), scheduleOf(seeded))
    assert.deepEqual(overridesOf(replayed.tapes), overridesOf(seededWorld.tapes))
  })

  test('a planted scan failure shrinks to its one fault and replays from the token', async () => {
    const model: StatefulModel<ScanWorld> = {
      name: 'dst-scan',
      worldConfig: { seed: options.seed, twin: options.twin, faults: 'model requests 1-4: 429' },
      actions: [
        {
          name: 'scan',
          run: async world => void (world.scan = await world.run()),
        },
      ],
      setup: replay => {
        if (replay === undefined) return seededWorld
        return isDeepStrictEqual(replay.forced, forcedOf(seededWorld))
          ? everyChoiceForced()
          : createWorld(replay.forced)
      },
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
