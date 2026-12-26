/**
 * TP-3 over whole simulated scans (`sim-scan.ts` + `sim-fault.ts`): a seeded multi-worker fault schedule that breaks a
 * planted invariant shrinks to the two faults that matter and replays from its `ksim2_` token; a token of another world
 * is refused.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { CHAOS, labelOf } from './dst-chaos-shared.ts'
import { type ChaosRun, type Fault, simulateChaos } from './sim-fault.ts'
import { createSimTapes, overridesOf, type SimTapes } from './sim-provider.ts'
import { assertSound } from './sim-scan.ts'
import {
  check,
  decodeReplayTokenV2,
  encodeReplayTokenV2,
  runStatefulSim,
  type SimIdentity,
  simIdentityOf,
  type SimTrace,
  type StatefulModel,
} from './stateful-sim.ts'

interface ChaosWorld {
  readonly tapes: SimTapes
  run: ChaosRun | null
}

/** What the planted bug needs (a rate limit and a reset), and one fault that does not matter to it. */
const PLANTED: readonly Fault[] = [
  { kind: 'http', fault: { kind: 'http_429', retryAfter: 'numeric', seconds: 7 } },
  { kind: 'sse', fault: { kind: 'keepalive_comments' } },
  { kind: 'target', fault: 'reset' },
]
const PLANTED_ID = 'inv:planted_reset_meets_rate_limit'

/** The choice site an override key ends in (`fault.model`, `fault.target`, `latency`). */
const siteOf = (key: string): string => key.slice(key.lastIndexOf('\0') + 1)

const chaosModel: StatefulModel<ChaosWorld> = {
  name: 'dst-chaos',
  worldConfig: { twin: 'hardened', seed: CHAOS.seed, faults: PLANTED.map(labelOf) },
  actions: [
    {
      name: 'scan',
      run: async world => {
        const { tapes } = world
        world.run = await simulateChaos({ ...CHAOS, twin: 'hardened', tapes }, PLANTED)
        assertSound(world.run.scan)
        // Each recorded choice is one the shrinker tests with whole scans, so none may be a no-op.
        const chosen = overridesOf(tapes).filter(o => siteOf(o.key).startsWith('fault.'))
        assert.equal(chosen.length, world.run.landed.length, 'every recorded fault choice landed')
        assert.equal(overridesOf(tapes).length, chosen.length, 'only faults are chosen')
      },
    },
  ],
  // Each shrink candidate is a whole scan. Seeded latencies would add one choice per request the scan makes, so only the
  // planted faults are chosen: the shrink costs what `PLANTED` does, however much the product asks.
  setup: replay => ({
    tapes: createSimTapes(CHAOS.seed, {
      ...replay,
      canonicalDefault: replay !== undefined,
      steadyLatency: true,
    }),
    run: null,
  }),
  teardown: () => {},
  overridesOf: world => overridesOf(world.tapes),
  invariants: ({ run }) => {
    const landed = new Set(run?.landed.map(f => f.kind === 'target' && f.fault))
    const limited = run?.landed.some(f => f.kind === 'http') ?? false
    check(!(landed.has('reset') && limited), PLANTED_ID, () => 'a reset met a rate limit')
  },
}

describe('TP-3: a chaos failure is one replayable token', () => {
  const search = { seed: 1n, trials: 1, stepsPerTrial: 1 } as const
  const asIs = { maxShrinkTrials: 0, maxShrinkStalls: 0 } as const
  const id = simIdentityOf(chaosModel) as SimIdentity
  const replay = (token: string) =>
    runStatefulSim(chaosModel, { ...search, replay: token, shrinkBudget: asIs })

  const searchAndShrink = async () => {
    const report = await runStatefulSim(chaosModel, { ...search, replay: null })
    assert.ok(report.kind === 'failed')
    return report
  }
  let shrunk: ReturnType<typeof searchAndShrink> | undefined
  /** The one search of this file: the first case that asks runs it, and either case may run alone. */
  const shrunkReport = () => (shrunk ??= searchAndShrink())

  test('it shrinks to the faults that matter', async t => {
    const report = await shrunkReport()
    t.diagnostic(`shrunk in ${report.shrinkTrials} scans: ${report.token}`)
    assert.equal(report.origin.id, PLANTED_ID)
    assert.match(report.token, /^ksim2_/)
    const kept = report.trace.overrides ?? []
    assert.deepEqual(kept.map(o => siteOf(o.key)).sort(), ['fault.model', 'fault.target'])
  })

  test('its token replays the same failure and is refused by any other world', async () => {
    const report = await shrunkReport()
    const again = await replay(report.token)
    assert.ok(again.kind === 'failed')
    assert.deepEqual(
      [again.origin, again.token, again.trace],
      [report.origin, report.token, report.trace],
    )

    const trace: SimTrace = decodeReplayTokenV2(report.token, id)
    const other = Buffer.alloc(id.modelIdHash.length)
    await assert.rejects(
      replay(encodeReplayTokenV2(trace, { ...id, modelIdHash: other })),
      /model hash mismatch/,
    )
    await assert.rejects(
      replay(encodeReplayTokenV2(trace, { ...id, worldConfigHash: other })),
      /world config hash mismatch/,
    )
    const kept = report.trace.overrides ?? []
    const stale = { key: 'target\0GET /gone\x000\x000\0fault.target', value: 1 }
    await assert.rejects(
      replay(encodeReplayTokenV2({ ...trace, overrides: [...kept, stale] }, id)),
      { message: /^sim:stale_override/ },
    )
  })
})
