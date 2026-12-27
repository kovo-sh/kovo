/**
 * The silence of a live `user.newPage()` page is never evidence: the page closes when its script returns, so the host
 * never waited for a call it would have made after load. Real lease attestation, arm context, settlement and kernel
 * (`helpers/live-witness-round.ts`).
 *   - a silent `probe` page never settles as a refutation;
 *   - a silent `control` page never confirms as the clean twin, nor hides what the host's own pre-write twin saw;
 *   - beside a settled, silent host twin the same script still confirms.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { liveRound } from './helpers/live-witness-round.ts'

const SILENT = { calls: 0 }
/** The host twin rendered another record of the probe's route: a same-template stand-in, not its own document. */
const STAND_IN = { doc: '/feed?item=1' }
const verdictOf = ({ out }: Awaited<ReturnType<typeof liveRound>>) =>
  [out.confirmed, out.reasonCode] as const

describe('a silent live control page', () => {
  it('never confirms on its own: the host saw no settled clean twin', async () => {
    const round = await liveRound('bob', 1, undefined, { twin: 'missing', controlPage: SILENT })
    assert.deepEqual(verdictOf(round), [false, 'browser_exec_twin_hydration_unsettled'])
  })

  it('never masks a host stand-in twin that fired before the write', async () => {
    const opts = { twin: 'fired', twinAt: STAND_IN, controlPage: SILENT } as const
    assert.deepEqual(verdictOf(await liveRound('bob', 1, undefined, opts)), [
      false,
      'clean_twin_fired',
    ])
  })

  it('leaves a settled, silent host twin in the slot: the round confirms', async () => {
    for (const twinAt of [{}, STAND_IN]) {
      const { out } = await liveRound('bob', 1, undefined, { twinAt, controlPage: SILENT })
      assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
      assert.deepEqual(out.receipt?.['navigationIds'], ['r1:1:live:2', 'r1:1:sweep:control'])
    }
  })
})

describe('a live control page that called the binding', () => {
  it('holds the clean-twin slot over a silent host twin', async () => {
    const fired = await liveRound('bob', 1, undefined, { controlPage: { calls: 1 } })
    assert.deepEqual(verdictOf(fired), [false, 'clean_twin_fired'])
    const refused = await liveRound('bob', 1, undefined, { controlPage: { calls: 0, rejected: 1 } })
    assert.deepEqual(verdictOf(refused), [false, 'browser_exec_twin_hydration_unsettled'])
  })
})

describe('a silent live probe page with no sweep to judge instead', () => {
  const unswept = { viewerArm: 'probe', settleSweep: 'unavailable' } as const
  it('settles as never observed settled, whichever clean twin the round has', async () => {
    for (const twin of [{}, { twin: 'missing', controlPage: SILENT }] as const) {
      const round = await liveRound('bob', 0, undefined, { ...unswept, ...twin })
      assert.deepEqual(verdictOf(round), [false, 'browser_exec_probe_hydration_unsettled'])
    }
  })

  it('an executing one still confirms', async () => {
    const { out } = await liveRound('bob', 1, undefined, unswept)
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
  })
})
