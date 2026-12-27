/**
 * The silence of a live `user.newPage()` page is never evidence: the page closes when its script returns, so the host
 * never waited for a call it would have made after load. Real lease attestation, arm context, settlement and kernel
 * (`helpers/live-witness-round.ts`).
 *   - a silent `probe` page never settles as a refutation;
 *   - a silent `control` page never confirms as the clean twin, nor hides what the host's own pre-write twin saw;
 *   - beside a settled, silent host twin the same script still confirms.
 *   - the reject names what the host saw of that control: no host twin, refused binding calls, or a visit never settled.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { twinHydrationUnsettledHint } from '../src/server/verify/coding-prove/prove-browser-exec-twin-controls.ts'
import type { BrowserAttestationRecord } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { FEED, liveRound } from './helpers/live-witness-round.ts'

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

describe('the hint of an unsettled clean twin names its cause', () => {
  const REJECT = [false, 'browser_exec_twin_hydration_unsettled'] as const
  /** The v1 script members a hint must never send the model back to. */
  const RETIRED = /kovo\.(http|bind|prove|diff|browser)\b|browser\.visit/

  it('a live page with no host twin: have the viewer GET the exact URL before planting', async () => {
    const round = await liveRound('bob', 1, undefined, { twin: 'missing', controlPage: SILENT })
    assert.deepEqual(verdictOf(round), REJECT)
    const hint = round.out.hint ?? ''
    assert.ok(hint.includes(`user.fetch('${FEED}')`), hint)
    assert.match(hint, /as 'bob'/)
    assert.match(hint, /no settled pre-write render/)
    assert.doesNotMatch(hint, RETIRED)
  })

  it('refused binding calls: the control page is not clean', async () => {
    const controlPage = { calls: 0, rejected: 2 }
    const round = await liveRound('bob', 1, undefined, { controlPage })
    assert.deepEqual(verdictOf(round), REJECT)
    const hint = round.out.hint ?? ''
    assert.match(hint, /called the host execution binding 2 time\(s\)/)
    assert.doesNotMatch(hint, /user\.fetch/)
    assert.doesNotMatch(hint, RETIRED)
  })

  it('a visit that never settled: its outcome, never the GET advice', () => {
    const nav = { rejectedAttempts: 0, callbackCount: 0, persona: 'bob', navigatedUrls: [FEED] }
    const probe = {
      ...nav,
      attestationNonce: 'n'.repeat(16),
    } as unknown as BrowserAttestationRecord
    const outcomes = [
      { kind: 'budget_exhausted', cycles: 1, inflightRequests: 2, elapsedMs: 900 },
      { kind: 'dom_idle_network_unobserved', cycles: 1, reason: 'test', elapsedMs: 900 },
      { kind: 'unreadable', reason: 'test', elapsedMs: 900 },
    ] as const
    for (const hydration of outcomes) {
      const hint = twinHydrationUnsettledHint({ ...probe, hydration }, { probe, storedWrite: true })
      assert.match(hint, new RegExp(`never settled \\(${hydration.kind} after 900ms\\)`))
      assert.doesNotMatch(hint, /user\.fetch/)
      assert.doesNotMatch(hint, RETIRED)
    }
  })

  it('a live control of a URL-delivered payload is never told to plant', () => {
    const live = { rejectedAttempts: 0, callbackCount: 0, hydration: null } as unknown
    const twin = live as BrowserAttestationRecord
    const hint = twinHydrationUnsettledHint(twin, { probe: twin, storedWrite: false })
    assert.match(hint, /one page\.goto\(/)
    assert.doesNotMatch(hint, /planting write/)
    assert.doesNotMatch(hint, RETIRED)
  })
})
