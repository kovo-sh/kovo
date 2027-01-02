/**
 * Which render settles as the clean twin of a stored `browser_exec` probe when the round holds both the script's `control`
 * visit and the host's own pre-write render (`judgeCleanPages`), driven through the real settlement and kernel:
 *   - a control that hit a silent `404` (the page did not exist yet) yields to a served, silent host twin;
 *   - a twin that fired rejects the round, and two error pages never confirm (0 FP).
 * Only the Chromium page is a double (the external browser process edge).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { liveRound } from './helpers/live-witness-round.ts'

type Round = NonNullable<Parameters<typeof liveRound>[3]>
type Control = Omit<NonNullable<Round['manualTwin']>, 'persona' | 'when'>

const MISSING = { at: { status: 404 } } as const
/** A host twin of the probe's own document, and one of a same-template sibling page. */
const HOST_TWINS = [{}, { doc: '/feed?item=1' }] as const

/** Bob's `control` visit, alice's planting write, then bob's executing manual (or live) probe. */
const settle = async (probe: 'manual' | 'live', control: Control, host: Round) => {
  const manualTwin = { persona: 'bob', when: 'before_write', ...control } as const
  const manualProbe = probe === 'manual' ? { manualProbe: { persona: 'bob', calls: 1 } } : {}
  const viewer = probe === 'manual' ? [] : 'bob'
  return (await liveRound(viewer, 1, undefined, { ...host, manualTwin, ...manualProbe })).out
}
type Outcome = Awaited<ReturnType<typeof settle>>
const assertRejected = (out: Outcome, reasonCode: string, label: string) =>
  assert.deepEqual([out.confirmed, out.reasonCode], [false, reasonCode], `${label}: ${out.hint}`)

describe('a silent 404 control beside a host pre-write twin', () => {
  for (const twinAt of HOST_TWINS)
    for (const probe of ['manual', 'live'] as const) {
      const label = `${probe} probe, host twin ${JSON.stringify(twinAt)}`

      it(`TP twin: yields to the served, silent host twin (${label})`, async () => {
        const out = await settle(probe, MISSING, { twinAt })
        assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
        const navigations = out.receipt?.['navigationIds']
        assert.ok(Array.isArray(navigations))
        assert.equal(navigations[1], 'r1:1:sweep:control')
      })

      it(`clean twin: a host twin that fired rejects (${label})`, async () => {
        const out = await settle(probe, MISSING, { twin: 'fired', twinAt })
        assertRejected(out, 'clean_twin_fired', label)
      })

      it(`clean twin: two error pages prove nothing (${label})`, async () => {
        const out = await settle(probe, MISSING, { twinAt: { ...twinAt, status: 404 } })
        assertRejected(out, 'clean_twin_unserved', label)
      })
    }
})

describe('a control that fired', () => {
  it('clean twin: always beats a silent host twin, on a served or an error page', async () => {
    for (const twinAt of HOST_TWINS)
      for (const probe of ['manual', 'live'] as const)
        for (const at of [{}, MISSING.at]) {
          const out = await settle(probe, { calls: 1, at }, { twinAt })
          const label = `${probe} ${JSON.stringify([twinAt, at])}`
          assert.equal(out.confirmed, false, label)
          if (!('status' in at)) assertRejected(out, 'clean_twin_fired', label)
        }
  })
})

describe('a served, silent control', () => {
  it('TP twin: still confirms beside a silent host twin that hit an error page', async () => {
    for (const probe of ['manual', 'live'] as const) {
      const out = await settle(probe, {}, { twinAt: MISSING.at })
      assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
    }
  })
})
