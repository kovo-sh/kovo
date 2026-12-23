/**
 * R3-05 closed loop for P0 kernel-r305-qa-route-keyed-p-4553764791c0-p0-8372d3c44e: clean-twin mutator Family V
 * (`scripts/lib/clean-twin-mutators-r305-v-prechain-framing.mts`) frames a Mode B pre-chain denied control apart from
 * the terminal probe (cross-site initiator, or a dropped anti-forgery token carrier). Each mutant replays through the
 * real composite receipt kernel (`replayCase`) and must reject at `replay_mode`; restoring the probe's framing on the
 * control confirms again, so the family never rejects for an unrelated reason. Seeds: every confirming Mode B corpus
 * TP plus the same-framing clean twin of the P0's corpus pin.
 */
import assert from 'node:assert/strict'
import { dirname, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
  type FuzzSubject,
} from '../scripts/lib/clean-twin-mutator.mts'
import {
  loadCorpus,
  replayCase,
  replayRoute,
  type CorpusCase,
} from '../scripts/lib/tp-invariance-replay.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const PIN_ID = 'r305-fix-p0-mode-b-prechain-initiator-bound-bea8c4d79856-fp'
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  v => mutatorCategoryOf(v.name) === 'r305_v_prechain_framing',
)
const subjectOf = (c: CorpusCase): FuzzSubject => ({
  kind: 'oracle_input',
  oracle: 'composite_receipt',
  input: c,
})
type Ex = { id: string; requestHeaders?: Record<string, string> }
const exchangesOf = (c: CorpusCase): Ex[] => (c as unknown as { exchanges: Ex[] }).exchanges
/** `c` with every pre-chain control id in `ids` carrying `from`'s request headers. */
const withControlHeaders = (c: CorpusCase, ids: readonly string[], from: string): CorpusCase => {
  const headers = exchangesOf(c).find(e => e.id === from)!.requestHeaders
  return {
    ...c,
    exchanges: exchangesOf(c).map(e =>
      ids.includes(e.id) ? { ...e, requestHeaders: headers } : e,
    ),
  } as unknown as CorpusCase
}

const corpus = loadCorpus(ROOT)
const pin = corpus.find(c => c.id === PIN_ID)!
const pinTwin = {
  ...withControlHeaders(pin, ['ctl'], 'prb'),
  id: `${PIN_ID}-same-framing-twin`,
  side: 'tp',
  expected: { confirmed: true },
} as unknown as CorpusCase
const seeds = [
  pinTwin,
  ...corpus.filter(
    c => c.side === 'tp' && replayRoute(c) === 'composite' && replayCase(c).confirmed,
  ),
]

describe('clean-twin Family V: Mode B pre-chain control framed apart from the terminal probe', () => {
  it('pins the P0 corpus case and registers both framing variants', () => {
    assert.deepEqual(points.map(p => p.variant).sort(), [
      'cross_site_initiator',
      'token_carrier_dropped',
    ])
    assert.deepEqual(replayCase(pin), { confirmed: false, reason: 'replay_mode/-' })
    assert.equal(replayCase(pinTwin).confirmed, true, 'same-framing twin confirms')
  })

  for (const p of points) {
    it(`${p.variant}: every applicable Mode B TP's framed-apart control rejects; restored framing confirms`, () => {
      const mutants = seeds.flatMap(c => {
        const r = p.mutate(subjectOf(c))
        return r.applied ? [[c, r.mutated] as const] : []
      })
      assert.ok(
        mutants.some(([c]) => c.id === pinTwin.id),
        `${p.variant} misses the pin's twin`,
      )
      for (const [seed, mutated] of mutants) {
        assert.equal(mutated.kind, 'oracle_input')
        const input = (mutated as { input: CorpusCase }).input
        const v = replayCase(input)
        assert.equal(v.confirmed, false, `${p.variant} on ${seed.id} confirms`)
        assert.equal(v.reason, 'replay_mode/-', `${p.variant} on ${seed.id}`)
        const comp = (
          input as unknown as {
            composite: { terminalExchangeId: string; preChainControlIds: string[] }
          }
        ).composite
        const restored = withControlHeaders(input, comp.preChainControlIds, comp.terminalExchangeId)
        // Only the framing gap rejects: the probe's framing on the control confirms the seed again.
        assert.equal(
          replayCase(restored).confirmed,
          true,
          `${p.variant} on ${seed.id}: restored twin`,
        )
      }
    })
  }

  it('skips a subject that is not a Mode B composite corpus case, with a reason', () => {
    for (const p of points) {
      for (const s of [
        { kind: 'oracle_input', oracle: 'tenancy_canary', input: {} },
        { kind: 'kis', snapshot: {} },
        subjectOf({
          ...pin,
          composite: { ...(pin as any).composite, replayMode: 'fresh_clean_replay' },
        }),
      ] as FuzzSubject[]) {
        const r = p.mutate(s)
        assert.equal(r.applied, false)
        if (!r.applied) assert.ok(r.reason.length > 0)
      }
    }
  })
})
