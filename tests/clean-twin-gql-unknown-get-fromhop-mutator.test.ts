/**
 * R3-05 closed loop for P0 kernel-r305-qa-kc-r2a-kernel-2f4e586de179-p0-8f338338a1: clean-twin mutator Family AD
 * (`scripts/lib/clean-twin-mutators-r305-ad-gql-unknown-get-fromhop.mts`) rewrites a `state_transition_binding`
 * fromHop into a `GET /graphql` read whose URL slot the codec cannot type (unknown persisted id, non-digest hash,
 * ambiguous multi-operation document). Each mutant replays through the real composite receipt kernel (`replayCase`)
 * and must reject at `edge_binding`. Seeds: every confirming `state_transition_binding` corpus TP plus the P0 pin's
 * noisy-TP twin, whose fromHop is a body-carried GraphQL mutation (`POST /graphql`) and still confirms. c60-dcb4c49ebf:
 * a read verb's URL mutation is an `unknown` state effect (never a write), so that GET twin rejects at `edge_binding`.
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
const PIN_ID = 'r305-fix-p0-gql-persisted-get-fromhop-a686de082938-fp'
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  v => mutatorCategoryOf(v.name) === 'r305_ad_gql_untyped_get_fromhop',
)
const subjectOf = (c: CorpusCase): FuzzSubject => ({
  kind: 'oracle_input',
  oracle: 'composite_receipt',
  input: c,
})
type Ex = { id: string; pathAndQuery: string; body?: string }
type Edge = { kind: string }
const exchangesOf = (c: CorpusCase): Ex[] => (c as unknown as { exchanges: Ex[] }).exchanges
const edgesOf = (c: CorpusCase): Edge[] =>
  (c as unknown as { composite?: { causalEdges?: Edge[] } }).composite?.causalEdges ?? []

const corpus = loadCorpus(ROOT)
const pin = corpus.find(c => c.id === PIN_ID)!
const MUTATION_DOC = 'mutation { acceptInvite(id: "inv_42") { id } }'
const twinOf = (suffix: string, hop1: Partial<Ex> & { method?: string; requestBody?: string }) =>
  ({
    ...pin,
    id: `${PIN_ID}-${suffix}`,
    side: 'tp',
    expected: { confirmed: true },
    exchanges: exchangesOf(pin).map(e =>
      e.id === 'hop1_ex' ? { ...e, ...hop1, body: '{"data":{"acceptInvite":{"id":"inv_42"}}}' } : e,
    ),
  }) as unknown as CorpusCase
const pinTwin = twinOf('body-mutation-twin', {
  method: 'POST',
  pathAndQuery: '/graphql',
  requestBody: JSON.stringify({ query: MUTATION_DOC }),
})
const getMutationTwin = twinOf('get-url-mutation-twin', {
  pathAndQuery: `/graphql?query=${encodeURIComponent(MUTATION_DOC)}`,
})
const seeds = [
  pinTwin,
  ...corpus.filter(
    c =>
      c.side === 'tp' &&
      replayRoute(c) === 'composite' &&
      edgesOf(c).some(e => e.kind === 'state_transition_binding') &&
      replayCase(c).confirmed,
  ),
]

describe('clean-twin Family AD: state_transition_binding fromHop as an untyped GraphQL GET read', () => {
  it('pins the P0 corpus case and its body-mutation twin; a GET URL mutation fromHop is unknown', () => {
    assert.deepEqual(points.map(p => p.variant).sort(), [
      'ambiguous_multi_op',
      'apq_id_only',
      'apq_short_hash',
    ])
    assert.deepEqual(replayCase(pin), { confirmed: false, reason: 'edge_binding/-' })
    assert.equal(replayCase(pinTwin).confirmed, true, 'decoded POST body mutation fromHop confirms')
    assert.deepEqual(replayCase(getMutationTwin), { confirmed: false, reason: 'edge_binding/-' })
    assert.ok(seeds.length >= 2, 'a corpus state_transition_binding TP seeds the family')
  })

  for (const p of points) {
    it(`${p.variant}: every state_transition_binding TP's untyped GraphQL GET fromHop rejects`, () => {
      const mutants = seeds.flatMap(c => {
        const r = p.mutate(subjectOf(c))
        return r.applied ? [[c, r.mutated] as const] : []
      })
      assert.equal(mutants.length, seeds.length, `${p.variant} skipped a seed`)
      for (const [seed, mutated] of mutants) {
        assert.equal(mutated.kind, 'oracle_input')
        const v = replayCase((mutated as { input: CorpusCase }).input)
        assert.deepEqual(
          v,
          { confirmed: false, reason: 'edge_binding/-' },
          `${p.variant} on ${seed.id}`,
        )
      }
    })
  }

  it('skips a subject that is not a state_transition_binding composite corpus case, with a reason', () => {
    for (const p of points) {
      for (const s of [
        { kind: 'oracle_input', oracle: 'tenancy_canary', input: {} },
        { kind: 'kis', snapshot: {} },
        subjectOf({ ...pin, composite: { ...(pin as any).composite, causalEdges: [] } }),
      ] as FuzzSubject[]) {
        const r = p.mutate(s)
        assert.equal(r.applied, false)
        if (!r.applied) assert.ok(r.reason.length > 0)
      }
    }
  })
})
