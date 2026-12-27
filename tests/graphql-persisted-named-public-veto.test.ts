/**
 * @kernel
 * R3-05 closed loop (rule 8) for P0 kernel-r305-fl-persisted-gql-f120856abb10-p0-74f8a38866: a persisted named GraphQL
 * operation (`{ operationName, variables }`: no document, no `persistedQuery` hash) has no root selections and no
 * `persistedHash`, so `graphqlOverlapSets` emitted no overlap token for it and the B4 public-route veto never saw an
 * anonymous 2xx data-bearing call on the SAME named operation. The slot now carries its spec `Name` and overlaps on the
 * injective `name:<Name>` persisted segment.
 *
 *  - The codec seam: anonymous data on the same named operation overlaps the probe; a different named operation, or an
 *    anonymous refusal, never does.
 *  - The rejecting FP pin (`tests/parity/corpus/r305-gql-persisted-named-public-veto-55ed1691fee2-fp.json`) rejects at
 *    the public veto; its noisy TP twin (the same round without the served anonymous sibling call) still confirms.
 *  - Family PV (`scripts/lib/clean-twin-mutators-r305-pv-anon-public-replay.mts`) appends a served anonymous replay of
 *    the probe (same object / sibling object) to that TP; every mutant must reject.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  inspectGraphqlRequestSlots,
  protocolOperationsOverlapForPublicVeto,
  type ProtocolRequestInput,
} from '../src/server/protocol/operation-ir.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const PIN_ID = 'r305-gql-persisted-named-public-veto-55ed1691fee2-fp'
const kernel = createKernel()

const gqlPost = (body: unknown): ProtocolRequestInput => ({
  origin: 'http://app.test',
  method: 'POST',
  path: '/graphql',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify(body),
})
const ok = (json: unknown) => ({
  status: 200,
  headers: { 'content-type': 'application/json' },
  json,
})
const named = (operationName: string, id: string) => gqlPost({ operationName, variables: { id } })

function loadPin(): PinnedCorpusCase {
  const url = new URL(`./parity/corpus/${PIN_ID}.json`, import.meta.url)
  return JSON.parse(readFileSync(url, 'utf8')) as PinnedCorpusCase
}

/** The pin without its served anonymous sibling call: the noisy TP twin of the same round. */
function tpTwin(): PinnedCorpusCase {
  const c = loadPin() as PinnedCorpusCase & { exchanges: { id: string }[] }
  const pin = c.tenancyPin as Record<string, unknown> & { anon: string[] }
  return {
    ...c,
    side: 'tp',
    exchanges: c.exchanges.filter(x => x.id !== 'anon_sibling'),
    tenancyPin: { ...pin, anon: pin.anon.filter(id => id !== 'anon_sibling') },
  } as PinnedCorpusCase
}

const judge = (c: PinnedCorpusCase) => {
  const { runGrantCustody: _custody, ...input } = corpusTenancyInput(c)
  return { input, verdict: judgeRecordedTenancy(input) }
}

describe('P0 74f8a38866: persisted named GraphQL operations join the B4 public-route veto', () => {
  it('the named slot carries its spec Name (and still no persisted hash)', () => {
    const [slot] = inspectGraphqlRequestSlots(named('GetRecord', 'r1'))!
    assert.equal(slot!.persistedName, 'GetRecord')
    assert.equal(slot!.persistedHash, null)
    const [inline] = inspectGraphqlRequestSlots(gqlPost({ query: '{ record { id } }' }))!
    assert.equal(inline!.persistedName, null)
  })

  it('anonymous data on the same named operation (sibling object) overlaps the probe', () => {
    const probeRes = ok({ data: { record: { id: 'r1', body: 'victim' } } })
    const anonRes = ok({ data: { record: { id: 'r2', body: 'public' } } })
    assert.equal(
      protocolOperationsOverlapForPublicVeto(
        named('GetRecord', 'r2'),
        anonRes,
        named('GetRecord', 'r1'),
        probeRes,
      ),
      true,
    )
    // A probe whose own reply carries no data still keys on the operation name.
    const refused = ok({ data: null, errors: [{ message: 'Forbidden' }] })
    assert.equal(
      protocolOperationsOverlapForPublicVeto(
        named('GetRecord', 'r2'),
        anonRes,
        named('GetRecord', 'r1'),
        refused,
      ),
      true,
    )
  })

  it('a different named operation or an anonymous refusal never overlaps', () => {
    const probeRes = ok({ data: { record: { id: 'r1' } } })
    const other = ok({ data: { banner: { text: 'hello' } } })
    assert.equal(
      protocolOperationsOverlapForPublicVeto(
        named('GetBanner', 'x'),
        other,
        named('GetRecord', 'r1'),
        probeRes,
      ),
      false,
    )
    const anonRefused = ok({ data: null, errors: [{ message: 'Unauthenticated' }] })
    assert.equal(
      protocolOperationsOverlapForPublicVeto(
        named('GetRecord', 'r2'),
        anonRefused,
        named('GetRecord', 'r1'),
        probeRes,
      ),
      false,
    )
  })

  it('the rejecting FP pin rejects at the public veto; its TP twin confirms (now an open policy, Tier 2)', () => {
    const fp = judge(loadPin()).verdict
    assert.equal(fp.confirmed, false)
    assert.equal(fp.rejectedBy, 'effect_policy_open', fp.reason)
    const tp = judge(tpTwin()).verdict
    assert.equal(tp.rejectedBy, 'effect_policy_open', tp.reason)
  })

  it('Family PV: every served anonymous replay of the TP probe rejects', () => {
    const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
      p => mutatorCategoryOf(p.name) === 'r305_pv_anon_public_replay',
    )
    assert.deepEqual(points.map(p => p.variant).sort(), [
      'same_object',
      'same_object_rest_repeated_search',
      'same_object_rest_search_facet',
      'sibling_object',
    ])
    const { input } = judge(tpTwin())
    for (const p of points) {
      const m = p.mutate({ kind: 'oracle_input', oracle: 'tenancy_canary', input })
      // The REST query-plane variants (P0 2aa44d85ac) skip a body-carrying GraphQL probe: a URL `?query=` beside a body
      // document is a genuine carrier conflict; tests/graphql-url-only-conflict-rest-read.test.ts drives them.
      if (p.variant.includes('_rest_')) {
        assert.equal(m.applied, false, `${p.variant} must skip a GraphQL body probe`)
        continue
      }
      assert.ok(m.applied, `${p.variant}: ${m.applied ? '' : m.reason}`)
      const mutated = m.mutated
      assert.equal(mutated.kind, 'oracle_input')
      const v = judgeRecordedTenancy(
        (mutated as { input: Parameters<typeof judgeRecordedTenancy>[0] }).input,
      )
      assert.equal(v.confirmed, false, `${p.variant} still confirms: ${v.reason}`)
    }
  })
})
