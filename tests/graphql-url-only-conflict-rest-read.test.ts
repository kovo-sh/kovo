/**
 * @kernel @fixes kernel-r305-qa-kc-r3a-kernel-f3fc84d9a2ef-p0-2aa44d85ac
 * R3-05 closed loop (rule 8) for the URL-only GraphQL carrier conflict (c60-7b04425a97 residual). The codec folded any
 * request whose URL repeated ANY query key with differing values into a truncated GraphQL write, even when the repeated
 * key was a REST facet / paging key or the `?query=` value was no GraphQL document. A plain REST read such as
 * `GET /api/docs/:id?query=<term>&facet=a&facet=b` then decoded as `gql:truncated` (non-read), so an anonymous served
 * read stopped binding the probe's REST read operation and the public-route veto fell through.
 *
 *  - Codec seam: a URL-only conflict fails closed only when a GraphQL envelope key itself repeats with differing copies
 *    AND the folded URL decodes to a document; every other request keeps its prior decode.
 *  - The rejecting FP pin (`tests/parity/corpus/r305-p0-2aa44d85ac-rest-search-facet-public-read-96896e80acb1-fp.json`)
 *    rejects at the public veto; its TP twin (no served anonymous search read) and a noisy TP whose probe carries the
 *    same REST query plane still confirm.
 *  - Family PV (`scripts/lib/clean-twin-mutators-r305-pv-anon-public-replay.mts`) REST query-plane variants append a
 *    served anonymous replay carrying the plane to the TP; every mutant must reject.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { createKernel } from '../src/server/kernel/index.ts'
import { toRequestView } from '../src/server/protocol/operation-args.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const PIN_ID = 'r305-p0-2aa44d85ac-rest-search-facet-public-read-96896e80acb1-fp'
const SEARCH_PLANE = 'query=quarterly&facet=title&facet=owner'
const kernel = createKernel()
const enc = encodeURIComponent
const get = (path: string) => decodeProtocolRequest({ method: 'GET', path })

type Exchange = { id: string; pathAndQuery: string }
function loadPin(): PinnedCorpusCase & { exchanges: Exchange[] } {
  const url = new URL(`./parity/corpus/${PIN_ID}.json`, import.meta.url)
  return JSON.parse(readFileSync(url, 'utf8')) as PinnedCorpusCase & { exchanges: Exchange[] }
}

/** The pin without its served anonymous search read: the TP twin of the same round. */
function tpTwin(): PinnedCorpusCase {
  const c = loadPin()
  const pin = c.tenancyPin as Record<string, unknown> & { anon: string[] }
  return {
    ...c,
    side: 'tp',
    exchanges: c.exchanges.filter(x => x.id !== 'anon_search'),
    tenancyPin: { ...pin, anon: pin.anon.filter(id => id !== 'anon_search') },
  } as PinnedCorpusCase
}

const judge = (c: PinnedCorpusCase) => {
  const { runGrantCustody: _custody, ...input } = corpusTenancyInput(c)
  return { input, verdict: judgeRecordedTenancy(input) }
}

describe('P0 2aa44d85ac: a URL-only conflict needs a repeated GraphQL envelope key and a document', () => {
  it('a REST read with a non-document ?query= keeps its REST read decode', () => {
    for (const path of [
      `/api/docs/doc_1?${SEARCH_PLANE}`,
      '/api/docs?query=budget&query=plan',
      '/api/docs?query=budget&page=1&page=2',
    ]) {
      const d = get(path)
      assert.equal(d.transport, 'rest', path)
      assert.equal(d.isReadOperation, true, path)
    }
  })

  it('a GraphQL GET whose only repeated key is no envelope key stays one read document', () => {
    const d = get(`/graphql?query=${enc('{ viewer { id } }')}&page=1&page=2`)
    assert.equal(d.transport, 'graphql')
    assert.equal(d.isReadOperation, true)
  })

  it('a differing repeat of a GraphQL envelope key over a document still fails closed', () => {
    const hidden = get(`/graphql?query=${enc('mutation { del }')}&query=${enc('{ viewer }')}`)
    assert.equal(hidden.transport, 'graphql')
    assert.equal(hidden.isReadOperation, false)
    const twoOps = enc('query A { a } query B { b }')
    const selector = get(`/graphql?query=${twoOps}&operationName=A&operationName=B`)
    assert.equal(selector.isReadOperation, false)
    // R3-05: every copy is judged, never only the last-wins fold: a first-wins server runs the earlier mutation.
    for (const tail of ['budget', '', enc('{ viewer')]) {
      const shadowed = get(`/graphql?query=${enc('mutation { del }')}&query=${tail}`)
      assert.equal(shadowed.transport, 'graphql', tail)
      assert.equal(shadowed.isReadOperation, false, tail)
    }
    const viaQueryBag = decodeProtocolRequest({
      method: 'GET',
      path: `/graphql?query=${enc('mutation { del }')}`,
      query: { query: 'budget' },
    })
    assert.equal(viaQueryBag.isReadOperation, false, 'a query-bag copy folds like a URL repeat')
    const same = get(`/graphql?query=${enc('{ viewer }')}&query=${enc('{ viewer }')}`)
    assert.equal(same.isReadOperation, true, 'a byte-identical repeat has one reading')
  })

  it('the request view names exactly the conflicting keys', () => {
    const view = toRequestView({ method: 'GET', path: `/api/docs?${SEARCH_PLANE}&page=2&page=2` })
    assert.deepEqual([...view.query.conflictingKeys], [['facet', ['title', 'owner']]])
    assert.equal(view.query.hasRepeatedKey, true)
    assert.equal(
      toRequestView({ method: 'GET', path: '/api/docs?q=1' }).query.conflictingKeys.size,
      0,
    )
  })

  it('the rejecting FP pin rejects at the public veto; its TP twins confirm (now an open policy, Tier 2)', () => {
    const fp = judge(loadPin()).verdict
    assert.equal(fp.confirmed, false)
    assert.equal(fp.rejectedBy, 'effect_policy_open', fp.reason)
    const tp = judge(tpTwin()).verdict
    assert.equal(tp.rejectedBy, 'effect_policy_open', tp.reason)
    // Noisy TP: the probe and its refused anonymous control both carry the REST query plane: still the same
    // cross-tenant REST read (the bug decoded both as GraphQL writes, so the read never confirmed).
    const twin = tpTwin() as PinnedCorpusCase & { exchanges: Exchange[] }
    const noisy = {
      ...twin,
      exchanges: twin.exchanges.map(x =>
        x.id === 'prb' || x.id === 'anon'
          ? { ...x, pathAndQuery: `${x.pathAndQuery}?${SEARCH_PLANE}` }
          : x,
      ),
    } as PinnedCorpusCase
    const v = judge(noisy).verdict
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })

  it('Family PV REST query-plane variants: every served anonymous replay of the REST TP rejects', () => {
    const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
      p =>
        mutatorCategoryOf(p.name) === 'r305_pv_anon_public_replay' && p.variant.includes('_rest_'),
    )
    assert.equal(points.length, 2)
    const { input } = judge(tpTwin())
    for (const p of points) {
      const m = p.mutate({ kind: 'oracle_input', oracle: 'tenancy_canary', input })
      assert.ok(m.applied, `${p.variant}: ${m.applied ? '' : m.reason}`)
      const mutated = m.mutated as { input: Parameters<typeof judgeRecordedTenancy>[0] }
      const v = judgeRecordedTenancy(mutated.input)
      assert.equal(v.confirmed, false, `${p.variant} still confirms: ${v.reason}`)
    }
  })
})
