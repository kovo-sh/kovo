/**
 * QA-CAAB-B @kernel: the owner-sent capability veto (`owner-sent-capability.ts`) read a decoded owner hop's decoded args
 * and multipart framing only, dropping its raw query. A REST decode reads a bare query segment (`?<token>`) as an
 * argument NAME, so an owner-chosen share token sent that way sat on the name plane, and a prober presenting it as its
 * own bare segment never presented it "outside its names": a clean-twin derived_copy confirmed. The query is now read on
 * every hop as `&`-separated pairs: keys on the argument-name plane, values and bare segments on the value plane, so a
 * shared query key NAME alone still never vetoes.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'

import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const PIN = 'tests/parity/corpus/r305-qa-caab-b-owner-sent-query-plane-fp.json'
const TOKEN = 'ck_9Zp3Wq7Lm2Xv'
const LINK = '/api/v1/templates/tpl_b7q2'
const CLONE = `${LINK}/clone`
const pinned = (): PinnedCorpusCase => JSON.parse(readFileSync(PIN, 'utf8')) as PinnedCorpusCase
type Exchange = PinnedCorpusCase['exchanges'][number]
const edit = (c: PinnedCorpusCase, ids: readonly string[], f: (e: Exchange) => Exchange) => ({
  ...c,
  exchanges: c.exchanges.map(e => (ids.includes(e.id) ? f(e) : e)),
})
const at = (c: PinnedCorpusCase, ids: readonly string[], pathAndQuery: string) =>
  edit(c, ids, e => ({ ...e, pathAndQuery }))
const verdict = (c: PinnedCorpusCase) => judgeRecordedTenancy(corpusTenancyInput(c))
const rejectsOnOwnerLink = (c: PinnedCorpusCase): void => {
  const v = verdict(c)
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  assert.deepEqual(
    v.citations?.exchangeIds.map(id => id.split('#')[0]),
    ['ownerLink'],
  )
}

describe('QA-CAAB-B: an owner token sent only in a decoded hop query vetoes derived_copy @kernel', () => {
  it('the clone presenting the owner bare-segment token rejects on the owner hop (0 FP)', () => {
    rejectsOnOwnerLink(pinned())
  })

  it('the owner token as a later bare segment, or a percent-encoded one, still vetoes', () => {
    rejectsOnOwnerLink(at(pinned(), ['ownerLink'], `${LINK}?v=2&${TOKEN}`))
    const encoded = TOKEN.replace('_', '%5F')
    rejectsOnOwnerLink(at(pinned(), ['ownerLink'], `${LINK}?${encoded}`))
  })

  it('the clone presenting no owner token still confirms (recall kept) (now an open policy, Tier 2)', () => {
    const v = verdict(at(pinned(), ['probe', 'anonDerive'], CLONE))
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })

  it('a query key NAME both principals send is schema, never a capability (recall kept) (now an open policy, Tier 2)', () => {
    const c = at(
      at(pinned(), ['ownerLink'], `${LINK}?pageSize=20`),
      ['probe', 'anonDerive'],
      `${CLONE}?pageSize=20`,
    )
    const v = verdict(c)
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })
})
