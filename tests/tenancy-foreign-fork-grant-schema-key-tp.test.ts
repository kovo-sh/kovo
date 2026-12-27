// @kernel
/**
 * P0 pmr-c9d4e12b723d: a JSON member name a foreign-fork grant and an owner exchange share may key a map by id, and no
 * spelling tells it from the app's schema, so it vetoes. A name only one side shows still confirms.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { HostUniverseStamp } from '../src/server/kernel/support/tenancy-foreign-fork.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import {
  pinnedCase,
  pinnedLiveSignature,
  pinnedVerdict,
  pinSignature,
  variantOf,
} from './helpers/pinned-case-variant.ts'
import { mapTenancyExchanges } from './helpers/tenancy-exchange-map.ts'
import { judgeRecordedGrants } from './helpers/recorded-grant-veto.ts'

const PIN = 'r305-p49ffv-assignee-keyed-map-in-owner-response-fp'
const KEY_ONLY_PIN = 'r305-pmr-id-keyed-map-both-sides-c9d4e12b723d-fp'
const LETTERS_PIN = 'r305-pmr-review-letters-only-id-keyed-map-fp'
const USER = 'usr_Qm4Tz8Lw'
type Json = Readonly<Record<string, unknown>>
/** The pin with the upload on fork A and the round on fork B; the bodies' extra members replaced. */
const verdict = (upload: string, record: Json, sent: Json = {}, probe: Json = record) => {
  const c: PinnedCorpusCase = variantOf(pinnedCase(PIN), [], e => {
    if (e.id === 'upload') return { ...e, body: upload }
    if (e.id !== 'setup' && e.id !== 'prb') return e
    const { slots: _e, ...doc } = JSON.parse(e.body!) as Json
    const body = JSON.stringify({ ...doc, ...(e.id === 'setup' ? record : probe) })
    if (e.id === 'prb') return { ...e, body }
    return { ...e, body, requestJson: { ...(e.requestJson as object), ...sent } }
  })
  return judgeRecordedGrants(
    mapTenancyExchanges(corpusTenancyInput(c), (x): TenancyCanaryExchange & HostUniverseStamp => ({
      ...x,
      stateUniverse: { kind: 'fork', forkId: x.exchangeId === 'upload' ? 'fork-a' : 'fork-b' },
    })),
  )
}
const vetoes = (v: ReturnType<typeof verdict>): void => {
  assert.equal(v.confirmed, false)
  assert.match(v.reason, /run-wide grant upload/)
}

describe('schema member names', () => {
  it('TP: names only one side shows confirm', () => {
    for (const body of [
      '{"notificationPreferences":null}',
      '{ "a":"x: \\"y\\"", "billing_address_line" : 1 }',
    ])
      for (const sent of [{}, { settlementCurrencyCode: 'x' }]) {
        const v = verdict(body, { settlementCurrencyCode: 'x' }, sent)
        assert.equal(v.confirmed, true, v.reason)
      }
  })
  it('a schema name on both sides is ambiguous with an id and fails closed', () => {
    vetoes(verdict('{"notificationPreferences":null}', { notificationPreferences: 'x' }))
  })
})

describe('an id used as a JSON member name', () => {
  it('the pin rejects with its signed signature', () => {
    {
      assert.equal(pinnedVerdict(pinnedCase(PIN)).rejectedBy, 'intervening_share_or_grant')
      assert.equal(pinnedLiveSignature(pinnedCase(PIN)), pinSignature(PIN).signature)
    }
  })
  it('FP: a value on either side, or an id-keyed map on both that principal_a can read as a value', () => {
    vetoes(verdict(`{"id":"${USER}"}`, { slots: { [USER]: 'primary' } }))
    vetoes(verdict(`{"${USER}":{}}`, { assignee: USER }))
    vetoes(verdict(`{"${USER}":{}}`, {}, { recipient: USER }))
    vetoes(verdict(`{"${USER}":{}}`, { slots: { [USER]: 'primary' } }, {}, { assignee: USER }))
  })
  it('FP: an id both sides show only as a member name vetoes (P0 pmr-c9d4e12b723d)', () => {
    for (const pin of [KEY_ONLY_PIN, LETTERS_PIN])
      {
      assert.equal(pinnedVerdict(pinnedCase(pin)).rejectedBy, 'intervening_share_or_grant')
      assert.equal(pinnedLiveSignature(pinnedCase(pin)), pinSignature(pin).signature)
    }
    for (const id of [
      USER,
      'casey-morgan-whitfield',
      'casey_morgan_whitfield',
      'usr_QmTzLwXyKdRp',
    ]) {
      const map = { slots: { [id]: 'primary' } }
      vetoes(verdict(`{"uploads":{"${id}":1}}`, map))
      vetoes(verdict(`{"uploads":{"${id}":1}}`, map, map))
      vetoes(verdict(`{"uploads":{"${id}":1}}`, {}, map))
    }
  })
  it('TP: another id-keyed map confirms', () => {
    const map = { slots: { usr_Other5Kd8Qp: 'primary' } }
    const v = verdict(`{"uploads":{"${USER}":1}}`, map, map)
    assert.equal(v.confirmed, true, v.reason)
  })
  it('TP: another id confirms', () => {
    const v = verdict(`{"id":"${USER}"}`, { slots: { usr_Other5Kd8Qp: 'primary' } })
    assert.equal(v.confirmed, true, v.reason)
  })
})
