// @kernel
/**
 * recall-9d49b0a026: a JSON member name a foreign-fork grant and an owner exchange share is the app's schema, not a value
 * the grant handed over. A name that is a value on either side, one principal_a holds, or one that is more than letters
 * and `_` (it may key a map by id: P0 pmr-c9d4e12b723d) still vetoes.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type { HostUniverseStamp } from '../src/server/kernel/support/tenancy-foreign-fork.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import {
  pinnedCase,
  pinnedVerdict,
  pinSignature,
  variantOf,
} from './helpers/pinned-case-variant.ts'
import { mapTenancyExchanges } from './helpers/tenancy-exchange-map.ts'

const PIN = 'r305-p49ffv-assignee-keyed-map-in-owner-response-fp'
const KEY_ONLY_PIN = 'r305-pmr-id-keyed-map-both-sides-c9d4e12b723d-fp'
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
  return evaluateTenancyCanary(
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

describe('JSON member names shared across forks', () => {
  for (const name of ['notificationPreferences', 'billing_address_line'])
    it(`TP: ${name} on both sides confirms`, () => {
      for (const body of [
        `{"${name}":null}`,
        `{ "a":"x: \\"y\\"", "${name}" : null, "${name}":1 }`,
      ])
        for (const sent of [{}, { [name]: 'x' }]) {
          const v = verdict(body, { [name]: 'x' }, sent)
          assert.equal(v.confirmed, true, v.reason)
        }
    })
})

describe('an id used as a JSON member name', () => {
  it('the pin rejects with its signed signature', () => {
    assert.equal(
      `tenancy_canary/${pinnedVerdict(pinnedCase(PIN)).rejectedBy}`,
      pinSignature(PIN).signature,
    )
  })
  it('FP: a value on either side, or an id-keyed map on both that principal_a can read as a value', () => {
    vetoes(verdict(`{"id":"${USER}"}`, { slots: { [USER]: 'primary' } }))
    vetoes(verdict(`{"${USER}":{}}`, { assignee: USER }))
    vetoes(verdict(`{"${USER}":{}}`, {}, { recipient: USER }))
    vetoes(verdict(`{"${USER}":{}}`, { slots: { [USER]: 'primary' } }, {}, { assignee: USER }))
  })
  it('FP: an id both sides show only as a member name vetoes (P0 pmr-c9d4e12b723d)', () => {
    assert.equal(
      `tenancy_canary/${pinnedVerdict(pinnedCase(KEY_ONLY_PIN)).rejectedBy}`,
      pinSignature(KEY_ONLY_PIN).signature,
    )
    for (const id of [USER, 'casey-morgan-whitfield', 'billingAddressLine2']) {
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
