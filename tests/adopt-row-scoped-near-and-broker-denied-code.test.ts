/**
 * Rung-1 (<5s, `$0`, loopback-free) pins for two prove friction fixes:
 *   - `adoptRecordedValue` text-span `near` ranks only the spans inside the anchor's smallest enclosing element that holds one
 *     (its own listing row), so a neighbouring row's value sitting closer in characters never wins or ties;
 *   - every broker-local `BrokerDenied` carries a typed `reasonCode` (the seam refusal surfaces it, never null).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { BrokerDenied } from '../src/server/boundary/transport/broker.ts'
import { textSpanValue } from '../src/server/verify/coding-prove/prove-adopt-text-span.ts'
import { asBrokerRequest, makePublicGrant, makeVirtualPublicBroker } from './v4-tier-helpers.ts'

const miss = (what: string): Error => new Error(what)
const span = (body: string, before: string, until: string, near: string | null): string =>
  textSpanValue(body, { before, until, near }, 'gx-page', miss).value

/** A listing row whose anchor (first cell) sits far from its own value (last cell) but close to the prior row's. */
const row = (name: string, id: number, extra = ''): string =>
  `<tr><td>${name}</td><td>${'d'.repeat(120)}</td>` +
  `<td>${extra}<a title="open > row" href="/items/${id}/edit">Edit</a></td></tr>\n`

describe('adoptRecordedValue near scopes to the enclosing row', () => {
  const table = `<table>\n${row('kv_alpha', 11)}${row('kv_beta', 12)}${row('kv_gamma', 13)}</table>`

  it('picks the anchor row value even when a neighbouring row value is closer in characters', () => {
    assert.equal(span(table, 'href="/items/', '/edit', 'kv_beta'), '12')
    assert.equal(span(table, 'href="/items/', '/edit', 'kv_gamma'), '13')
    assert.equal(span(table, 'href="/items/', '/edit', 'kv_alpha'), '11')
  })

  it('tolerates never-closed (void) elements inside the row', () => {
    const body = `<table>${row('kv_alpha', 11, '<input type="hidden" name="t"><br>')}${row('kv_beta', 12, '<img src="x">')}</table>`
    assert.equal(span(body, 'href="/items/', '/edit', 'kv_beta'), '12')
  })

  it('scopes list items and generic containers the same way (no tag-name table)', () => {
    const card = (name: string, id: number): string =>
      `<section class="card"><h3>${name}</h3><p>${'p'.repeat(90)}</p><span data-id="${id}"></span></section>`
    const body = `<main>${card('kv_one', 7)}${card('kv_two', 8)}</main>`
    assert.equal(span(body, 'data-id="', '"', 'kv_two'), '8')
  })

  it('still fails closed when the anchor row itself holds two distinct equally near values', () => {
    const body = '<ul><li><a href="/x/1/e">e</a>kv_tie<a xyz href="/x/2/e">e</a></li></ul>'
    assert.throws(() => span(body, 'href="/x/', '/e', 'kv_tie'), /equally near/)
  })

  it('falls back to whole-body proximity for plain text without markup', () => {
    const body = 'id=4; name=kv_left\nid=5; name=kv_right\n'
    assert.equal(span(body, 'id=', ';', 'kv_right'), '5')
  })
})

describe('broker-local BrokerDenied carries a typed reasonCode', () => {
  const ORIGIN = 'https://app.example.test'
  const broker = () => makeVirtualPublicBroker(() => ({ status: 200, headers: {}, body: 'ok' }))
  const denial = async (run: () => Promise<unknown>): Promise<BrokerDenied> => {
    try {
      await run()
    } catch (err) {
      assert.ok(err instanceof BrokerDenied, `expected BrokerDenied, got ${String(err)}`)
      return err
    }
    assert.fail('expected a BrokerDenied refusal')
  }

  it('cache probes without a cache-buster are cache_buster_missing', async () => {
    const err = await denial(() =>
      broker().executeHttp(
        asBrokerRequest({
          origin: ORIGIN,
          method: 'GET',
          pathAndQuery: '/landing',
          probeClass: 'cache_poison_deception',
        }),
        makePublicGrant(ORIGIN),
        AbortSignal.timeout(5_000),
      ),
    )
    assert.equal(err.reasonCode, 'cache_buster_missing')
  })

  it('a persona the run grant does not approve is persona_not_approved', async () => {
    const err = await denial(() =>
      broker().executeHttp(
        asBrokerRequest({ origin: ORIGIN, method: 'GET', pathAndQuery: '/me', persona: 'ghost' }),
        makePublicGrant(ORIGIN, { tier: 2, personas: new Map() }),
        AbortSignal.timeout(5_000),
      ),
    )
    assert.equal(err.reasonCode, 'persona_not_approved')
  })
})
