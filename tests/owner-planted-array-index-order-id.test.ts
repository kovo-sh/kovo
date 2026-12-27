/**
 * recall-6406f52c1a: the position of an array element (`items[1].sku`) is no member name, so it names no second object
 * beside a small integer id. A real member name (`{"acting_teams":{"1":true}}`, `76a6e07c78`) still does.
 */
import assert from 'node:assert/strict'
import { dirname, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { loadCorpus, replayCase } from '../scripts/lib/tp-invariance-replay.mts'
import { askedBy, targetsOf, type Entry } from '../src/server/kernel/authz/owner-planted-wire.ts'

const corpus = loadCorpus(resolve(dirname(fileURLToPath(import.meta.url)), '..'))
const PIN = corpus.find(
  c => c.id === 'r305-owner-planted-control-path-body-mismatch-ca7536df2e1e-fp',
)!
type Body = (id: number) => Readonly<Record<string, unknown>>
/** The pinned chain on order 1, its refused sibling order 2; both of the prober's writes send `body`. */
const chainOf = (body: Body): ReturnType<typeof replayCase> => {
  const { exchanges, composite, ...rest } = PIN
  const numbered = JSON.parse(
    JSON.stringify({ exchanges, composite })
      .replaceAll('/notes', '/orders')
      .replaceAll('41', '1')
      .replaceAll('40', '2'),
  ) as Pick<typeof PIN, 'exchanges' | 'composite'>
  const sent = numbered.exchanges.map((e, i) => {
    // Statuses hold the digits too, so each keeps its pinned one.
    const { status } = exchanges[i]!
    const id = e.id === 'hop2_ctl' ? 2 : e.id === 'hop2_prb' ? 1 : null
    if (id === null) return { ...e, status }
    const requestJson = { content: 'Please release for payment at once', ...body(id) }
    return { ...e, status, pathAndQuery: `/api/orders/${id}`, requestJson }
  })
  return replayCase({ ...rest, ...numbered, exchanges: sent } as typeof PIN)
}
const targets = (requestBody: string, type = 'application/json'): readonly string[] => {
  const step = { id: 'w', arm: 'probe', method: 'PUT', route: '/api/orders/1', status: 200 }
  const requestHeaders = { 'content-type': type }
  const asked = askedBy({
    exchangeId: 'w',
    step: { ...step, requestHeaders, requestBody },
  } as unknown as Entry)
  assert.ok(asked, `${requestBody} decodes`)
  return targetsOf(asked, ['1'])
}

describe('an array position beside a small integer id', () => {
  it('TP twin: confirms the write of an order that sends two items', () => {
    for (const body of [{}, { items: [{ sku: 'pen' }, { sku: 'ink' }] }, { tags: ['a', 'b'] }]) {
      const r = chainOf(() => body)
      assert.equal(r.confirmed, true, `${JSON.stringify(body)}: ${r.reason}`)
    }
  })

  it('clean twin: rejects an id in a real member name, in an array or not', () => {
    const bodies: readonly Body[] = [
      id => ({ acting_teams: { [id]: true } }),
      id => ({ acting_teams: { [id]: { on: true } } }),
      id => ({ acting_teams: { [id]: null } }),
      id => ({ acting_teams: { [id]: [] } }),
      id => ({ acting: [{ teams: { [id]: true } }] }),
      id => ({ [`teams[${id}]`]: true }),
    ]
    for (const body of bodies) assert.equal(chainOf(body).confirmed, false, JSON.stringify(body(1)))
  })

  it('only the position is skipped: every spelled name still counts', () => {
    assert.deepEqual(targets('{"items":[{"sku":"a"},{"sku":"b"}]}'), ['1'])
    assert.deepEqual(targets('{"items":[{"sku":"a"},{"sku1":"b"}]}'), [])
    assert.deepEqual(targets('{"items[1]":"b"}'), [])
    assert.deepEqual(targets('items[1]=b', 'application/x-www-form-urlencoded'), [])
  })
})
