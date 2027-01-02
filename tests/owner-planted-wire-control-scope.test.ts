/**
 * A sibling control of the owner-planted core (`askedBy` and `targetsOf` in `src/server/kernel/authz/owner-planted-wire.ts`)
 * differs from the terminal in the object alone. P0 kernel-r305-qa-owner-planted-8a5210b47b40-p0-370c6542d8, second review: a
 * refusal of a body id that contradicts its path, or of a team named by a member name, was read as the refused sibling.
 */
import assert from 'node:assert/strict'
import { dirname, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { askedBy, targetsOf, type Entry } from '../src/server/kernel/authz/owner-planted-wire.ts'

const corpus = loadCorpus(resolve(dirname(fileURLToPath(import.meta.url)), '..'))
const pinOf = (slug: string): CorpusCase =>
  corpus.find(c => c.id === `r305-owner-planted-${slug}-ca7536df2e1e-fp`)!
const PIN = pinOf('control-path-body-mismatch')
const CONTENT = 'Please release for payment at once'

interface Sent {
  readonly at: string
  readonly body?: Readonly<Record<string, unknown>>
}
/** The pinned chain with the prober's control and terminal sent as given. */
const chainOf = (control: Sent, terminal: Sent): CorpusCase => ({
  ...PIN,
  exchanges: PIN.exchanges.map(e => {
    const sent = e.id === 'hop2_ctl' ? control : e.id === 'hop2_prb' ? terminal : null
    if (sent === null) return e
    return {
      ...e,
      pathAndQuery: `/api/notes${sent.at}`,
      requestJson: { content: CONTENT, ...sent.body },
    }
  }),
})
const assertRejects = (name: string, control: Sent, terminal: Sent): void =>
  assert.equal(replayCase(chainOf(control, terminal)).confirmed, false, name)
const assertConfirms = (name: string, control: Sent, terminal: Sent): void => {
  const r = replayCase(chainOf(control, terminal))
  assert.equal(r.confirmed, true, `${name}: ${r.reason}`)
}
const both = (sent: (id: number) => Sent): readonly [Sent, Sent] => [sent(40), sent(41)]

/** Where a call by note id is sent, and what its envelope holds beside `params`. */
interface Endpoint {
  readonly at: (id: number) => string
  readonly beside: (id: number) => object
}
/** The chain as JSON-RPC calls of one endpoint, `params` by note id. */
const rpcOf = (
  control: object,
  terminal: object,
  { at = () => '/rpc', beside = () => ({}) }: Partial<Endpoint> = {},
): CorpusCase => {
  const c = chainOf({ at: '' }, { at: '' })
  const call = (params: object): Record<string, unknown> => ({
    jsonrpc: '2.0',
    id: 1,
    method: 'notes.update',
    params: { content: CONTENT, ...params },
  })
  return {
    ...c,
    exchanges: c.exchanges.map(e => {
      if (e.id !== 'hop2_ctl' && e.id !== 'hop2_prb') return e
      const isControl = e.id === 'hop2_ctl'
      const params = isControl ? control : terminal
      const body = isControl ? e.body : '{"jsonrpc":"2.0","id":1,"result":{"id":41}}'
      return {
        ...e,
        method: 'POST',
        pathAndQuery: at(isControl ? 40 : 41),
        requestJson: { ...call(params), ...beside(isControl ? 40 : 41) },
        body,
      }
    }),
  }
}

describe('a sibling control differs from the terminal in the object alone', () => {
  it('P0 pins: neither refusal vouches for the note', () => {
    for (const slug of ['control-path-body-mismatch', 'member-name-id'])
      assert.equal(replayCase(pinOf(slug)).confirmed, false, slug)
  })

  it('clean twin: rejects a control whose address and body name two objects', () => {
    const own = { at: '/41', body: { id: 41 } }
    assertRejects('body differs', { at: '/41', body: { id: 40 } }, own)
    assertRejects('path differs', { at: '/40', body: { id: 41 } }, own)
    const nested = { at: '/41', body: { id: 41, note: { id: 41 } } }
    assertRejects('one of two', { at: '/41', body: { id: 41, note: { id: 40 } } }, nested)
    const query = { at: '?id=41', body: { id: 41 } }
    assertRejects('query, body differs', { at: '?id=41', body: { id: 40 } }, query)
    assertRejects('query, query differs', { at: '?id=40', body: { id: 41 } }, query)
  })

  it('clean twin: rejects an id inside a member name of the body or the query', () => {
    const named: readonly (readonly [string, (id: number) => Sent])[] = [
      ['key', id => ({ at: `/${id}`, body: { acting_teams: { [id]: true } } })],
      ['inner key', id => ({ at: `/${id}`, body: { teams: { [id]: { on: true } } } })],
      ['root key', id => ({ at: `/${id}`, body: { [id]: true } })],
      ['tagged key', id => ({ at: `/${id}`, body: { [`team:${id}`]: true } })],
      ['longer number', id => ({ at: `/${id}`, body: { [`team${id}0`]: true } })],
      ['query name', id => ({ at: `/${id}?team${id}=1` })],
      ['beside an echo', id => ({ at: `/${id}?team${id}=1`, body: { id } })],
    ]
    for (const [name, sent] of named) assertRejects(name, ...both(sent))
  })

  it('TP twin: confirms where the control names one sibling, echoed or not', () => {
    assertConfirms('path', ...both(id => ({ at: `/${id}` })))
    assertConfirms('echo', ...both(id => ({ at: `/${id}`, body: { id } })))
    assertConfirms('nested echo', ...both(id => ({ at: `/${id}`, body: { note: { id } } })))
    assertConfirms('query echo', ...both(id => ({ at: `?id=${id}`, body: { id } })))
    const named = { acting_teams: { 7: true }, team8: 1 }
    assertConfirms('other names', ...both(id => ({ at: `/${id}?team9=1`, body: named })))
  })

  it('TP twin: only a true echo of the address id leaves the argument list', () => {
    const asked = (requestBody: string): readonly [readonly string[], readonly string[]] => {
      const step = { id: 'w', arm: 'probe', method: 'PUT', route: '/api/notes/41', status: 200 }
      const requestHeaders = { 'content-type': 'application/json' }
      const read = askedBy({
        exchangeId: 'w',
        step: { ...step, requestHeaders, requestBody },
      } as unknown as Entry)
      assert.ok(read, `${requestBody} decodes`)
      return [read.args, targetsOf(read, ['41'])]
    }
    assert.deepEqual(asked('{"id":41,"text":"x"}'), [['x'], ['41']])
    assert.deepEqual(asked('{"id":40,"text":"x"}'), [['40', 'x'], ['41']])
    assert.deepEqual(asked('{"team_id":41}'), [['41'], []])
    assert.deepEqual(asked('{"teams":{"41":true}}'), [['true'], []])
  })

  it('a JSON-RPC call names its object in one argument and in no member name', () => {
    const r = replayCase(rpcOf({ id: 40 }, { id: 41 }))
    assert.equal(r.confirmed, true, r.reason)
    const clean: readonly (readonly [object, object])[] = [
      [
        { id: 41, acting_team_id: 40 },
        { id: 41, acting_team_id: 41 },
      ],
      [
        { id: 40, acting_team_id: 40 },
        { id: 41, acting_team_id: 41 },
      ],
      [
        { id: 40, teams: { 40: true } },
        { id: 41, teams: { 41: true } },
      ],
    ]
    for (const [control, terminal] of clean)
      assert.equal(
        replayCase(rpcOf(control, terminal)).confirmed,
        false,
        JSON.stringify([control, terminal]),
      )
  })

  it('a call names no second object in its endpoint or beside its arguments', () => {
    const pin = corpus.find(c => c.id === 'r305-owner-planted-call-endpoint-team-76a6e07c78ec-fp')!
    assert.equal(replayCase(pin).confirmed, false)
    const sent = (endpoint: Partial<Endpoint>): ReturnType<typeof replayCase> =>
      replayCase(rpcOf({ id: 40 }, { id: 41 }, endpoint))
    const clean: readonly Partial<Endpoint>[] = [
      { at: id => `/teams/${id}/rpc` },
      { at: id => `/teams/team-${id}/rpc` },
      { at: id => `/rpc?team=${id}` },
      { beside: id => ({ team: id }) },
      { beside: id => ({ meta: { team: `team-${id}` } }) },
    ]
    for (const [i, endpoint] of clean.entries())
      assert.equal(sent(endpoint).confirmed, false, `clean ${i}`)
    // TP twins: one team in both requests.
    for (const endpoint of [
      { at: () => '/teams/7/rpc' },
      { beside: () => ({ meta: { team: 'team-7' } }) },
    ]) {
      const r = sent(endpoint)
      assert.equal(r.confirmed, true, r.reason)
    }
  })
})
