/**
 * recall-159b0b4af4: the digits of a persisted GraphQL query's SHA-256 digest name no object. The digest is the operation
 * key, and a control must carry the terminal's key, so it is one value in both requests. A member beside it that changes
 * with the id (`extensions.team`) still names a second object.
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
const PLAIN = 'ab'.repeat(32)
const HOLDS_41 = `${'ab'.repeat(15)}41${'cd'.repeat(16)}`

interface Sent {
  readonly hash: (id: number) => string
  readonly extensions?: (id: number) => object
  readonly at?: (id: number) => string
}
const callOf = (id: number, { hash, extensions = () => ({}) }: Sent): Record<string, unknown> => ({
  operationName: 'UpdateNote',
  variables: { id, content: 'Please release for payment at once' },
  extensions: { persistedQuery: { version: 1, sha256Hash: hash(id) }, ...extensions(id) },
})
/** The pinned chain with the prober's two writes sent as persisted calls. */
const chainOf = (sent: Sent): ReturnType<typeof replayCase> => {
  const exchanges = PIN.exchanges.map(e => {
    const id = e.id === 'hop2_ctl' ? 40 : e.id === 'hop2_prb' ? 41 : null
    if (id === null) return e
    const errors = [{ message: 'forbidden', extensions: { code: 'FORBIDDEN' } }]
    const answer = id === 40 ? { data: null, errors } : { data: { updateNote: { id } } }
    return {
      ...e,
      method: 'POST',
      pathAndQuery: sent.at?.(id) ?? '/graphql',
      requestJson: callOf(id, sent),
      status: id === 40 ? 403 : 200,
      body: JSON.stringify(answer),
    }
  })
  return replayCase({ ...PIN, exchanges })
}
const targets = (body: object): readonly string[] => {
  const step = { id: 'w', arm: 'probe', method: 'POST', route: '/graphql', status: 200 }
  const requestHeaders = { 'content-type': 'application/json' }
  const asked = askedBy({
    exchangeId: 'w',
    step: { ...step, requestHeaders, requestBody: JSON.stringify(body) },
  } as unknown as Entry)
  assert.ok(asked, 'decodes')
  return targetsOf(asked, ['41'])
}

describe('the digits of a persisted query digest beside an object id', () => {
  it('TP twin: confirms the call whether or not the digest holds the digits', () => {
    for (const hash of [PLAIN, HOLDS_41]) {
      const r = chainOf({ hash: () => hash })
      assert.equal(r.confirmed, true, `${hash}: ${r.reason}`)
    }
  })

  it('TP twin: one team in both requests takes nothing away', () => {
    const r = chainOf({ hash: () => HOLDS_41, extensions: () => ({ team: 7 }) })
    assert.equal(r.confirmed, true, r.reason)
  })

  it('clean twin: rejects a team that changes with the id beside the digest or in the endpoint', () => {
    for (const hash of [PLAIN, HOLDS_41]) {
      const clean: readonly Omit<Sent, 'hash'>[] = [
        { extensions: id => ({ team: id }) },
        { extensions: id => ({ team: `team-${id}` }) },
        { extensions: id => ({ teams: { [id]: true } }) },
        { at: id => `/teams/${id}/graphql` },
      ]
      for (const [i, sent] of clean.entries())
        assert.equal(chainOf({ hash: () => hash, ...sent }).confirmed, false, `${hash} ${i}`)
    }
  })

  it('clean twin: rejects a digest that differs between the control and the terminal', () => {
    const hash = (id: number): string => HOLDS_41.replace('41', String(id))
    assert.equal(chainOf({ hash }).confirmed, false)
  })

  it('only a digest the operation key holds is skipped', () => {
    assert.deepEqual(targets(callOf(41, { hash: () => HOLDS_41 })), ['41'])
    // A client's own persisted id is no digest, and beside a document the key is the document's.
    assert.deepEqual(targets(callOf(41, { hash: () => 'team-41' })), [])
    const query = 'mutation UpdateNote($id: ID!) { updateNote(id: $id) { id } }'
    assert.deepEqual(targets({ ...callOf(41, { hash: () => HOLDS_41 }), query }), [])
  })

  it('clean twin: an id inside an inline argument name still counts', () => {
    const query = 'mutation U($id: ID!) { updateNote(id: $id, team41: true) { id } }'
    assert.deepEqual(targets({ query, variables: { id: 41 } }), [])
    const inline = 'mutation U { updateNote(id: 41, team41: true) { id } }'
    assert.deepEqual(targets({ query: inline }), [])
  })
})
