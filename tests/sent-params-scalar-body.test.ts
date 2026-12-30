/**
 * Which parameter a request tested when its JSON body is a scalar or a list of scalars, which no field name stands for, and
 * which GraphQL argument differs once defaults and conditions apply (Rung 1, hermetic, `$0`). No internal mock.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { changedParamsOf, sentParamsOf } from '../src/server/protocol/sent-params.ts'

const post = (body: unknown, path = '/items') => ({
  ...{ method: 'POST', path, headers: { 'content-type': 'application/json' } },
  body: JSON.stringify(body),
})
const custody = { kind: 'unattested' } as const

/** What `body` sent beside the constant `?locale=en`. */
function sent(body: unknown) {
  const [entry, ...more] = sentParamsOf(post(body, '/items?locale=en'))
  assert.ok(entry && more.length === 0)
  return { names: entry.names.map(p => `${p.plane}:${p.name}`), unread: entry.unread }
}

type Request = ReturnType<typeof post>
const changed = (probe: Request, control: Request) =>
  changedParamsOf({ request: probe, custody }, { request: control, custody })?.map(
    p => `${p.plane}:${p.name}`,
  ) ?? null

describe('a JSON body no field name stands for', () => {
  for (const body of ['hello', 123, true, null, [1, 2], ['a', 'b'], [[1]]])
    it(`reads ${JSON.stringify(body)} as unread, beside the names it did send`, () => {
      assert.deepEqual(sent(body), { names: ['query:locale'], unread: true })
    })

  it('names the fields of an object, and of every object in a list', () => {
    assert.deepEqual(sent({ a: 1 }), { names: ['query:locale', 'body:a'], unread: false })
    const list = { names: ['query:locale', 'body:a', 'body:b'], unread: false }
    assert.deepEqual(sent([{ a: 1 }, { b: 2 }]), list)
    assert.deepEqual(sent([{ a: 1 }, 2]), { names: ['query:locale', 'body:a'], unread: true })
  })
})

describe('what changed between two such bodies', () => {
  const [en, de] = ['/items?locale=en', '/items?locale=de']
  const pairs: [unknown, unknown][] = [
    ['hello', 'payload'],
    [123, 124],
    [true, false],
    [
      [1, 2],
      [1, 3],
    ],
    [['a'], ['a', 'b']],
    [{ a: 1 }, 'payload'],
  ]
  for (const [control, probe] of pairs)
    it(`never credits the query when ${JSON.stringify(control)} became ${JSON.stringify(probe)}`, () => {
      assert.equal(changed(post(probe, de), post(control, en)), null)
      assert.equal(changed(post(probe, en), post(control, en)), null)
    })

  it('credits the query alone when the body stayed the same', () => {
    for (const body of ['hello', 123, true, [1, 2], ['a', 'b']])
      assert.deepEqual(changed(post(body, de), post(body, en)), ['query:locale'])
  })

  it('names the changed field of an object, alone or in a list', () => {
    assert.deepEqual(changed(post({ a: 1, b: 2 }), post({ a: 1, b: 3 })), ['body:b'])
    assert.deepEqual(changed(post([{ a: 1, b: 2 }]), post([{ a: 1, b: 3 }])), ['body:b'])
    assert.deepEqual(changed(post([7, { b: 2 }]), post([7, { b: 3 }])), ['body:b'])
  })
})

describe('the GraphQL argument values two sends of one document gave a field', () => {
  const by = (query: string, control: object, probe: object) =>
    changed(
      post({ query, variables: probe }, '/graphql'),
      post({ query, variables: control }, '/graphql'),
    )

  it('compares a default with the value sent in its place', () => {
    const query =
      'query Q($n: Int = 10, $s: S = { by: [NAME], q: "x" }) { items(n: $n, s: $s) { id } }'
    assert.deepEqual(by(query, {}, { n: 10, s: { by: ['NAME'], q: 'x' } }), [])
    assert.deepEqual(by(query, {}, { n: 10, s: { by: ['NAME'], q: 'y' } }), ['graphql_arg:s.q'])
    assert.deepEqual(by(query, { n: 11 }, {}), ['graphql_arg:n'])
  })

  it('credits only the variable part of an argument that also holds literals', () => {
    const query = 'query Q($q: String) { items(where: { q: $q, state: OPEN }) { id } }'
    assert.deepEqual(by(query, { q: 'a' }, { q: 'b' }), ['graphql_arg:where.q'])
  })

  it('credits no argument of a field an unchanged condition left out', () => {
    const query =
      'query Q($on: Boolean = true, $id: ID) { me { id } item(id: $id) @include(if: $on) { id } }'
    const send = (on: boolean) => by(query, { on, id: '7' }, { on, id: '8' })
    assert.deepEqual(send(false), [])
    assert.deepEqual(send(true), ['graphql_arg:id'])
  })
})
