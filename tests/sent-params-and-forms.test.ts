/**
 * The parameter names a run has sent, and the ones a page's forms offer (Rung 1, hermetic, `$0`): read off real sends
 * through `createSeamSend`, the broker and a loopback app. Names only: every value sent here is a sentinel that must not
 * appear in what the host keeps. No internal mock.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it, type TestContext } from 'node:test'
import { CSRF_HTML_SCAN_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-transport.ts'
import { extractHtmlFormActions } from '../src/server/core/http/csrf-extract.ts'
import { graphqlRootArgsOf } from '../src/server/protocol/graphql-root-args.ts'
import { type SentParams, sentParamsOf } from '../src/server/protocol/sent-params.ts'
import { checkRunGate } from './helpers/run-gate-check.ts'
import { type Lane, type LaneRequest, seamLanes } from './helpers/seam-lanes.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

/** SYNTHETIC: every value a request here carries starts with it. */
const VALUE = 'sentinelvalue'
const UUID = '5e0c2f4a-91b7-4d3e-8a66-0f1d2c3b4a59'

const FORMS_PAGE = `<!doctype html>
  <form action="/items" method="post">
    <input type="hidden" name="csrf_token" value=""><input type="hidden" name="form_token" value="">
    <input name="title" value="${VALUE}"><input name="ids[]"><input name="perm[alice@app-a.test]">
    <select name="state"><option value="${VALUE}">x</option></select></form>
  <form action="/items" method="post"><input type="hidden" name="_csrf" value="${VALUE}">
    <textarea name="note">${VALUE}</textarea><input name="title"><input name="item_${UUID}_qty">
    <input name="invite_token"></form>
  <form id="find" action="/items"><input name="q"><input name="elsewhere" form="other"></form>
  <select name="sortBy" form="find"></select>
  <form action="/items/new" method="post"><input name="_method" value="PUT"><input name="roleId"></form>`

const server = createServer((req, res) => {
  req.resume()
  req.on('end', () => {
    const isPage = req.url === '/forms'
    res.writeHead(200, { 'content-type': isPage ? 'text/html' : 'application/json' })
    res.end(isPage ? FORMS_PAGE : '{"ok":true}')
  })
})
let origin = ''
before(async () => {
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(async () => {
  server.closeAllConnections()
  await new Promise<void>(resolve => server.close(() => resolve()))
})

function run(t: TestContext) {
  const observed: (readonly SentParams[])[] = []
  const { send, counters } = seamLanes(t, { origin }, (hop, sent) => {
    observed.push(sent)
    assert.ok(!('sentParams' in hop), 'body names never ride the route hop')
  })
  /** What the host kept of one send, and the page it answered. */
  const sentBy = async (lane: Lane, path: string, hop: LaneRequest = {}) => {
    const res = await send(lane, path, hop)
    assert.equal(res.status, 200)
    const sent = observed.at(-1)!
    assert.ok(!JSON.stringify(sent).includes(VALUE), 'no value is kept')
    return { sent, body: res.body }
  }
  return { sentBy, counters }
}

/** `plane:name` of every entry, `!` when unread, a root field in front. */
const spelled = (sent: readonly SentParams[]): string[] =>
  sent.map(({ rootField, names, unread }) => {
    const root = rootField === null ? '' : `${rootField.opType} ${rootField.field} `
    return `${root}${names.map(p => `${p.plane}:${p.name}`).join(' ')}${unread ? '!' : ''}`
  })

const json = (value: unknown): LaneRequest => ({
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify(value),
})
const FORM = { 'content-type': 'application/x-www-form-urlencoded' }

describe('the parameter names a send carried', () => {
  it('reads query and body as different planes, over every body grammar', async t => {
    const { sentBy, counters } = run(t)
    // The shared exploring send where the grant allows it; a role, a file or an unreadable body goes out in a proof round.
    const cases: [Lane, string, LaneRequest, string[]][] = [
      ['explore', '/items?sortBy=asc&sortBy=desc', { method: 'GET' }, ['query:sortBy']],
      ['explore', '/items?sortBy=asc', json({ title: VALUE }), ['query:sortBy body:title']],
      ['explore', '/items?title=x', json({ title: VALUE }), ['query:title body:title']],
      [
        'prove',
        '/items',
        json([{ roleId: VALUE }, { roleId: VALUE, note: VALUE }]),
        ['body:roleId body:note'],
      ],
      [
        'prove',
        '/items',
        { headers: FORM, body: `ids[]=${VALUE}&ids=${VALUE}&user[role]=${VALUE}` },
        ['body:ids[] body:ids body:user[role]'],
      ],
      [
        'prove',
        '/items',
        {
          multipartParts: [
            { name: 'title', value: VALUE },
            {
              name: 'file',
              filename: 'a.bin',
              contentBase64: Buffer.from(VALUE).toString('base64'),
            },
          ],
        },
        ['body:title body:file header:file.filename'],
      ],
      ['prove', '/items', { headers: { 'content-type': 'text/plain' }, body: VALUE }, ['!']],
      ['prove', '/items', { headers: json(0).headers!, body: `{"title":"${VALUE}` }, ['!']],
    ]
    for (const [lane, path, hop, expected] of cases)
      assert.deepEqual(
        spelled((await sentBy(lane, path, hop)).sent),
        expected,
        `${path} ${hop.body}`,
      )
    assert.equal(counters.get('sent_params.unread'), 2)
    assert.equal(counters.get('sent_params.query'), 3)
    assert.ok(counters.get('sent_params.body')! > 0)
    assert.equal(counters.get('sent_params.read_failed'), undefined)
  })

  it('names more fields than the codec keeps slots for', async t => {
    const names = Array.from(
      { length: 26 * 4 },
      (_, i) => `field${String.fromCharCode(97 + (i % 26))}${'abcd'[Math.floor(i / 26)]}`,
    )
    const { sent } = await run(t).sentBy(
      'explore',
      '/items',
      json(Object.fromEntries(names.map(n => [n, 1]))),
    )
    assert.deepEqual(
      sent[0]!.names.map(p => p.name),
      names,
    )
  })

  it('keeps no name that is itself data', async t => {
    const { sentBy } = run(t)
    const keyed = { 'alice@app-a.test': VALUE, 'bob@app-a.test': VALUE, [UUID]: 1, role: VALUE }
    assert.deepEqual(spelled((await sentBy('prove', '/items', json(keyed))).sent), [
      'body::id body:role',
    ])
    const mint = 'plum-harbor'
    const minted = { ...json({ [mint]: VALUE, role: VALUE }), roundMints: [mint] }
    assert.deepEqual(spelled((await sentBy('prove', '/items', minted)).sent), ['body:role!'])
  })

  it('names a GraphQL argument by its schema path, per root field call', async t => {
    const { sentBy, counters } = run(t)
    const query = `mutation M($i: ItemInput!, $id: ID!, $off: Boolean!, $unset: Int, $unused: Int) {
      a: updateItem(id: $id, input: $i, rank: $unset) { id }
      b: updateItem(id: $id, input: { state: OPEN, tags: [{ label: "${VALUE}" }] }) { id }
      ...Rest
      dropped: purge(all: true) @skip(if: true) { id }
      off: purge(scope: "x") @include(if: $off) { id }
    }
    fragment Rest on Mutation { archive(reason: "${VALUE}") }`
    const variables = {
      ...{ i: { title: VALUE, owner: { roleId: VALUE } }, id: VALUE },
      ...{ off: false, unused: 1 },
    }
    const { sent } = await sentBy('prove', '/graphql?locale=en', json({ query, variables }))
    assert.deepEqual(spelled(sent), [
      'mutation updateItem graphql_arg:id graphql_arg:input.title graphql_arg:input.owner.roleId',
      'mutation updateItem graphql_arg:id graphql_arg:input.state graphql_arg:input.tags.label',
      'mutation archive graphql_arg:reason',
      'query:locale',
    ])
    assert.equal(counters.get('sent_params.root_field.mutation'), 3)
    const persisted = { extensions: { persistedQuery: { version: 1, sha256Hash: 'a'.repeat(64) } } }
    assert.deepEqual(spelled((await sentBy('prove', '/graphql', json(persisted))).sent), ['!'])
  })
})

describe('readings no loopback send is needed for', () => {
  const headers = { 'content-type': 'multipart/form-data; boundary=b' }
  const part = (name: string, value: string) =>
    `--b\r\nContent-Disposition: form-data; name="${name}"\r\n\r\n${value}\r\n`

  it('marks a multipart body past the parse bound unread', () => {
    const req = (value: string) => ({
      ...{ method: 'POST', path: '/items', headers },
      body: `${part('title', value)}--b--\r\n`,
    })
    assert.deepEqual(spelled(sentParamsOf(req('x'))), ['body:title'])
    assert.deepEqual(spelled(sentParamsOf(req('x'.repeat(262_145)))), ['!'])
  })

  it('selects by operationName, applies defaults, and never guesses a condition', () => {
    const two = 'query A { a(x: 1) } query B($y: Int = 2) { b(y: $y) }'
    assert.deepEqual(spelled(graphqlRootArgsOf(two, undefined, 'B')), ['query b graphql_arg:y'])
    assert.deepEqual(spelled(graphqlRootArgsOf(two, undefined, null)), ['!'])
    const open = 'query($c: Boolean!) { a(x: 1) @skip(if: $c) b(y: 1) }'
    assert.deepEqual(spelled(graphqlRootArgsOf(open, {}, null)), ['query b graphql_arg:y', '!'])
    assert.deepEqual(spelled(graphqlRootArgsOf('{ nope', {}, null)), ['!'])
  })
})

describe('the fields a page offers through its forms', () => {
  const actionsOf = (html: string) =>
    extractHtmlFormActions('text/html', html, new URL('http://app-a.test/forms')).map(
      ({ method, path, fields, unread }) =>
        `${method} ${path} ${fields.map(p => `${p.plane}:${p.name}`).join(' ')}${unread ? '!' : ''}`,
    )

  it('unions every form of one operation, less tokens, the override and data names', async t => {
    const { body } = await run(t).sentBy('explore', '/forms', { method: 'GET' })
    const actions = actionsOf(body)
    assert.deepEqual(actions, [
      'POST /items body:title body:ids[] body:perm[:id] body:state body:note body:item_:id_qty body:invite_token',
      'GET /items query:q query:sortBy',
      'PUT /items/new body:roleId',
    ])
    assert.ok(!actions.join().includes(VALUE))
  })

  it('says so when the page was cut at the scan bound', () => {
    const form = '<form action="/items" method="post"><input name="title"></form>'
    assert.deepEqual(actionsOf(form), ['POST /items body:title'])
    const long = form + ' '.repeat(CSRF_HTML_SCAN_BUDGETS.maxScanChars)
    assert.deepEqual(actionsOf(long), ['POST /items body:title!'])
  })
})

it('the run of these cases still refuses what its operator did not allow', checkRunGate)
