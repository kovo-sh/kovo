/**
 * The parameter names a run has sent, and the ones a page's forms offer (Rung 1, hermetic, `$0`): read off real sends
 * through `createSeamSend`, the broker and a loopback app. Names only: every value sent here is a sentinel that must not
 * appear in what the host keeps. No internal mock.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import {
  OriginBudgetBreaker,
  resolveHostTimeoutConfig,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import { UNTRACKED_DISPOSABLE_OBJECTS } from '../src/server/boundary/transport/run-disposable-objects.ts'
import { CSRF_HTML_SCAN_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-transport.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { extractHtmlFormActions } from '../src/server/core/http/csrf-extract.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createSeamSend } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { createV9BrokerTransport, type V9EgressCtx } from '../src/server/engine/live-egress.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { graphqlRootArgsOf } from '../src/server/protocol/graphql-root-args.ts'
import { type SentParams, sentParamsOf } from '../src/server/protocol/sent-params.ts'
import { primedEventStore } from './helpers/primed-event-store.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { createTestExecutionSeam, createTestSeamBridgeState } from './helpers/seam-test-factory.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const brokerStore = primedEventStore('dj2-sent-params', after)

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

function egressCtx(factLog: HostFactLog): V9EgressCtx {
  const grant: Grant = {
    origin,
    tier: 3,
    maxRpsPerOrigin: 300,
    allowLocalLab: true,
    canRead: o => o === origin,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
    personas: new Map(),
  }
  let n = 0
  return {
    host: {
      runtime: liveHostRuntime,
      signal: new AbortController().signal,
      broker: new SealedRunBroker({ rejectUnauthorized: false, storage: brokerStore }),
      storage: { checkBudgetExceeded: () => false, noteEndpointProbe: () => {}, event: () => {} },
      exchangeRecorder: { record: () => ({ id: `bx-${++n}` }) },
      trace: { count: () => {} },
    },
    run: { id: 'run-dj2', scopeRevision: 1 },
    assignmentId: 'asg-dj2',
    grant,
    secrets: [],
    metrics: { terminationReason: 'completed', probesSent: 0 },
    recordedExchanges: [],
    exchangeMeta: new Map(),
    disposableObjects: UNTRACKED_DISPOSABLE_OBJECTS,
    principalTiers: new Map(),
    deadlineMs: Date.now() + 60_000,
    breaker: new OriginBudgetBreaker(resolveHostTimeoutConfig()),
    factLog,
  } as unknown as V9EgressCtx
}

type Hop = Partial<Omit<RuntimeHttpRequest, 'url' | 'round'>>

function run() {
  const factLog = new HostFactLog()
  const transport = createV9BrokerTransport(egressCtx(factLog))
  const seam = createTestExecutionSeam({
    storage: realRunStore(after, { runs: ['run-dj2'] }).store,
    swarmRuntime: { factLog, persistSwarmLead: () => {} },
    v9Transport: transport,
  })
  const counters = new Map<string, number>()
  const st = createTestSeamBridgeState('run-dj2', seam, counters)
  const observed: (readonly SentParams[])[] = []
  const { send } = createSeamSend(
    st,
    new Set(),
    (hop, sent) => {
      observed.push(sent)
      assert.ok(!('sentParams' in hop), 'body names never ride the route hop')
    },
    transport,
  )
  /** What the host kept of one send, and the page it answered. */
  const sentBy = async (path: string, hop: Hop = {}) => {
    const round = { kind: 'no_round', reason: 'test' } as const
    const res = await send('anonymous', { method: 'POST', ...hop, url: `${origin}${path}`, round })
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

const json = (value: unknown): Hop => ({
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify(value),
})
const FORM = { 'content-type': 'application/x-www-form-urlencoded' }

describe('the parameter names a send carried', () => {
  it('reads query and body as different planes, over every body grammar', async () => {
    const { sentBy, counters } = run()
    const cases: [string, Hop, string[]][] = [
      ['/items?sortBy=asc&sortBy=desc', { method: 'GET' }, ['query:sortBy']],
      ['/items?sortBy=asc', json({ title: VALUE }), ['query:sortBy body:title']],
      ['/items?title=x', json({ title: VALUE }), ['query:title body:title']],
      [
        '/items',
        json([{ roleId: VALUE }, { roleId: VALUE, note: VALUE }]),
        ['body:roleId body:note'],
      ],
      [
        '/items',
        { headers: FORM, body: `ids[]=${VALUE}&ids=${VALUE}&user[role]=${VALUE}` },
        ['body:ids[] body:ids body:user[role]'],
      ],
      [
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
      ['/items', { headers: { 'content-type': 'text/plain' }, body: VALUE }, ['!']],
      ['/items', { headers: json(0).headers!, body: `{"title":"${VALUE}` }, ['!']],
    ]
    for (const [path, hop, expected] of cases)
      assert.deepEqual(spelled((await sentBy(path, hop)).sent), expected, `${path} ${hop.body}`)
    assert.equal(counters.get('sent_params.unread'), 2)
    assert.equal(counters.get('sent_params.query'), 3)
    assert.ok(counters.get('sent_params.body')! > 0)
    assert.equal(counters.get('sent_params.read_failed'), undefined)
  })

  it('names more fields than the codec keeps slots for', async () => {
    const names = Array.from(
      { length: 26 * 4 },
      (_, i) => `field${String.fromCharCode(97 + (i % 26))}${'abcd'[Math.floor(i / 26)]}`,
    )
    const { sent } = await run().sentBy('/items', json(Object.fromEntries(names.map(n => [n, 1]))))
    assert.deepEqual(
      sent[0]!.names.map(p => p.name),
      names,
    )
  })

  it('keeps no name that is itself data', async () => {
    const { sentBy } = run()
    const keyed = { 'alice@app-a.test': VALUE, 'bob@app-a.test': VALUE, [UUID]: 1, role: VALUE }
    assert.deepEqual(spelled((await sentBy('/items', json(keyed))).sent), ['body::id body:role'])
    const mint = 'plum-harbor'
    const minted = { ...json({ [mint]: VALUE, role: VALUE }), roundMints: [mint] }
    assert.deepEqual(spelled((await sentBy('/items', minted)).sent), ['body:role!'])
  })

  it('names a GraphQL argument by its schema path, per root field call', async () => {
    const { sentBy, counters } = run()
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
    const { sent } = await sentBy('/graphql?locale=en', json({ query, variables }))
    assert.deepEqual(spelled(sent), [
      'mutation updateItem graphql_arg:id graphql_arg:input.title graphql_arg:input.owner.roleId',
      'mutation updateItem graphql_arg:id graphql_arg:input.state graphql_arg:input.tags.label',
      'mutation archive graphql_arg:reason',
      'query:locale',
    ])
    assert.equal(counters.get('sent_params.root_field.mutation'), 3)
    const persisted = { extensions: { persistedQuery: { version: 1, sha256Hash: 'a'.repeat(64) } } }
    assert.deepEqual(spelled((await sentBy('/graphql', json(persisted))).sent), ['!'])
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

  it('unions every form of one operation, less tokens, the override and data names', async () => {
    const { body } = await run().sentBy('/forms', { method: 'GET' })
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
