/**
 * A run on a site whose API is GraphQL: once a path answered as GraphQL, a query sent there by POST reads. Everything else
 * stays refused on the live target: a mutation, a document or carrier the host cannot hold to one read, and every path that
 * gave no such answer. Real broker, real engine send lane, real HTTP.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { test, type TestContext } from 'node:test'
import { ConfirmedGraphqlEndpoints } from '../src/server/boundary/transport/confirmed-graphql-endpoints.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { realGrant } from './helpers/real-grant.ts'
import { realSeamSend } from './helpers/real-seam-send.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const JSON_TYPE = { 'content-type': 'application/json' }
const FEED = '{"query":"query Feed { feed { id title } }"}'
const TYPENAME_GET = '?query=%7B__typename%7D'

/** What the app's GraphQL server answers a document it was sent: the fields asked for and no other. */
const graphqlAnswer = (document: string): string =>
  document.includes('feed')
    ? '{"data":{"feed":[{"id":"1","title":"Hello"}]}}'
    : '{"data":{"__typename":"Query"}}'

async function start(
  t: TestContext,
  respond?: (req: IncomingMessage, res: ServerResponse) => void,
) {
  const arrived: string[] = []
  const answer = (req: IncomingMessage, res: ServerResponse) => {
    let body = ''
    req.on('data', chunk => (body += chunk))
    req.on('end', () => {
      arrived.push(`${req.method} ${req.url}`)
      if (respond) return respond(req, res)
      res.writeHead(200, JSON_TYPE).end(graphqlAnswer(body))
    })
  }
  const { origin } = await listenDisposable(t, answer)
  const { origin: otherOrigin } = await listenDisposable(t, answer)
  const run = realGrant(t, { origins: [origin, otherOrigin] })
  const { send } = realSeamSend(run)
  const ask = (
    method: string,
    path: string,
    body?: string,
    headers: Record<string, string> = {},
    at = origin,
  ) =>
    send('anonymous', {
      ...{ method, url: `${at}${path}` },
      ...(body === undefined ? {} : { body, headers: { ...JSON_TYPE, ...headers } }),
      round: { kind: 'no_round', reason: 'test' },
    })
  return { ask, arrived, otherOrigin, run }
}

const REFUSED = { reasonCode: 'shared_recon_destructive_refused' }

test("a run reads the app's GraphQL API by POST once the app answered there as GraphQL", async t => {
  const { ask, arrived, otherOrigin, run } = await start(t)
  await assert.rejects(ask('POST', '/graphql', FEED), REFUSED)
  assert.equal((await ask('GET', `/graphql${TYPENAME_GET}`)).status, 200)
  assert.equal((await ask('POST', '/graphql', FEED)).status, 200)
  const sent = arrived.length

  const persisted = { persistedQuery: { version: 1, sha256Hash: 'a'.repeat(64) } }
  const refused: Record<string, string> = {
    mutation: '{"query":"mutation Wipe { wipe { ok } }"}',
    'several operations':
      '{"query":"query A { feed { id } } mutation B { wipe { ok } }","operationName":"A"}',
    'a persisted-query hash': JSON.stringify({ extensions: persisted }),
    "a hash that is not the document's": JSON.stringify({
      query: '{ feed { id } }',
      extensions: persisted,
    }),
  }
  for (const [name, body] of Object.entries(refused))
    await assert.rejects(ask('POST', '/graphql', body), { ok: false }, name)
  await assert.rejects(ask('POST', '/graphql', FEED, { 'x-http-method-override': 'DELETE' }), {
    ok: false,
  })
  // Neither another path nor the same path of another origin answered.
  await assert.rejects(ask('POST', '/api/graphql', FEED), REFUSED)
  await assert.rejects(ask('POST', '/graphql', FEED, {}, otherOrigin), REFUSED)
  assert.equal(arrived.length, sent, 'no refused request reached the app')

  // The fact is the run's own and ends with it.
  run.broker.disposeRun(run.run.id)
  await assert.rejects(ask('POST', '/graphql', FEED), REFUSED)
})

const NOT_GRAPHQL: Record<string, (res: ServerResponse) => void> = {
  'a REST envelope': res => res.writeHead(200, JSON_TYPE).end('{"data":{"items":[]}}'),
  'a repeated key': res =>
    res.writeHead(200, JSON_TYPE).end('{"data":{"items":[]},"data":{"__typename":"Query"}}'),
  'an error status': res => res.writeHead(400, JSON_TYPE).end('{"data":{"__typename":"Query"}}'),
  'a page': res => res.writeHead(200, { 'content-type': 'text/html' }).end('<p>search</p>'),
}
for (const [name, respond] of Object.entries(NOT_GRAPHQL))
  test(`${name} confirms no path`, async t => {
    const { ask } = await start(t, (_req, res) => respond(res))
    await ask('GET', `/search${TYPENAME_GET}`)
    await assert.rejects(ask('POST', '/search', FEED), REFUSED)
  })

test('an answer the host cut confirms no path', () => {
  const confirmed = new ConfirmedGraphqlEndpoints()
  const hop = (bodyTruncated: boolean) => ({
    ...{ url: new URL(`https://app-a.example/graphql${TYPENAME_GET}`), method: 'GET', headers: {} },
    body: undefined,
    response: { status: 200, body: '{"data":{"__typename":"Query"}}', bodyTruncated },
  })
  confirmed.note('run', hop(true))
  assert.deepEqual(confirmed.of('run'), [])
  confirmed.note('run', hop(false))
  assert.deepEqual(confirmed.of('run'), ['https://app-a.example/graphql'])
  assert.deepEqual(confirmed.of('other'), [])
})
