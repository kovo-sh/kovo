/**
 * GitHub OAuth wrong-client-secret refusal, through the Kovo compatibility layer and in the shared probe predicate.
 * Layer: a fake Emulate (127.0.0.1) that refuses a wrong secret the way Emulate 0.15.0 does (200, JSON `error` +
 * `error_description`, no token, and only body client credentials) sits behind the real proxy with GitHub's real fixes;
 * both client auth methods must come back refused GitHub's way (200, `error` + `error_description` + `error_uri`, JSON
 * for `Accept: application/json`, form-encoded otherwise) with no token. Probe: the refusal predicate counts
 * no-token-plus-OAuth-error at any status, and `tokenErrorBody` finds the body openid-client nests two causes deep.
 * No Docker, Emulate or network beyond loopback.
 */
import assert from 'node:assert/strict'
import http from 'node:http'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import {
  refusedAtTokenEndpoint,
  tokenErrorBody,
  wire,
} from '../scripts/emulate-compat/probe/lib.js'

const LAYER_DIR = resolve(import.meta.dirname, '..', 'packages', 'cli', 'assets', 'emulate-compat')
const { createProxy } = await import(pathToFileURL(join(LAYER_DIR, 'proxy.mjs')).href)
const { loadFixes } = await import(pathToFileURL(join(LAYER_DIR, 'layer.mjs')).href)

const SEED = { tokens: {}, github: { port: 4001, strict_scopes: true, apps: [] } }
const CLIENT = { id: 'Iv1.probe', secret: 'probe-secret' }
const TOKEN_PATH = '/login/oauth/access_token'
const ERROR_URI =
  'https://docs.github.com/apps/managing-oauth-apps/troubleshooting-oauth-app-access-token-request-errors/' +
  '#incorrect-client-credentials'

/** Emulate 0.15.0's token endpoint: body credentials only; a mismatch answers 200 JSON without `error_uri`. */
async function fakeEmulate() {
  const server = http.createServer(async (req, res) => {
    let text = ''
    for await (const chunk of req) text += chunk
    const fields = (req.headers['content-type'] ?? '').includes('json')
      ? JSON.parse(text)
      : Object.fromEntries(new URLSearchParams(text))
    const ok = fields.client_id === CLIENT.id && fields.client_secret === CLIENT.secret
    const body = ok
      ? { access_token: 'gho_issued', token_type: 'bearer', scope: 'repo' }
      : {
          error: 'incorrect_client_credentials',
          error_description: 'The client_id and/or client_secret passed are incorrect.',
        }
    res
      .writeHead(200, { 'content-type': 'application/json; charset=UTF-8' })
      .end(JSON.stringify(body))
  })
  await new Promise(r => server.listen(0, '127.0.0.1', r))
  return server
}

/** Run `fn(exchange)` against the GitHub layer proxy in front of the fake Emulate. */
async function withLayer(fn) {
  const upstream = await fakeEmulate()
  const fixes = (await loadFixes(['github'], SEED, { env: {}, log: () => {}, fronted: [] })).get(
    'github',
  )
  const proxy = createProxy({
    service: 'github',
    upstreamPort: upstream.address().port,
    fixes,
    log: () => {},
  })
  await new Promise(r => proxy.listen(0, '127.0.0.1', r))
  /** One code exchange with `secret` sent as client_secret_post or client_secret_basic. */
  const exchange = async ({ style, secret, accept }) => {
    const form = new URLSearchParams({ grant_type: 'authorization_code', code: 'c1' })
    const headers = { 'content-type': 'application/x-www-form-urlencoded' }
    if (accept !== null) headers.accept = accept
    if (style === 'client_secret_post') {
      form.set('client_id', CLIENT.id)
      form.set('client_secret', secret)
    } else {
      headers.authorization = `Basic ${Buffer.from(`${CLIENT.id}:${secret}`).toString('base64')}`
    }
    const url = `http://127.0.0.1:${proxy.address().port}${TOKEN_PATH}`
    const res = await fetch(url, { method: 'POST', headers, body: form.toString() })
    return {
      status: res.status,
      type: res.headers.get('content-type') ?? '',
      text: await res.text(),
    }
  }
  try {
    await fn(exchange)
  } finally {
    await new Promise(r => (proxy.close(r), proxy.closeAllConnections()))
    await new Promise(r => (upstream.close(r), upstream.closeAllConnections()))
  }
}

const REFUSAL = {
  error: 'incorrect_client_credentials',
  error_description: 'The client_id and/or client_secret passed are incorrect.',
  error_uri: ERROR_URI,
}

for (const style of ['client_secret_post', 'client_secret_basic']) {
  test(`layer: a wrong secret (${style}) is refused GitHub's way, JSON for Accept: application/json`, () =>
    withLayer(async exchange => {
      const res = await exchange({ style, secret: 'wrong', accept: 'application/json' })
      assert.equal(res.status, 200)
      assert.match(res.type, /^application\/json/)
      assert.deepEqual(JSON.parse(res.text), REFUSAL)
    }))

  test(`layer: a wrong secret (${style}) is refused form-encoded when the client does not ask for JSON`, () =>
    withLayer(async exchange => {
      const res = await exchange({ style, secret: 'wrong', accept: null })
      assert.equal(res.status, 200)
      assert.match(res.type, /^application\/x-www-form-urlencoded/)
      assert.deepEqual(Object.fromEntries(new URLSearchParams(res.text)), REFUSAL)
    }))

  test(`layer: the right secret (${style}) still gets Emulate's token answer unchanged`, () =>
    withLayer(async exchange => {
      const res = await exchange({ style, secret: CLIENT.secret, accept: 'application/json' })
      assert.equal(res.status, 200)
      assert.equal(JSON.parse(res.text).access_token, 'gho_issued')
    }))
}

/** POST once to a loopback token endpoint answering `status` and classify with the client-surfaced `body`. */
async function classify(status, body) {
  const server = http.createServer((_req, res) => res.writeHead(status).end())
  await new Promise(r => server.listen(0, '127.0.0.1', r))
  const endpoint = `http://localhost:${server.address().port}${TOKEN_PATH}`
  try {
    const mark = wire.length
    await (await fetch(endpoint, { method: 'POST', body: 'x=1' })).text()
    return refusedAtTokenEndpoint('wrong-secret', mark, endpoint, body)
  } finally {
    await new Promise(r => (server.close(r), server.closeAllConnections()))
  }
}

test('probe: no access_token plus an OAuth error code is a refusal at any status', async () => {
  for (const status of [200, 400, 403, 503])
    assert.deepEqual(
      await classify(status, { error: 'incorrect_client_credentials' }),
      { kind: 'works' },
      `${status}`,
    )
  const bare = await classify(200, {})
  assert.equal(bare.kind, 'differs')
  assert.match(bare.detail, /answered 200 without an OAuth error code/)
  assert.equal((await classify(200, { error: 'x', access_token: 'at' })).kind, 'unsafe')
})

test("probe: tokenErrorBody finds the 200 body openid-client nests under oauth4webapi's error", () => {
  // openid-client 6.9.1 throws ClientError('invalid response encountered', { cause: OperationProcessingError }) whose
  // own cause is `{ body }` (oauth4webapi 3.8.9, missing `access_token`).
  const inner = new Error('"response" body "access_token" property must be a string', {
    cause: { body: REFUSAL },
  })
  const outer = Object.assign(new Error('invalid response encountered', { cause: inner }), {
    code: 'OAUTH_INVALID_RESPONSE',
  })
  assert.deepEqual(tokenErrorBody(outer), REFUSAL)
  const cyclic = new Error('loop')
  cyclic.cause = cyclic
  assert.equal(tokenErrorBody(cyclic), null)
})
