/**
 * Kovo compatibility layer core (`packages/cli/assets/emulate-compat/`): the per-service credential gate answers an
 * unknown credential the way the vendor does before Emulate sees it, GitHub's client_secret_basic token exchange is
 * moved into the body, a failing fix answers 502, public seed ports map to Emulate's internal ports (new ones when
 * something else took them), a taken public port is named, a killed layer leaves no Emulate behind, and nothing is ever
 * forwarded to a host other than Emulate on loopback. A fake upstream HTTP server stands in for Emulate: no real
 * Emulate, Docker or network.
 */
import assert from 'node:assert/strict'
import { generateKeyPairSync, sign } from 'node:crypto'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { once } from 'node:events'
import http from 'node:http'
import { tmpdir } from 'node:os'
import { delimiter, join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { claimPort } from './helpers/claimed-port.ts'
import { listenDisposable, spawnDisposable } from './helpers/disposable.ts'

const LAYER_DIR = resolve(import.meta.dirname, '..', 'packages', 'cli', 'assets', 'emulate-compat')
const { createProxy } = await import(pathToFileURL(join(LAYER_DIR, 'proxy.mjs')).href)
const { loadFixes, parseStartArgs, startLayer } = await import(
  pathToFileURL(join(LAYER_DIR, 'layer.mjs')).href
)

const SEED = {
  tokens: {
    ghp_seeded000: { login: 'alice', scopes: ['repo'] },
    sk_test_seeded: { login: 'alice', scopes: [] },
  },
  github: { port: 4001, baseUrl: 'http://emulate:4001', strict_scopes: true, apps: [] },
  slack: {
    port: 4003,
    strict_scopes: true,
    tokens: [{ token: 'xoxb-seeded', user: 'dev', scopes: [] }],
  },
  stripe: { port: 4009, strict_scopes: true, api_keys: ['sk_test_stripe_seeded'] },
  clerk: { port: 4011 },
}

/** A fake Emulate: records every request (with its body) and answers with `handler` or a 200 echo. */
async function fakeUpstream(handler = null, port = 0) {
  const requests = []
  const server = http.createServer(async (req, res) => {
    const chunks = []
    for await (const chunk of req) chunks.push(chunk)
    const seen = {
      method: req.method,
      url: req.url,
      headers: req.headers,
      body: Buffer.concat(chunks).toString('utf8'),
    }
    requests.push(seen)
    if (handler !== null) return handler(seen, res)
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ echoed: seen.url }))
  })
  await new Promise(r => server.listen(port, '127.0.0.1', r))
  return { port: server.address().port, requests, close: () => new Promise(r => server.close(r)) }
}

/** Start one service's proxy in front of `upstreamPort`, with its real fixes (or `fixes`). */
async function startProxy(service, upstreamPort, { seed = SEED, fixes = null } = {}) {
  const logs = []
  const loaded =
    fixes ??
    (await loadFixes([service], seed, { env: {}, log: () => {}, fronted: [] })).get(service)
  const server = createProxy({ service, upstreamPort, fixes: loaded, log: line => logs.push(line) })
  await new Promise(r => server.listen(0, '127.0.0.1', r))
  return {
    port: server.address().port,
    logs,
    close: () => new Promise(r => (server.close(r), server.closeAllConnections())),
  }
}

/** One raw HTTP request (raw so a test can send an absolute-form target). */
function send(port, { method = 'GET', path = '/', headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, method, path, headers }, res => {
      const chunks = []
      res.on('data', c => chunks.push(c))
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8')
        let json = null
        try {
          json = JSON.parse(text)
        } catch {}
        resolve({ status: res.statusCode, headers: res.headers, text, json })
      })
    })
    req.on('error', reject)
    req.end(body ?? undefined)
  })
}

const bearer = token => ({ authorization: `Bearer ${token}` })
const basic = (user, password) => ({
  authorization: `Basic ${Buffer.from(`${user}:${password}`).toString('base64')}`,
})
const form = fields => ({
  'content-type': 'application/x-www-form-urlencoded',
  body: new URLSearchParams(fields).toString(),
})

async function withProxy(service, run, opts = {}) {
  const upstream = await fakeUpstream(opts.handler ?? null)
  const proxy = await startProxy(service, upstream.port, opts)
  try {
    await run({ upstream, proxy })
  } finally {
    await proxy.close()
    await upstream.close()
  }
}

test('the health path answers without a credential or a log line, and follows Emulate', async t => {
  const env = { KOVO_S3_ACCESS_KEY_ID: 'AKIALABKEY', KOVO_S3_SECRET_ACCESS_KEY: 'lab-only' }
  const seed = { ...SEED, aws: { port: 4007, s3: { buckets: [{ name: 'app-a-uploads' }] } } }
  const services = ['aws', 'slack', 'github']
  const loaded = await loadFixes(services, seed, { env, log: () => {}, fronted: [] })
  for (const service of services) {
    // Claimed: once it is closed, no other test answers on it.
    const upstream = await fakeUpstream(null, await claimPort(t))
    const proxy = await startProxy(service, upstream.port, { fixes: loaded.get(service) })
    try {
      const health = () => send(proxy.port, { path: '/_kovo/health' })
      assert.equal((await health()).status, 200, service)
      assert.deepEqual([proxy.logs, upstream.requests], [[], []], service)
      await upstream.close()
      assert.equal((await health()).status, 503, service)
      assert.deepEqual(proxy.logs, [], service)
    } finally {
      await proxy.close()
      await upstream.close()
    }
  }
})

test('github gate answers a made-up token with 401 Bad credentials and never reaches Emulate', () =>
  withProxy('github', async ({ upstream, proxy }) => {
    const res = await send(proxy.port, { path: '/user', headers: bearer('ghp_madeup') })
    assert.equal(res.status, 401)
    assert.equal(res.headers['content-type'], 'application/json; charset=utf-8')
    assert.deepEqual(res.json, {
      message: 'Bad credentials',
      documentation_url: 'https://docs.github.com/rest',
      status: '401',
    })
    assert.equal(upstream.requests.length, 0)
    assert.equal(proxy.logs.length, 1)
    assert.match(proxy.logs[0], /fix=github-credential-gate refused-unknown-credential GET \/user$/)
    assert.ok(!proxy.logs[0].includes('ghp_madeup'), 'the log never carries the credential')
    for (const headers of [
      { authorization: 'token ghp_madeup' },
      basic('alice', 'ghp_seeded000'),
      { authorization: 'Digest x' },
    ]) {
      assert.equal(
        (await send(proxy.port, { path: '/user', headers })).status,
        401,
        JSON.stringify(headers),
      )
    }
    assert.equal((await send(proxy.port, { path: '/user?access_token=ghp_madeup' })).status, 401)
    assert.equal(upstream.requests.length, 0)
  }))

test('github gate forwards seeded tokens and anonymous requests unchanged', () =>
  withProxy('github', async ({ upstream, proxy }) => {
    assert.equal(
      (await send(proxy.port, { path: '/user', headers: bearer('ghp_seeded000') })).status,
      200,
    )
    assert.equal(
      (await send(proxy.port, { path: '/user', headers: { authorization: 'token ghp_seeded000' } }))
        .status,
      200,
    )
    assert.equal((await send(proxy.port, { path: '/repos/alice/app-a' })).status, 200)
    assert.deepEqual(
      upstream.requests.map(r => [r.url, r.headers.authorization]),
      [
        ['/user', 'Bearer ghp_seeded000'],
        ['/user', 'token ghp_seeded000'],
        ['/repos/alice/app-a', undefined],
      ],
    )
    assert.deepEqual(proxy.logs, [], 'a fix that changes nothing logs nothing')
  }))

test('github gate accepts the access token Emulate issued at the OAuth token endpoint, read from Emulate itself', () => {
  const handler = (seen, res) => {
    if (seen.url === '/login/oauth/access_token') {
      res.writeHead(200, { 'content-type': 'application/x-www-form-urlencoded' })
      return res.end('access_token=gho_issued123&scope=repo&token_type=bearer')
    }
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end('{}')
  }
  return withProxy(
    'github',
    async ({ proxy }) => {
      assert.equal(
        (await send(proxy.port, { path: '/user', headers: bearer('gho_issued123') })).status,
        401,
      )
      const { body, ...headers } = form({ client_id: 'Iv1.a', client_secret: 's', code: 'c' })
      const exchange = await send(proxy.port, {
        method: 'POST',
        path: '/login/oauth/access_token',
        headers,
        body,
      })
      assert.equal(
        exchange.text,
        'access_token=gho_issued123&scope=repo&token_type=bearer',
        'the answer passes unchanged',
      )
      assert.equal(
        (await send(proxy.port, { path: '/user', headers: bearer('gho_issued123') })).status,
        200,
      )
      // A token the app merely sends to the token endpoint does not become accepted.
      const fake = await send(proxy.port, {
        method: 'POST',
        path: '/login/oauth/access_token',
        headers: bearer('gho_app_said'),
        body,
      })
      assert.equal(fake.status, 200)
      assert.equal(
        (await send(proxy.port, { path: '/user', headers: bearer('gho_app_said') })).status,
        401,
      )
    },
    { handler },
  )
})

test('github gate accepts an App JWT signed by a seeded app key and the installation token minted for it', async () => {
  const { privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  })
  const other = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  })
  const jwt = (key, iss) => {
    const part = v => Buffer.from(JSON.stringify(v)).toString('base64url')
    const head = `${part({ alg: 'RS256', typ: 'JWT' })}.${part({ iss, iat: 1, exp: 2 })}`
    return `${head}.${sign('sha256', Buffer.from(head), key).toString('base64url')}`
  }
  const seed = {
    ...SEED,
    github: { ...SEED.github, apps: [{ app_id: 7, slug: 'lab-app', private_key: privateKey }] },
  }
  const handler = (seen, res) => {
    res.writeHead(201, { 'content-type': 'application/json; charset=utf-8' })
    res.end(
      seen.url.endsWith('/access_tokens')
        ? JSON.stringify({ token: 'ghs_install1', expires_at: 'x' })
        : '{}',
    )
  }
  await withProxy(
    'github',
    async ({ proxy }) => {
      assert.equal(
        (await send(proxy.port, { path: '/app', headers: bearer(jwt(other.privateKey, 7)) }))
          .status,
        401,
      )
      assert.equal(
        (await send(proxy.port, { path: '/app', headers: bearer(jwt(privateKey, 8)) })).status,
        401,
      )
      assert.equal(
        (await send(proxy.port, { path: '/app', headers: bearer(jwt(privateKey, 7)) })).status,
        201,
      )
      assert.equal(
        (
          await send(proxy.port, {
            path: '/installation/repositories',
            headers: bearer('ghs_install1'),
          })
        ).status,
        401,
      )
      const mint = await send(proxy.port, {
        method: 'POST',
        path: '/app/installations/1/access_tokens',
        headers: bearer(jwt(privateKey, 7)),
      })
      assert.equal(mint.status, 201)
      assert.equal(
        (
          await send(proxy.port, {
            path: '/installation/repositories',
            headers: bearer('ghs_install1'),
          })
        ).status,
        201,
      )
    },
    { handler, seed },
  )
})

test('github token exchange with HTTP Basic client auth is rewritten to body params; body params pass unchanged', () =>
  withProxy('github', async ({ upstream, proxy }) => {
    const { body, ...headers } = form({
      grant_type: 'authorization_code',
      code: 'abc',
      redirect_uri: 'http://app:3000/cb',
    })
    const res = await send(proxy.port, {
      method: 'POST',
      path: '/login/oauth/access_token',
      headers: { ...headers, ...basic('Iv1.lab', 'sec%2Fret'), accept: 'application/json' },
      body,
    })
    assert.equal(res.status, 200)
    const [seen] = upstream.requests
    assert.equal(seen.headers.authorization, undefined, 'the Basic header is removed')
    assert.equal(seen.headers['content-type'], 'application/x-www-form-urlencoded')
    assert.equal(seen.headers.accept, 'application/json')
    assert.deepEqual(Object.fromEntries(new URLSearchParams(seen.body)), {
      grant_type: 'authorization_code',
      code: 'abc',
      redirect_uri: 'http://app:3000/cb',
      client_id: 'Iv1.lab',
      client_secret: 'sec/ret',
    })
    assert.equal(Number(seen.headers['content-length']), Buffer.byteLength(seen.body))
    assert.match(
      proxy.logs.join('\n'),
      /fix=github-oauth-basic-to-body moved-basic-client-auth-to-body POST \/login\/oauth\/access_token/,
    )
    assert.ok(!proxy.logs.join('\n').includes('sec'), 'the log never carries the client secret')

    await send(proxy.port, {
      method: 'POST',
      path: '/login/oauth/access_token',
      headers: { 'content-type': 'application/json', ...basic('Iv1.lab', 'secret') },
      body: JSON.stringify({ code: 'def' }),
    })
    assert.deepEqual(JSON.parse(upstream.requests[1].body), {
      code: 'def',
      client_id: 'Iv1.lab',
      client_secret: 'secret',
    })

    const post = form({ client_id: 'Iv1.lab', client_secret: 'secret', code: 'ghi' })
    await send(proxy.port, {
      method: 'POST',
      path: '/login/oauth/access_token',
      headers: { 'content-type': post['content-type'] },
      body: post.body,
    })
    assert.equal(
      upstream.requests[2].body,
      post.body,
      'client_secret_post bodies pass byte for byte',
    )
    assert.equal(proxy.logs.length, 2)
  }))

test('a fix that throws answers 502 naming the fix, and nothing reaches Emulate', async () => {
  const conflict = form({ client_id: 'Iv1.other', code: 'x' })
  await withProxy('github', async ({ upstream, proxy }) => {
    const res = await send(proxy.port, {
      method: 'POST',
      path: '/login/oauth/access_token',
      headers: { 'content-type': conflict['content-type'], ...basic('Iv1.lab', 'secret') },
      body: conflict.body,
    })
    assert.equal(res.status, 502)
    assert.equal(res.json.error, 'kovo_compat_fix_failed')
    assert.match(
      res.json.message,
      /github-oauth-basic-to-body failed: the body's client_id differs/,
    )
    assert.equal(upstream.requests.length, 0)
  })
  const boom = {
    id: 'test-boom',
    probe: 'none',
    appliesTo: () => true,
    onResponse: () => {
      throw new Error('kaput')
    },
  }
  await withProxy(
    'github',
    async ({ upstream, proxy }) => {
      const res = await send(proxy.port, { path: '/user' })
      assert.equal(res.status, 502)
      assert.deepEqual(res.json, {
        error: 'kovo_compat_fix_failed',
        message: 'Kovo compatibility layer fix test-boom failed: kaput',
      })
      assert.equal(upstream.requests.length, 1)
      assert.match(proxy.logs[0], /fix=test-boom failed GET \/user/)
    },
    { fixes: [boom] },
  )
})

test('clerk gate refuses a made-up secret key in Clerk shape and accepts seeded keys and issued OAuth tokens', () => {
  const handler = (seen, res) => {
    res.writeHead(200, { 'content-type': 'application/json; charset=UTF-8' })
    res.end(
      seen.url === '/oauth/token'
        ? JSON.stringify({ access_token: 'oat_issued', token_type: 'Bearer' })
        : '{}',
    )
  }
  return withProxy(
    'clerk',
    async ({ upstream, proxy }) => {
      const res = await send(proxy.port, { path: '/v1/users', headers: bearer('sk_test_madeup') })
      assert.equal(res.status, 401)
      assert.equal(res.headers['content-type'], 'application/json')
      assert.equal(res.json.errors[0].code, 'authentication_invalid')
      assert.equal(upstream.requests.length, 0)
      assert.equal(
        (await send(proxy.port, { path: '/v1/users', headers: bearer('sk_test_seeded') })).status,
        200,
      )
      assert.equal(
        (await send(proxy.port, { path: '/oauth/userinfo', headers: bearer('oat_issued') })).status,
        401,
      )
      // client_secret_basic at the token endpoint is OAuth client auth, left to Emulate's own client check.
      const token = await send(proxy.port, {
        method: 'POST',
        path: '/oauth/token',
        headers: basic('clerk_client', 'secret'),
        body: 'code=x',
      })
      assert.equal(token.status, 200)
      assert.equal(
        upstream.requests.at(-1).headers.authorization,
        basic('clerk_client', 'secret').authorization,
      )
      assert.equal(
        (await send(proxy.port, { path: '/oauth/userinfo', headers: bearer('oat_issued') })).status,
        200,
      )
    },
    { handler },
  )
})

test('slack gate refuses unknown tokens in header, query and body with HTTP 200 invalid_auth', () =>
  withProxy('slack', async ({ upstream, proxy }) => {
    const refusals = [
      { method: 'POST', path: '/api/auth.test', headers: bearer('xoxb-madeup') },
      { method: 'GET', path: '/api/auth.test?token=xoxb-madeup' },
      {
        method: 'POST',
        path: '/api/chat.postMessage',
        ...(f => ({ headers: { 'content-type': f['content-type'] }, body: f.body }))(
          form({ token: 'xoxb-madeup', channel: 'C1' }),
        ),
      },
      {
        method: 'POST',
        path: '/api/chat.postMessage',
        headers: { 'content-type': 'application/json', ...bearer('xoxb-seeded') },
        body: JSON.stringify({ token: 'xoxb-madeup' }),
      },
      {
        method: 'POST',
        path: '/api/files.upload',
        headers: { 'content-type': 'multipart/form-data; boundary=b' },
        body: '--b--',
      },
    ]
    for (const r of refusals) {
      const res = await send(proxy.port, r)
      assert.equal(res.status, 200, r.path)
      assert.equal(res.headers['content-type'], 'application/json; charset=utf-8')
      assert.deepEqual(res.json, { ok: false, error: 'invalid_auth' }, JSON.stringify(r))
    }
    assert.equal(upstream.requests.length, 0)
    const f = form({ token: 'xoxb-seeded', channel: 'C1' })
    for (const r of [
      { method: 'POST', path: '/api/auth.test', headers: bearer('xoxb-seeded') },
      {
        method: 'POST',
        path: '/api/chat.postMessage',
        headers: { 'content-type': f['content-type'] },
        body: f.body,
      },
      {
        method: 'POST',
        path: '/api/files.upload',
        headers: { 'content-type': 'multipart/form-data; boundary=b', ...bearer('xoxb-seeded') },
        body: '--b--',
      },
      { method: 'POST', path: '/api/api.test' },
    ]) {
      assert.equal((await send(proxy.port, r)).status, 200)
    }
    assert.equal(upstream.requests.length, 4)
    assert.equal(
      upstream.requests[1].body,
      f.body,
      'a body the gate read is forwarded byte for byte',
    )
  }))

test('slack gate accepts bot and user tokens Emulate issued from oauth.v2.access', () => {
  const handler = (seen, res) => {
    res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' })
    res.end(
      seen.url === '/api/oauth.v2.access'
        ? JSON.stringify({
            ok: true,
            access_token: 'xoxb-issued',
            authed_user: { access_token: 'xoxp-issued' },
          })
        : '{"ok":true}',
    )
  }
  return withProxy(
    'slack',
    async ({ proxy }) => {
      const res = await send(proxy.port, {
        method: 'POST',
        path: '/api/oauth.v2.access',
        headers: {
          ...basic('123.456', 'secret'),
          'content-type': 'application/x-www-form-urlencoded',
        },
        body: 'code=c',
      })
      assert.equal(res.json.ok, true)
      for (const token of ['xoxb-issued', 'xoxp-issued'])
        assert.deepEqual(
          (
            await send(proxy.port, {
              method: 'POST',
              path: '/api/auth.test',
              headers: bearer(token),
            })
          ).json,
          { ok: true },
        )
    },
    { handler },
  )
})

test('stripe gate refuses a made-up key in Stripe shape and accepts seeded api_keys as Bearer or Basic user', () =>
  withProxy('stripe', async ({ upstream, proxy }) => {
    for (const headers of [
      bearer('sk_test_madeup'),
      basic('sk_test_madeup', ''),
      bearer('pk_test_madeup'),
    ]) {
      const res = await send(proxy.port, { path: '/v1/customers', headers })
      assert.equal(res.status, 401)
      assert.equal(res.headers['www-authenticate'], 'Basic realm="Stripe"')
      assert.deepEqual(res.json, {
        error: { message: 'Invalid API Key provided.', type: 'invalid_request_error' },
      })
    }
    assert.equal(upstream.requests.length, 0)
    assert.equal(
      (await send(proxy.port, { path: '/v1/customers', headers: bearer('sk_test_stripe_seeded') }))
        .status,
      200,
    )
    assert.equal(
      (
        await send(proxy.port, {
          path: '/v1/customers',
          headers: basic('sk_test_stripe_seeded', ''),
        })
      ).status,
      200,
    )
    assert.equal(upstream.requests.length, 2)
  }))

test('no request leaves for a non-Emulate host, whatever its target or Host header names', async () => {
  const vendor = await fakeUpstream()
  try {
    await withProxy('github', async ({ upstream, proxy }) => {
      const vendorUrl = `http://127.0.0.1:${vendor.port}`
      await send(proxy.port, { path: `${vendorUrl}/user?x=1`, headers: bearer('ghp_seeded000') })
      await send(proxy.port, {
        path: '/user',
        headers: { ...bearer('ghp_seeded000'), host: `127.0.0.1:${vendor.port}` },
      })
      await send(proxy.port, { path: '//api.github.com/user', headers: bearer('ghp_seeded000') })
      assert.equal(vendor.requests.length, 0)
      assert.deepEqual(
        upstream.requests.map(r => r.url),
        ['/user?x=1', '/user', '//api.github.com/user'],
      )
    })
  } finally {
    await vendor.close()
  }
})

test('the proxy streams bodies and answers 502 when Emulate is unreachable', async t => {
  await withProxy('stripe', async ({ upstream, proxy }) => {
    const big = 'a=' + 'x'.repeat(256 * 1024)
    const res = await send(proxy.port, {
      method: 'POST',
      path: '/v1/customers',
      headers: {
        ...bearer('sk_test_stripe_seeded'),
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: big,
    })
    assert.equal(res.status, 200)
    assert.equal(upstream.requests[0].body, big)
  })
  const proxy = await startProxy('stripe', await claimPort(t))
  try {
    const res = await send(proxy.port, {
      path: '/v1/customers',
      headers: bearer('sk_test_stripe_seeded'),
    })
    assert.equal(res.status, 502)
    assert.equal(res.json.error, 'kovo_compat_upstream_failed')
  } finally {
    await proxy.close()
  }
})

test('start arguments mirror emulate start, and a service without a fix file is refused', async () => {
  assert.deepEqual(
    parseStartArgs([
      'start',
      '--host',
      '0.0.0.0',
      '--seed',
      '/cfg/e.json',
      '--service',
      'github,stripe',
    ]),
    {
      kind: 'start',
      host: '0.0.0.0',
      seedPath: '/cfg/e.json',
      services: ['github', 'stripe'],
    },
  )
  assert.deepEqual(parseStartArgs(['--seed=/s.json', '-s', 'slack']), {
    kind: 'start',
    host: '127.0.0.1',
    seedPath: '/s.json',
    services: ['slack'],
  })
  assert.equal(
    parseStartArgs(['start', '--seed', '/s.json', '--service', 'github', '--watch']).kind,
    'usage',
  )
  assert.equal(parseStartArgs(['start', '--seed', '/s.json']).kind, 'usage')
  await assert.rejects(
    loadFixes(['vercel'], {}, { env: {}, log: () => {}, fronted: [] }),
    /no services\/vercel\.mjs/,
  )
  await assert.rejects(
    loadFixes(['../layer'], {}, { env: {}, log: () => {}, fronted: [] }),
    /not a service name/,
  )
})

/**
 * A fake `emulate` binary: serves each seeded service on its seed port, echoing which service answered, and like
 * Emulate tells its parent when it serves and stops when that parent is gone. With FAKE_EMULATE_THIEF (a URL) it first
 * tells the test its ports, so the test can take one.
 */
const FAKE_EMULATE = `
import http from 'node:http'
import { once } from 'node:events'
import { readFileSync, writeFileSync } from 'node:fs'
const args = process.argv.slice(2)
const flag = name => args[args.indexOf(name) + 1]
const seed = JSON.parse(readFileSync(flag('--seed'), 'utf8'))
const services = flag('--service').split(',')
if (process.env.FAKE_EMULATE_ARGS) writeFileSync(process.env.FAKE_EMULATE_ARGS, JSON.stringify({ args, seed }))
const stop = () => {
  if (process.env.FAKE_EMULATE_STOPPED) writeFileSync(process.env.FAKE_EMULATE_STOPPED, 'stopped')
  process.exit(0)
}
process.on('SIGTERM', stop)
process.on('disconnect', stop)
if (process.env.FAKE_EMULATE_THIEF)
  await fetch(process.env.FAKE_EMULATE_THIEF, { method: 'POST', body: String(seed[services[0]].port) })
for (const service of services) {
  const server = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ service, url: req.url }))
  })
  await once(server.listen(seed[service].port, flag('--host')), 'listening')
}
process.send({ type: 'emulate:ready', text: 'fake emulate serves' })
`

function scratch() {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-compat-test-'))
  const fake = join(dir, 'fake-emulate.mjs')
  writeFileSync(fake, FAKE_EMULATE)
  return { dir, fake }
}

/** Loaded into a layer process: it stops when the test that started it is gone, however that test died. */
const STOP_WITH_TEST =
  "data:text/javascript,process.on('disconnect',()=>process.kill(process.pid,'SIGTERM'))"

/** Run `layer.mjs` as a real process for Slack on `port`, with the fake `emulate` on PATH. */
function runLayer(t, port, env = {}) {
  const { dir, fake } = scratch()
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const bin = join(dir, 'bin')
  const shim = join(bin, 'emulate')
  mkdirSync(bin)
  writeFileSync(shim, `#!/bin/sh\nexec "${process.execPath}" "${fake}" "$@"\n`)
  chmodSync(shim, 0o755)
  const seedPath = join(dir, 'emulate.config.json')
  writeFileSync(seedPath, JSON.stringify({ ...SEED, slack: { ...SEED.slack, port } }))
  const stopped = join(dir, 'stopped')
  // The helper kills the process group in t.after; the test itself signals only the layer, which must stop Emulate.
  const { child } = spawnDisposable(
    t,
    process.execPath,
    [
      ...['--import', STOP_WITH_TEST, join(LAYER_DIR, 'layer.mjs')],
      ...['start', '--host', '127.0.0.1', '--seed', seedPath, '--service', 'slack'],
    ],
    {
      env: {
        ...process.env,
        PATH: `${bin}${delimiter}${process.env.PATH}`,
        FAKE_EMULATE_STOPPED: stopped,
        ...env,
      },
      stdio: ['ignore', 'ignore', 'pipe', 'ipc'],
    },
  )
  let stderr = ''
  child.stderr.on('data', d => (stderr += d))
  const exited = new Promise(r => child.once('close', (code, signal) => r({ code, signal })))
  const listening = async () => {
    while (!stderr.includes(`listening=127.0.0.1:${port}`)) {
      assert.deepEqual([child.exitCode, child.signalCode], [null, null], stderr)
      await new Promise(r => setTimeout(r, 25))
    }
  }
  return { child, exited, listening, stderr: () => stderr, stopped }
}

test('startLayer maps each public seed port to Emulate on an internal loopback port and stops Emulate', async t => {
  const { dir, fake } = scratch()
  const [githubPort, stripePort] = [await claimPort(t), await claimPort(t)]
  const seedPath = join(dir, 'emulate.config.json')
  writeFileSync(
    seedPath,
    JSON.stringify({
      ...SEED,
      github: { ...SEED.github, port: githubPort },
      stripe: { ...SEED.stripe, port: stripePort },
    }),
  )
  const argsFile = join(dir, 'args.json')
  process.env.FAKE_EMULATE_ARGS = argsFile
  const logs = []
  let layer
  try {
    layer = await startLayer({
      argv: ['start', '--host', '127.0.0.1', '--seed', seedPath, '--service', 'github,stripe'],
      emulateCommand: [process.execPath, fake],
      tlsFile: null,
      log: line => logs.push(line),
    })
    const { args, seed } = JSON.parse(readFileSync(argsFile, 'utf8'))
    assert.deepEqual(args.slice(0, 3), ['start', '--host', '127.0.0.1'])
    assert.deepEqual(args.slice(-2), ['--service', 'github,stripe'])
    for (const { service, publicPort, internalPort } of layer.ports) {
      assert.notEqual(publicPort, internalPort)
      assert.equal(seed[service].port, internalPort)
      assert.equal(seed[service].baseUrl, SEED[service].baseUrl, 'baseUrl keeps the public URL')
    }
    assert.deepEqual(seed.tokens, SEED.tokens)
    const gh = await send(githubPort, { path: '/user', headers: bearer('ghp_seeded000') })
    assert.deepEqual(gh.json, { service: 'github', url: '/user' })
    const st = await send(stripePort, {
      path: '/v1/customers',
      headers: bearer('sk_test_stripe_seeded'),
    })
    assert.deepEqual(st.json, { service: 'stripe', url: '/v1/customers' })
    assert.equal(
      (await send(stripePort, { path: '/v1/customers', headers: bearer('sk_test_madeup') })).status,
      401,
    )
    await layer.stop()
    assert.deepEqual(await layer.exited, { code: 0, signal: null })
    await assert.rejects(send(githubPort, { path: '/user' }), /ECONNREFUSED/)
  } finally {
    delete process.env.FAKE_EMULATE_ARGS
    await layer?.stop()
    rmSync(dir, { recursive: true, force: true })
  }
})

test('layer.mjs runs as a real process with emulate on PATH and shuts down cleanly on SIGTERM', async t => {
  const slackPort = await claimPort(t)
  const { child, exited, listening, stderr, stopped } = runLayer(t, slackPort)
  await listening()
  const refused = await send(slackPort, {
    method: 'POST',
    path: '/api/auth.test',
    headers: bearer('xoxb-madeup'),
  })
  assert.deepEqual(refused.json, { ok: false, error: 'invalid_auth' })
  const ok = await send(slackPort, {
    method: 'POST',
    path: '/api/auth.test',
    headers: bearer('xoxb-seeded'),
  })
  assert.deepEqual(ok.json, { service: 'slack', url: '/api/auth.test' })
  assert.match(
    stderr(),
    /kovo-compat service=slack fix=slack-credential-gate refused-unknown-credential POST \/api\/auth\.test/,
  )
  assert.ok(!stderr().includes('xoxb-madeup'))
  child.kill('SIGTERM')
  assert.deepEqual(await exited, { code: 0, signal: null })
  assert.equal(
    readFileSync(stopped, 'utf8'),
    'stopped',
    'Emulate got SIGTERM before the layer exited',
  )
})

test('an internal port something else takes first: the layer says so and starts Emulate on another one', async t => {
  const slackPort = await claimPort(t)
  const offered = []
  // Takes the first port Emulate is about to open, and answers on it as a stranger.
  const stranger = http.createServer((_req, res) => res.end('stranger'))
  const { origin } = await listenDisposable(t, async (req, res) => {
    let port = ''
    for await (const chunk of req) port += chunk
    offered.push(Number(port))
    if (offered.length === 1) {
      stranger.listen(offered[0], '127.0.0.1')
      // Taken by yet another process: just as good.
      await once(stranger, 'listening').catch(error => assert.equal(error.code, 'EADDRINUSE'))
    }
    res.end()
  })
  t.after(() => (stranger.close(), stranger.closeAllConnections()))
  const { listening, stderr } = runLayer(t, slackPort, { FAKE_EMULATE_THIEF: origin })
  await listening()
  // The last start is the one that serves (another test's layer may take a port too, so not always the second).
  const taken = offered[0]
  const used = offered.at(-1)
  assert.notEqual(used, taken)
  assert.match(
    stderr(),
    new RegExp(`emulate=port-taken .*EADDRINUSE.*:${taken}.*starting it again on new internal`),
  )
  assert.ok(stderr().includes(`emulate=127.0.0.1:${used}`), stderr())
  const ok = await send(slackPort, { path: '/api/auth.test', headers: bearer('xoxb-seeded') })
  assert.deepEqual(ok.json, { service: 'slack', url: '/api/auth.test' })
})

test('a taken public seed port is an error that names the port and the service, and stops Emulate', async t => {
  const slackPort = await claimPort(t)
  await listenDisposable(t, (_req, res) => res.end('the other program'), { port: slackPort })
  const { exited, stderr, stopped } = runLayer(t, slackPort)
  assert.deepEqual(await exited, { code: 1, signal: null })
  assert.match(
    stderr(),
    new RegExp(
      `kovo-compat lab-file-fault: port ${slackPort}, which the seed gives slack, is already in use .*; ` +
        'give slack another port',
    ),
  )
  assert.equal(readFileSync(stopped, 'utf8'), 'stopped')
})

test('two services on one seed port are refused before Emulate starts', async t => {
  const { dir } = scratch()
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const seedPath = join(dir, 'emulate.config.json')
  writeFileSync(seedPath, JSON.stringify({ ...SEED, slack: { ...SEED.slack, port: 4001 } }))
  await assert.rejects(
    startLayer({
      argv: ['start', '--seed', seedPath, '--service', 'github,slack'],
      emulateCommand: [join(dir, 'never-started')],
      tlsFile: null,
      log: () => {},
    }),
    /the seed gives github and slack the same port 4001/,
  )
})

test('a killed layer leaves no Emulate behind, and a killed test leaves no layer behind', async t => {
  const untilStopped = async file => {
    while (!existsSync(file)) await new Promise(r => setTimeout(r, 25))
  }
  const killed = runLayer(t, await claimPort(t))
  await killed.listening()
  killed.child.kill('SIGKILL')
  await untilStopped(killed.stopped)

  // What the layer sees when the test process dies: its end of the channel closes.
  const orphaned = runLayer(t, await claimPort(t))
  await orphaned.listening()
  // Not `exited`: Node reports no `close` for a child whose channel this side closed.
  const gone = once(orphaned.child, 'exit')
  orphaned.child.disconnect()
  assert.deepEqual(await gone, [0, null])
  await untilStopped(orphaned.stopped)
})
