import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import test from 'node:test'

import type { CapturedExchange } from '../src/server/boundary/auth/credential-provenance.ts'
import {
  captureCustodyManifest,
  createCustodyExchangeRecorder,
  deriveObservedAuthCustodyFacts,
} from '../src/server/boundary/auth/observed-custody-manifest.ts'
import * as signInModule from '../src/server/boundary/auth/observed-sign-in-operation.ts'
import {
  deriveVaultAuthCustodyFacts,
  mergeAuthCustodyFacts,
} from '../src/server/boundary/auth/vault-auth-custody-facts.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import { createHostFactLog } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'

const { deriveSignInOperation } = signInModule

const SECRET = 'correct-horse-battery-staple'
const FORM_TOKEN = 'f0rmT0k3n9a8b7c6d5e4f3a2b1c0d9e8'
const SESSION = 's3ss10nV4lu3x9y8z7w6v5u4t3s2r1q0p'
const BEARER = 'b34r3rT0k3nq1w2e3r4t5y6u7i8o9p0a1s'
const NONCE = 'n0nc3V4lu3z1x2c3v4b5n6m7a8s9d0f1g2'

/** Loopback app-a: an HTML form login (hidden form token, `Set-Cookie` session) and a JSON login (body bearer). */
async function startApp(t: test.TestContext): Promise<string> {
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8')
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      if (req.method === 'GET' && url.pathname === '/sign-in') {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
        res.end(
          `<html><body><form method="post" action="/session">` +
            `<input type="hidden" name="authenticity" value="${FORM_TOKEN}">` +
            `<input name="user"><input type="password" name="pass"></form></body></html>`,
        )
      } else if (req.method === 'POST' && url.pathname === '/session') {
        const form = new URLSearchParams(body)
        if (form.get('pass') !== SECRET || form.get('authenticity') !== FORM_TOKEN) {
          res.writeHead(422, { 'content-type': 'text/html' })
          res.end('<p>rejected</p>')
          return
        }
        res.writeHead(302, { location: '/home', 'set-cookie': `sid=${SESSION}; Path=/; HttpOnly` })
        res.end()
      } else if (req.method === 'POST' && url.pathname === '/api/tokens') {
        const json = JSON.parse(body) as { credentials?: { password?: string } }
        res.writeHead(json.credentials?.password === SECRET ? 200 : 401, {
          'content-type': 'application/json',
        })
        res.end(
          JSON.stringify(json.credentials?.password === SECRET ? { data: { token: BEARER } } : {}),
        )
      } else {
        const authed =
          (req.headers.cookie ?? '').includes(SESSION) ||
          req.headers.authorization === `Bearer ${BEARER}`
        res.writeHead(authed ? 200 : 401, { 'content-type': 'text/html' })
        res.end(authed ? '<p>home</p>' : '')
      }
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise<void>(r => (server.closeAllConnections(), server.close(() => r()))))
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

/** One real loopback exchange, recorded the way the custody recorder records a browser response. */
async function exchange(
  url: string,
  init: { method?: string; headers?: Record<string, string>; body?: string } = {},
): Promise<CapturedExchange> {
  const method = init.method ?? 'GET'
  const requestHeaders = init.headers ?? {}
  const res = await fetch(url, {
    method,
    headers: requestHeaders,
    body: init.body,
    redirect: 'manual',
  })
  const responseHeaders: Record<string, string | string[]> = {}
  res.headers.forEach((value, name) => {
    if (name !== 'set-cookie') responseHeaders[name] = value
  })
  const cookies = res.headers.getSetCookie()
  if (cookies.length) responseHeaders['set-cookie'] = cookies
  return {
    method,
    url,
    requestHeaders,
    status: res.status,
    responseHeaders,
    responseBody: await res.text(),
    requestBody: init.body,
  }
}

const FORM_CT = { 'content-type': 'application/x-www-form-urlencoded' }

async function formTranscript(origin: string, token = FORM_TOKEN): Promise<CapturedExchange[]> {
  const page = await exchange(`${origin}/sign-in`)
  const body = new URLSearchParams({ authenticity: token, user: 'owner', pass: SECRET }).toString()
  const post = await exchange(`${origin}/session`, { method: 'POST', headers: FORM_CT, body })
  const home = await exchange(`${origin}/home`, { headers: { cookie: `sid=${SESSION}` } })
  return [page, post, home]
}

test('HTML form sign-in: value-flow target through a refreshable form token and cookie carrier', async t => {
  const origin = await startApp(t)
  const transcript = await formTranscript(origin)
  assert.equal(transcript[1]!.status, 302)
  assert.deepEqual(deriveSignInOperation(transcript, SECRET), {
    kind: 'ok',
    target: { origin, method: 'POST', path: '/session' },
  })
})

test('JSON sign-in: secret in a JSON leaf, bearer minted by the body', async t => {
  const origin = await startApp(t)
  const login = await exchange(`${origin}/api/tokens`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ credentials: { login: 'owner', password: SECRET } }),
  })
  const me = await exchange(`${origin}/api/me`, { headers: { authorization: `Bearer ${BEARER}` } })
  assert.equal(me.status, 200)
  assert.deepEqual(deriveSignInOperation([login, me], SECRET), {
    kind: 'ok',
    target: { origin, method: 'POST', path: '/api/tokens' },
  })
})

// pmr-cd137e3bdd04: a sign-in target is by construction a traced minter, so the capture manifest already carries it;
// a merge wrapper over `captureCustodyManifest` was an identity function whose refusals gated nothing.
test('sign-in target is already a capture-manifest refresh tuple; no hollow merge wrapper exists', async t => {
  const origin = await startApp(t)
  const transcript = await formTranscript(origin)
  const result = deriveSignInOperation(transcript, SECRET)
  assert.equal(result.kind, 'ok')
  if (result.kind !== 'ok') return
  assert.deepEqual(Object.keys(result).sort(), ['kind', 'target'])
  const manifest = captureCustodyManifest({ exchanges: transcript, truncated: false })
  assert.ok(
    manifest.refreshTuples.some(tuple => JSON.stringify(tuple) === JSON.stringify(result.target)),
  )
  // `requestBodySlots` is the value-flow body reader `login-observation.ts` shares, not a manifest wrapper.
  assert.deepEqual(Object.keys(signInModule).sort(), ['deriveSignInOperation', 'requestBodySlots'])
})

test('fail-closed refusals: no match, ambiguous, unrefreshable', async t => {
  const origin = await startApp(t)
  const transcript = await formTranscript(origin)
  // The secret never rode a request body.
  assert.deepEqual(deriveSignInOperation(transcript, 'some-other-secret'), {
    kind: 'refused',
    reason: 'no_match',
  })
  assert.deepEqual(deriveSignInOperation(transcript, ''), {
    kind: 'refused',
    reason: 'no_match',
  })
  // Secret carried, but the rejected POST minted no consumed credential.
  const rejected = await exchange(`${origin}/session`, {
    method: 'POST',
    headers: FORM_CT,
    body: new URLSearchParams({ authenticity: 'stale', user: 'owner', pass: SECRET }).toString(),
  })
  assert.deepEqual(deriveSignInOperation([transcript[0]!, rejected], SECRET), {
    kind: 'refused',
    reason: 'no_match',
  })
  // Two slots carry the secret in the one sign-in request.
  const doubled = await exchange(`${origin}/session`, {
    method: 'POST',
    headers: FORM_CT,
    body: new URLSearchParams({
      authenticity: FORM_TOKEN,
      pass: SECRET,
      confirm: SECRET,
    }).toString(),
  })
  const home = await exchange(`${origin}/home`, { headers: { cookie: `sid=${SESSION}` } })
  assert.deepEqual(deriveSignInOperation([transcript[0]!, doubled, home], SECRET), {
    kind: 'refused',
    reason: 'ambiguous',
  })
  // Two exchanges both sign in.
  assert.deepEqual(deriveSignInOperation([...transcript, ...transcript.slice(1)], SECRET), {
    kind: 'refused',
    reason: 'ambiguous',
  })
  // A per-load credential-shaped field no earlier response handed the browser cannot be re-read.
  const page = transcript[0]!
  const nonced: CapturedExchange = {
    ...transcript[1]!,
    requestBody: `${transcript[1]!.requestBody}&nonce=${NONCE}`,
  }
  assert.deepEqual(deriveSignInOperation([page, nonced, transcript[2]!], SECRET), {
    kind: 'refused',
    reason: 'unrefreshable',
  })
})

test('custody recorder captures the request body the sign-in observer follows', async () => {
  const recorder = createCustodyExchangeRecorder()
  recorder.onResponse({
    url: () => 'http://127.0.0.1:1/session',
    status: () => 302,
    headers: () => ({ 'set-cookie': `sid=${SESSION}` }),
    request: () => ({
      method: () => 'POST',
      resourceType: () => 'document',
      postData: () => `pass=${SECRET}`,
      headers: () => FORM_CT,
    }),
  })
  const { exchanges, truncated } = await recorder.settle()
  assert.equal(truncated, false)
  assert.equal(exchanges[0]!.requestBody, `pass=${SECRET}`)
})

test('browser login custody reaches the run fact log through createHostFactLog custody wiring', async t => {
  const origin = await startApp(t)
  const transcript = await formTranscript(origin)
  const manifest = captureCustodyManifest({ exchanges: transcript, truncated: false })
  assert.ok(!JSON.stringify(manifest).includes(SECRET), 'manifest never persists the secret')
  const persona = {
    id: 'p1',
    handle: 'owner',
    roleLabel: 'member',
    originAllowlist: [origin],
    authKind: 'login',
    headerName: null,
    loginConfig: {
      adapter: 'browser_session',
      email: 'owner@app-a.test',
      loginUrl: `${origin}/sign-in`,
    },
    secret: SECRET,
    canaryMarkers: [],
    custodyManifest: manifest,
  } as ResolvedPersona
  const personas = new Map([['owner', persona]])
  // Before: vault custody alone leaves a browser-login persona with no verified login target.
  assert.deepEqual(deriveVaultAuthCustodyFacts(personas).verifiedLoginTargets, [])
  const facts = mergeAuthCustodyFacts([
    deriveVaultAuthCustodyFacts(personas),
    ...[...personas.values()].map(p =>
      deriveObservedAuthCustodyFacts({ manifest: p.custodyManifest ?? null, exchanges: [] }),
    ),
  ])
  const custody = createHostFactLog({ authCustodyFacts: facts }).authCustody()
  assert.equal(custody.kind, 'observed')
  if (custody.kind !== 'observed') return
  assert.deepEqual(custody.facts.verifiedLoginTargets, [
    { origin, method: 'POST', path: '/session' },
  ])
  assert.equal(custody.facts.attestedPrincipalValues.length, 1)
})
