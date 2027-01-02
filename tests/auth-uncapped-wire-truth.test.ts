/**
 * Uncapped wire truth: a large enterprise bearer is captured, held for redaction and read out of web storage whole;
 * storage walks are bounded only by `PERSONA_TOKEN_DISCOVERY_BUDGET` and say so when clipped; and the capture-time
 * storage fallback reads the verify origin's own storage, never a sibling's.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { resolveAuthOriginPolicy } from '../src/server/boundary/auth/auth-origin-policy.ts'
import {
  buildObservedHeaderMaps,
  createAuthWireObserver,
} from '../src/server/boundary/auth/auth-wire-observer.ts'
import { browserLoginSession } from '../src/server/boundary/auth/browser-login-session.ts'
import {
  discoverLoginTokenCandidates,
  selectLoginToken,
} from '../src/server/boundary/auth/persona-token-discovery.ts'
import type { TokenReplayProbe } from '../src/server/boundary/auth/persona-token-discovery.ts'
import {
  collectStorageTokenCandidates,
  selectLoginWireTruthBearers,
  storageStateTokenCandidates,
} from '../src/server/boundary/auth/session-wire-truth.ts'
import { personaSecrets } from '../src/server/boundary/custody/vault.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { PERSONA_TOKEN_DISCOVERY_BUDGET } from '../src/server/core/budgets/run-safety-budgets-auth.ts'
import { redactExactValues } from '../src/server/redact.ts'

const APP_A = 'https://app-a.example'
const APP_B = 'https://app-b.example'

function makeJwt(claims: Record<string, unknown>): string {
  const part = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')
  return `${part({ alg: 'RS256', typ: 'JWT' })}.${part(claims)}.${randomBytes(256).toString('base64url')}`
}

const largeJwt = (sub: string): string =>
  makeJwt({ sub, scope: 'read', grants: randomBytes(5_000).toString('hex') })

const storageOf = (origin: string, name: string, value: string) => ({
  origin,
  localStorage: [{ name, value }],
})

/** Runs `read` and returns the storage-scan truncation events it logged beside its result. */
function withTruncationEvents<T>(t: TestContext, read: () => T): { result: T; events: unknown[] } {
  const warn = t.mock.method(console, 'warn', () => undefined)
  const result = read()
  const events = warn.mock.calls
    .map(call => JSON.parse(String(call.arguments[0])) as { type?: string })
    .filter(event => event.type === 'auth.storage_scan.truncated')
  warn.mock.restore()
  return { result, events }
}

test('a 10 KB bearer sent over loopback is captured whole and leaves no raw byte after redaction', async t => {
  const jwt = largeJwt('u1')
  assert.ok(jwt.length > 10_000)
  const server = createServer({ maxHeaderSize: 64 * 1024 }, (req, res) => {
    res.end(`seen ${req.headers.authorization}`)
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`

  const observer = createAuthWireObserver({
    policy: resolveAuthOriginPolicy({
      profile: 'form_login',
      targetUrl: new URL(`${origin}/login`),
      allowlist: [origin],
      allowLocalLab: true,
      idpOrigins: undefined,
      assetOrigins: undefined,
      scopePolicy: undefined,
      custodyManifest: undefined,
      declaredRefreshUrl: undefined,
    }),
    exactOriginHeadersOnly: false,
    recordCustody: false,
    onNavigationOrigin: undefined,
    publicHeaders: [],
    provenHeaderNames: new Set(),
  })
  const headers = { authorization: `Bearer ${jwt}` }
  observer.observeRouted({ url: () => `${origin}/me`, headers: () => headers })
  const echoed = await (await fetch(`${origin}/me`, { headers })).text()
  assert.ok(echoed.includes(jwt), 'the wire carried the whole token')

  const { interceptedBearers, wireBearers } = observer.snapshot()
  assert.deepEqual([...interceptedBearers], [jwt])
  assert.deepEqual(wireBearers.get(origin), { Authorization: `Bearer ${jwt}` })

  // The session keeps another primary, so only `interceptedBearers` can put the large token on the scrub list.
  const other = makeJwt({ sub: 'u1', scope: 'openid' })
  const session = browserLoginSession({
    settled: {
      headersByOrigin: new Map(),
      provenOrigins: new Set(),
      provenValues: [],
      scrub: [],
      custody: undefined,
      cookies: 'contested',
      needsSecondSignIn: false,
      unproven: [],
    },
    cookies: [],
    bearers: selectLoginWireTruthBearers(
      origin,
      new Map([[origin, { Authorization: `Bearer ${other}` }]]),
      [],
    ),
    storageTokens: [],
    storageByOrigin: new Map(),
    interceptedBearers,
    serviceTokens: [],
    exchanges: [],
    allowlist: [origin],
    gateway: { kind: 'none' },
    fallbackOrigin: origin,
    custodyManifest: {
      v: 1,
      capturedAt: 0,
      refreshTuples: [],
      loginEntryRoutes: [],
      sessionEndRoutes: [],
      truncated: false,
    },
  })
  assert.equal(session.value, other)
  const persona: ResolvedPersona = {
    id: 'p1',
    handle: 'member',
    roleLabel: 'Member',
    authKind: 'login',
    headerName: null,
    secret: 'unused-password-0123',
    originAllowlist: [origin],
    canaryMarkers: [],
    session: { ...session, generation: 1 },
  }
  // Exact values only: the generic JWT pattern of `redact` must not be what hides the token here.
  const scrubbed = redactExactValues(echoed, personaSecrets(new Map([[persona.handle, persona]])))
  for (const segment of jwt.split('.')) assert.ok(!scrubbed.includes(segment))
  assert.ok(scrubbed.startsWith('seen Bearer '), 'text around the token survives')
})

test('a 10 KB token nested deep in web storage is read; prose under an access-token key is not', async t => {
  const jwt = largeJwt('deep')
  const nested = JSON.stringify({ a: { b: { c: { d: { e: { access_token: jwt } } } } } })
  const padded = JSON.stringify({ padding: 'x y '.repeat(20_000), user: { access_token: jwt } })
  for (const value of [nested, padded]) {
    const { result, events } = withTruncationEvents(t, () =>
      collectStorageTokenCandidates(APP_A, [['oidc.user', value]]),
    )
    assert.deepEqual(
      result.map(c => [c.value, c.kind]),
      [[jwt, 'access']],
    )
    assert.deepEqual(events, [])
  }
  for (const prose of ['short', 'please sign in again to continue'])
    assert.deepEqual(collectStorageTokenCandidates(APP_A, [['access_token', prose]]), [])

  // Every plane of a snapshot hands large entries over whole, and only for an origin in scope.
  const planes = {
    localStorage: { localStorage: [{ name: 'oidc.user', value: padded }] },
    sessionStorage: { localStorage: [], sessionStorage: [{ name: 'oidc.user', value: padded }] },
    indexedDB: {
      localStorage: [],
      indexedDB: [
        { name: 'auth', stores: [{ name: 'users', records: [{ value: JSON.parse(padded) }] }] },
      ],
    },
  }
  for (const [plane, held] of Object.entries(planes)) {
    const state = { cookies: [], origins: [{ origin: APP_A, ...held }] }
    const read = (scope: string) => storageStateTokenCandidates(state, origin => origin === scope)
    assert.deepEqual(
      read(APP_A).map(c => [c.origin, c.value]),
      [[APP_A, jwt]],
      plane,
    )
    assert.deepEqual(read(APP_B), [], plane)
  }
})

test('a clipped storage walk is reported, and never hides a shallow token or another entry', t => {
  const [sameEntry, otherEntry] = [largeJwt('same'), largeJwt('other')]
  const cache = Array.from({ length: PERSONA_TOKEN_DISCOVERY_BUDGET.maxNodes + 1 }, (_, i) => i)
  const { result, events } = withTruncationEvents(t, () =>
    collectStorageTokenCandidates(APP_A, [
      ['app.cache', JSON.stringify({ cache, access_token: sameEntry })],
      ['access_token', otherEntry],
    ]),
  )
  assert.deepEqual(new Set(result.map(c => c.value)), new Set([sameEntry, otherEntry]))
  const { maxDepth, maxNodes } = PERSONA_TOKEN_DISCOVERY_BUDGET
  const type = 'auth.storage_scan.truncated'
  assert.deepEqual(events, [{ type, origin: APP_A, truncatedEntries: 1, maxDepth, maxNodes }])

  let deep: unknown = { access_token: largeJwt('too-deep') }
  for (let i = 0; i <= maxDepth; i += 1) deep = { deep }
  const clipped = withTruncationEvents(t, () =>
    collectStorageTokenCandidates(APP_A, [['deep', JSON.stringify(deep)]]),
  )
  assert.deepEqual(clipped.result, [])
  assert.equal(clipped.events.length, 1)
})

test('capture-time storage fallback binds only the verify origin own token', () => {
  const [own, sibling] = [largeJwt('own'), largeJwt('sibling')]
  const order = [APP_B, APP_A]
  const siblingOnly = { cookies: [], origins: [storageOf(APP_B, 'access_token', sibling)] }
  const both = {
    cookies: [],
    origins: [...siblingOnly.origins, storageOf(APP_A, 'session', own)],
  }
  const buckets = new Map([
    [APP_A, { 'x-csrf-token': 'csrf-a' }],
    [APP_B, { 'x-csrf-token': 'csrf-b' }],
  ])
  for (const wire of [new Map<string, Record<string, string>>(), buckets]) {
    const refused = buildObservedHeaderMaps(wire, order, APP_A, siblingOnly, new Set())
    assert.ok(!JSON.stringify(refused).includes(sibling), 'a sibling token is never bound')
    const bound = buildObservedHeaderMaps(wire, order, APP_A, both, new Set())
    assert.equal(bound.observedHeaders.Authorization, `Bearer ${own}`)
    assert.ok(!JSON.stringify(bound).includes(sibling))
  }
  const multi = buildObservedHeaderMaps(
    buckets,
    order,
    APP_A,
    both,
    new Set(),
  ).observedHeadersByOrigin
  assert.equal(multi?.[APP_A]?.Authorization, `Bearer ${own}`)
  assert.equal(multi?.[APP_B]?.Authorization, undefined)
})

test('a stored token is never bound where a proven session header goes', () => {
  const own = largeJwt('own')
  const storage = { cookies: [], origins: [storageOf(APP_A, 'id_token', own)] }
  const [a, b] = [{ 'x-session': 'proven-a' }, { 'x-session': 'proven-b' }]
  const maps = (buckets: Record<string, Record<string, string>>, ...proven: string[]) =>
    buildObservedHeaderMaps(
      ...([new Map(Object.entries(buckets)), [APP_B, APP_A], APP_A, storage] as const),
      new Set(proven),
    )
  assert.deepEqual(maps({ [APP_A]: a }, APP_A), { observedHeaders: a })
  // The one map goes to every origin, so to the sibling whose header is proven too.
  assert.deepEqual(maps({ [APP_B]: b }, APP_B), { observedHeaders: b })
  assert.deepEqual(maps({ [APP_A]: a, [APP_B]: b }, APP_A, APP_B), {
    ...{ observedHeaders: a, observedHeadersByOrigin: { [APP_A]: a, [APP_B]: b } },
  })
  // With a map per origin, the app's own origin keeps its token and the proven sibling never gets it.
  const split = maps({ [APP_A]: { 'x-csrf-token': 'csrf-a' }, [APP_B]: b }, APP_B)
  assert.deepEqual(split.observedHeadersByOrigin, {
    [APP_A]: { 'x-csrf-token': 'csrf-a', Authorization: `Bearer ${own}` },
    [APP_B]: b,
  })
})

test('a large opaque login token is confirmed whole, and inline image data never blocks a real token', async () => {
  const large = randomBytes(7_500).toString('base64url')
  const image = randomBytes(30_000).toString('base64')
  const token = randomBytes(24).toString('base64url')
  /** A target with the usual 16 KB header limit that knows exactly one bearer. */
  const target =
    (valid: string): TokenReplayProbe =>
    async bearer => {
      if ((bearer?.length ?? 0) > 16_384) return { status: 431, body: '' }
      return bearer === valid ? { status: 200, body: 'me' } : { status: 401, body: 'denied' }
    }
  const select = (body: unknown, valid: string) =>
    selectLoginToken(discoverLoginTokenCandidates(body), {
      hasCookieSession: false,
      probe: target(valid),
    })
  assert.equal((await select({ session: large }, large)).token?.value, large)
  assert.equal((await select({ avatar: image, session: token }, token)).token?.value, token)
  // The image outranks the token by key name, and is still only skipped.
  assert.equal((await select({ accessToken: image, session: token }, token)).token?.value, token)
  // Clean twin: image data alone is never a bearer.
  assert.equal((await select({ avatar: image }, token)).token, null)
})
