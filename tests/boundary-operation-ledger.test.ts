import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { describe, test } from 'node:test'
import { decodeOperationIntent, OperationLedger, operationLedgerForRun } from '../src/server/boundary/ledger/operation-ledger.ts'
import type { OperationIntent } from '../src/server/boundary/ledger/operation-ledger.ts'
import { classifyBrowserHttpRequest, resolvePersonaForBrowserRequest, ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import { HOP_LEASE_ONLY, affordanceFingerprint, installWireTap, interceptBrowserRequest } from '../src/server/boundary/browser/wire-tap.ts'
import type { WireTapContext, WireTapDeps, WireTapRecord, WireTapRoute, WireTapSite } from '../src/server/boundary/browser/wire-tap.ts'
import type { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant, PublicAddress, RawHttpResponse } from '../src/server/boundary/transport/broker.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { ScopePolicy } from '../src/server/core/scope/policy.ts'
import { classifyApqTier1Negotiation, evaluateReadOnlyPrivilegedGuard, isVerifiedReadOnlyGraphqlQuery } from '../src/server/core/scope/policy.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { mintOperationKey } from '../src/server/protocol/operation-key.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import { deniesOrigin } from '../src/server/boundary/browser/wire-tap-nav-ledger.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const APP = 'https://app.lab'
const API = 'https://api.lab'
const SECRET = 'sk_live_LEDGERSECRET_77'
const RAW_VALUES = ['alice@example.test', 'hunter2-raw-password', SECRET, 'deadbeef-raw-file-bytes']
const deps: WireTapDeps = { classify: classifyBrowserHttpRequest, resolvePersona: resolvePersonaForBrowserRequest }
const sha256 = (text: string) => createHash('sha256').update(text).digest('hex')

function fakeRoute(init: { url: string; method?: string; headers?: Record<string, string>; body?: string | null; resourceType?: string }) {
  const out: { fulfilled: { status?: number; body?: unknown; contentType?: string } | null; aborted: string | null } = { fulfilled: null, aborted: null }
  const route: WireTapRoute = {
    request: () => ({
      url: () => init.url,
      method: () => init.method ?? 'GET',
      headers: () => init.headers ?? {},
      postData: () => init.body ?? null,
      resourceType: () => init.resourceType ?? 'fetch',
      isNavigationRequest: () => (init.resourceType ?? 'fetch') === 'document',
      frame: () => ({ parentFrame: () => null }),
    }),
    abort: async code => { out.aborted = code ?? 'aborted' },
    fulfill: async response => { out.fulfilled = response },
  }
  return { route, out }
}

const publicAddr: PublicAddress = { address: '93.184.216.34', family: 4 }
const ADMIN_SESSION = 'sid=admin-session-token-0001'
const adminPersona: ResolvedPersona = {
  id: 'id-admin', handle: 'admin', roleLabel: 'admin', originAllowlist: [APP, API], authKind: 'cookie',
  headerName: null, secret: ADMIN_SESSION, canaryMarkers: [],
}

/**
 * Real `RequestBroker` over a stub outer-edge transport. `calls` records every hop that actually reached the wire;
 * `persona` is attributed from the custodied session cookie the broker put on that wire request.
 */
function wireBroker(body = '{"items":[{"id":1}]}') {
  const calls: Array<{ origin: string; method: string; pathAndQuery: string; persona?: string }> = []
  const transport = async (
    url: URL, _addr: PublicAddress, _signal: AbortSignal, options?: { method?: string; headers?: Record<string, string> },
  ): Promise<RawHttpResponse> => {
    const cookie = Object.entries(options?.headers ?? {}).find(([k]) => k.toLowerCase() === 'cookie')?.[1] ?? ''
    const persona = cookie.includes(ADMIN_SESSION) ? { persona: 'admin' } : {}
    calls.push({ origin: url.origin, method: options?.method ?? 'GET', pathAndQuery: `${url.pathname}${url.search}`, ...persona })
    // RFC 6265 §5.3: the app's session-end handler deletes the session cookie (whatever its path is called).
    const ended = url.pathname === '/api/session/logout' ? { 'set-cookie': ['sid=; Path=/; Max-Age=0'] } : {}
    return { status: 200, headers: { 'content-type': 'application/json', ...ended }, body, bodyBytes: Buffer.byteLength(body) }
  }
  return { broker: new SealedRunBroker({ resolve: async () => [publicAddr], transport }), calls }
}

function makeSite(opts: {
  runId: string; tier?: number; persona?: string; readOnlyPrivileged?: { primaryHref: string } | null; broker?: RequestBroker
  scopePolicy?: ScopePolicy
}) {
  const denied: string[] = []
  const records: WireTapRecord[] = []
  const audits: string[] = []
  const grant = {
    canRead: (origin: string) => origin === APP || origin === API,
    audit: (decision: string, origin: string) => { audits.push(`${decision}:${origin}`) },
    tier: opts.tier ?? 1,
    personas: new Map([['admin', adminPersona]]),
    scopePolicy: opts.scopePolicy,
  } as unknown as Grant
  const site: WireTapSite = {
    broker: opts.broker ?? wireBroker().broker,
    grant,
    tier: opts.tier ?? 1,
    allowLocalLab: false,
    assetScope: undefined,
    pageOrigin: APP,
    persona: opts.persona,
    brokerScope: { runId: opts.runId },
    beforeWireSend: async () => undefined,
    quiesceOf: HOP_LEASE_ONLY,
    requestGuard: { kind: 'unguarded' },
    secrets: [{ value: SECRET, placeholder: '[redacted:secret]' }],
    timeoutMs: 5_000,
    signal: AbortSignal.timeout(5_000),
    xhrBodyBudget: { chars: 0 },
    ...(opts.readOnlyPrivileged !== undefined ? { readOnlyPrivileged: opts.readOnlyPrivileged } : {}),
    onDenied: d => { if (deniesOrigin(d)) denied.push(d.origin) },
    onRecord: rec => { records.push(rec) },
  }
  return { site, denied, records, audits }
}

const noopContext: WireTapContext = { route: async () => undefined }

async function tap(site: WireTapSite, init: Parameters<typeof fakeRoute>[0]) {
  const { route, out } = fakeRoute(init)
  await interceptBrowserRequest(route, noopContext, deps, site)
  return out
}

function assertNoRawValues(value: unknown): void {
  const text = JSON.stringify(value)
  for (const raw of RAW_VALUES) assert.equal(text.includes(raw), false, `ledger must never carry raw value ${raw.slice(0, 6)}…`)
}

describe('boundary Operation Ledger: opKey parity with the Operation IR', () => {
  const MULTIPART_BOUNDARY = '----kovoBoundary'
  const multipartBody = [
    `--${MULTIPART_BOUNDARY}`, 'Content-Disposition: form-data; name="title"', '', 'quarterly', `--${MULTIPART_BOUNDARY}`,
    'Content-Disposition: form-data; name="upload"; filename="a.bin"', 'Content-Type: application/octet-stream', '', 'deadbeef-raw-file-bytes',
    `--${MULTIPART_BOUNDARY}--`, '',
  ].join('\r\n')
  const cases: Array<{ name: string; path: string; method: string; headers: Record<string, string>; body?: string; transport: string }> = [
    { name: 'JSON', path: '/api/users/42', method: 'PUT', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email: 'alice@example.test', admin: true }), transport: 'rest' },
    { name: 'form', path: '/login', method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'user=alice%40example.test&password=hunter2-raw-password', transport: 'rest' },
    { name: 'multipart', path: '/api/files', method: 'POST', headers: { 'content-type': `multipart/form-data; boundary=${MULTIPART_BOUNDARY}` }, body: multipartBody, transport: 'rest' },
    { name: 'GraphQL', path: '/graphql', method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ query: 'query Me($id: ID!) { user(id: $id) { email } }', operationName: 'Me', variables: { id: 'alice@example.test' } }), transport: 'graphql' },
    { name: 'tRPC', path: '/api/trpc/user.byId', method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ id: 'alice@example.test' }), transport: 'trpc' },
    { name: 'Next-Action', path: '/settings', method: 'POST', headers: { 'next-action': 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2', 'content-type': 'text/plain;charset=UTF-8' }, body: JSON.stringify(['alice@example.test']), transport: 'next-action' },
  ]
  for (const c of cases) {
    test(`${c.name}: opKey/transport match decodeProtocolRequest + mintOperationKey and the shape carries no raw values`, () => {
      const url = new URL(c.path, API)
      const intent = decodeOperationIntent({ url, method: c.method, headers: c.headers, body: c.body ?? null, secrets: [] })
      const decoded = decodeProtocolRequest({ origin: API, method: c.method, path: c.path, headers: c.headers, ...(c.body !== undefined ? { body: c.body } : {}) })
      assert.equal(intent.opKey, mintOperationKey(decoded))
      assert.equal(intent.opKey, decoded.operationKey)
      assert.equal(intent.transport, c.transport)
      assert.equal(intent.origin, API)
      assertNoRawValues(intent)
    })
  }
  test('multipart: part names are shape-only slots and file parts are typed `file`', () => {
    const url = new URL('/api/files', API)
    const intent = decodeOperationIntent({ url, method: 'POST', headers: cases[2]!.headers, body: multipartBody, secrets: [] })
    assert.deepEqual(intent.bodyShape.map(s => `${s.name}:${s.valueType}`), ['title:string', 'upload:file'])
    assert.equal(intent.contentType, 'multipart/form-data')
  })
})

describe('boundary WireTap -> Operation Ledger', () => {
  test('Tier-1 policy denial records a shape-only denied_policy row (zero raw values) and never reaches the broker', async () => {
    const runId = `run-${randomUUID()}`
    const { broker, calls } = wireBroker()
    const { site, denied, audits } = makeSite({ runId, broker })
    const out = await tap(site, {
      url: `${APP}/api/users/42?token=${SECRET}`, method: 'PATCH',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${SECRET}` },
      body: JSON.stringify({ email: 'alice@example.test', password: 'hunter2-raw-password' }),
    })
    assert.equal(out.aborted, 'blockedbyclient')
    assert.equal(calls.length, 0)
    assert.deepEqual(denied, [APP])
    assert.deepEqual(audits, [`denied:${APP}`])
    const snap = operationLedgerForRun(runId).snapshot()
    assert.equal(snap.rows.length, 1)
    const row = snap.rows[0]!
    assert.equal(row.disposition, 'denied_policy')
    assert.equal(row.source, 'denied_intent')
    assert.equal(row.denyReason, 'tier_too_low')
    assert.equal(row.opKey, 'PATCH /api/users/:id')
    assert.deepEqual(row.bodyShape.filter(s => s.location === 'body').map(s => s.name).sort(), ['email', 'password'])
    assert.ok(row.headerNames.includes('authorization'))
    assert.match(row.stateId, /^[0-9a-f]{16}$/)
    assertNoRawValues(snap)
    assert.ok(Object.isFrozen(row) && Object.isFrozen(snap.rows))
  })

  test('cross-origin XHR rows are attributed to the TRUE origin (api.lab, zero rows on app.lab) and keep in-grant previews', async () => {
    const runId = `run-${randomUUID()}`
    const { broker, calls } = wireBroker()
    const { site, records } = makeSite({ runId, broker })
    const out = await tap(site, { url: `${API}/v1/items?page=2`, headers: { referer: `${APP}/dashboard` }, resourceType: 'xhr' })
    assert.equal(out.fulfilled?.status, 200)
    assert.deepEqual(calls.map(c => `${c.origin} ${c.pathAndQuery}`), [`${API} /v1/items?page=2`])
    const snap = operationLedgerForRun(runId).snapshot()
    assert.deepEqual(Object.keys(snap.byOrigin), [API])
    assert.equal(snap.byOrigin[APP], undefined)
    assert.equal(snap.rows[0]!.disposition, 'sent')
    assert.equal(snap.rows[0]!.stateId, affordanceFingerprint(['', APP, '/dashboard', '']))
    assert.equal(records[0]!.origin, API)
    assert.ok(records[0]!.bodyPreview?.includes('items'), 'cross-origin in-grant XHR keeps its response preview')
    await tap(site, { url: `${API}/v1/items?page=3`, headers: { referer: `${APP}/dashboard` }, resourceType: 'xhr' })
    const again = operationLedgerForRun(runId).snapshot()
    assert.equal(again.rows.length, 1, 'identical observations dedupe onto one row')
    assert.equal(again.repeatHits[again.rows[0]!.ledgerId], 1)
  })

  test('Apollo APQ: hash-only Tier-1 request is negotiated locally, full read re-send is sent, mutation re-send is denied + recorded', async () => {
    const runId = `run-${randomUUID()}`
    const { broker, calls } = wireBroker('{"data":{"__typename":"Query"}}')
    const scopePolicy: ScopePolicy = { mode: 'ephemeral_lab', targetOrigins: [APP, API] }
    const { site } = makeSite({ runId, broker, scopePolicy })
    // A verified GraphQL read is a POST: the real broker admits it at Tier 1 only once the path answered this run as GraphQL.
    await broker.executeHttp(
      {
        ...{ origin: API, method: 'GET', pathAndQuery: '/graphql?query=%7B__typename%7D', runId },
        ...{ hopCustody: 'shared_explore', egress: { plane: 'script_http', roundId: null } },
      },
      site.grant,
      AbortSignal.timeout(5_000),
    )
    assert.equal(calls.splice(0).length, 1)
    const query = 'query Feed { feed { id title } }'
    const hash = sha256(query)
    const ext = { persistedQuery: { version: 1, sha256Hash: hash } }
    const headers = { 'content-type': 'application/json' }
    const negotiated = await tap(site, { url: `${API}/graphql`, method: 'POST', headers, body: JSON.stringify({ operationName: 'Feed', variables: {}, extensions: ext }) })
    assert.equal(negotiated.fulfilled?.status, 200)
    assert.match(String(negotiated.fulfilled?.body), /PersistedQueryNotFound/)
    assert.equal(calls.length, 0, 'hash-only APQ is never sent blind')

    const resend = await tap(site, { url: `${API}/graphql`, method: 'POST', headers, body: JSON.stringify({ query, operationName: 'Feed', variables: {}, extensions: ext }) })
    assert.equal(resend.fulfilled?.status, 200)
    assert.equal(calls.length, 1)

    const mutation = 'mutation Wipe { wipe { ok } }'
    const blocked = await tap(site, { url: `${API}/graphql`, method: 'POST', headers, body: JSON.stringify({ query: mutation, extensions: { persistedQuery: { version: 1, sha256Hash: sha256(mutation) } } }) })
    assert.equal(blocked.aborted, 'blockedbyclient')
    assert.equal(calls.length, 1)
    const dispositions = operationLedgerForRun(runId).snapshot().rows.map(r => `${r.disposition}:${r.opKey}`)
    assert.deepEqual(dispositions, [
      `negotiated:${decodeProtocolRequest({ method: 'POST', path: '/graphql', headers, body: JSON.stringify({ operationName: 'Feed', variables: {}, extensions: ext }) }).operationKey}`,
      'sent:POST /graphql#gql:query:feed',
      'denied_policy:POST /graphql#gql:mutation:wipe',
    ])
  })

  test('classifyApqTier1Negotiation + strict read-only parser: hash binding, verified pass, Tier gate, GET form', () => {
    const query = 'query Feed { feed { id } }'
    const hash = sha256(query)
    const hashOnly = JSON.stringify({ extensions: { persistedQuery: { version: 1, sha256Hash: hash } } })
    assert.deepEqual(classifyApqTier1Negotiation({ method: 'POST', pathAndQuery: '/graphql', body: hashOnly, tier: 1 }), { kind: 'negotiate', sha256Hash: hash })
    assert.deepEqual(classifyApqTier1Negotiation({ method: 'POST', pathAndQuery: '/graphql', body: hashOnly, tier: 1, verifiedReadOnlyHashes: new Set([hash]) }), { kind: 'pass', sha256Hash: hash })
    assert.equal(classifyApqTier1Negotiation({ method: 'POST', pathAndQuery: '/graphql', body: hashOnly, tier: 2 }).kind, 'not_apq')
    assert.equal(classifyApqTier1Negotiation({ method: 'POST', pathAndQuery: '/graphql', body: JSON.stringify({ query }), tier: 1 }).kind, 'not_apq')
    const getPath = `/graphql?operationName=Feed&extensions=${encodeURIComponent(JSON.stringify({ persistedQuery: { version: 1, sha256Hash: hash } }))}`
    assert.equal(classifyApqTier1Negotiation({ method: 'GET', pathAndQuery: getPath, tier: 1 }).kind, 'negotiate')
    const headers = { 'content-type': 'application/json' }
    const confirmed = { confirmedEndpoints: ['/graphql'] }
    const boundRead = JSON.stringify({ query, extensions: { persistedQuery: { version: 1, sha256Hash: hash } } })
    assert.equal(isVerifiedReadOnlyGraphqlQuery('/graphql', boundRead, headers, confirmed), true)
    // No host-confirmed endpoint: a `/graphql` path alone is never evidence of a GraphQL read (cold start = write).
    assert.equal(isVerifiedReadOnlyGraphqlQuery('/graphql', boundRead, headers), false)
    const unboundHash = { persistedQuery: { version: 1, sha256Hash: sha256('mutation X { x }') } }
    assert.equal(isVerifiedReadOnlyGraphqlQuery('/graphql', JSON.stringify({ query, extensions: unboundHash }), headers, confirmed), false)
    const extraExt = { persistedQuery: { version: 1, sha256Hash: hash }, other: 1 }
    assert.equal(isVerifiedReadOnlyGraphqlQuery('/graphql', JSON.stringify({ query, extensions: extraExt }), headers, confirmed), false)
  })

  test('readOnlyPrivileged guard: reads pass, mutations / overrides / session-destroying GETs are denied', () => {
    const sessionEndRoutes = ['/logout', '/account/signOut'].map(path => ({ origin: APP, method: 'GET', path }))
    const guard = (method: string, pathAndQuery: string, extra: { body?: string; headers?: Record<string, string>; readOperation?: boolean } = {}) =>
      evaluateReadOnlyPrivilegedGuard({
        method, origin: APP, pathAndQuery, sessionEndRoutes, readOperation: extra.readOperation ?? false,
        ...(extra.body ? { body: extra.body } : {}), ...(extra.headers ? { headers: extra.headers } : {}),
      }).reason
    assert.equal(guard('GET', '/api/users?sort=name'), null)
    assert.equal(guard('GET', '/assets/reset.css'), null)
    assert.equal(guard('POST', '/graphql', { body: '{"query":"query { me { id } }"}', readOperation: true }), null)
    assert.equal(guard('GET', '/logout'), 'privileged_side_effect_get')
    assert.equal(guard('GET', '/account/signOut'), 'privileged_side_effect_get')
    assert.equal(guard('GET', '/auth/log-out'), null, 'no wire attestation: a path spelling never refuses')
    assert.equal(guard('GET', '/admin/users/7?action=impersonate'), 'privileged_side_effect_get')
    assert.equal(guard('GET', '/api/tokens/revokeAll'), 'privileged_side_effect_get')
    assert.equal(guard('POST', '/api/users', { body: '{"name":"x"}' }), 'privileged_mutation')
    assert.equal(guard('GET', '/api/users', { headers: { 'X-HTTP-Method-Override': 'DELETE' } }), 'privileged_mutation')
  })

  test('readOnlyPrivileged WireTap: wire-attested persona logout XHR is denied + recorded; requested navigation exempt', async () => {
    const runId = `run-${randomUUID()}`
    const { broker, calls } = wireBroker()
    const primaryHref = `${APP}/account/delete-confirm`
    const { site } = makeSite({ runId, broker, tier: 2, persona: 'admin', readOnlyPrivileged: { primaryHref } })
    // The first logout is unobserved: it reaches the wire, whose cookie deletion attests the route a session end.
    const first = await tap(site, { url: `${APP}/api/session/logout`, resourceType: 'fetch' })
    assert.equal(first.fulfilled?.status, 200)
    assert.deepEqual(broker.sessionEndRoutes(runId, site.grant), [{ origin: APP, method: 'GET', path: '/api/session/logout' }])
    const logout = await tap(site, { url: `${APP}/api/session/logout`, resourceType: 'fetch' })
    assert.equal(logout.aborted, 'blockedbyclient')
    const nav = await tap(site, { url: primaryHref, resourceType: 'document' })
    assert.equal(nav.fulfilled?.status, 200)
    assert.deepEqual(calls.map(c => `${c.pathAndQuery}:${c.persona}`), ['/api/session/logout:admin', '/account/delete-confirm:admin'])
    const rows = operationLedgerForRun(runId).snapshot().rows
    assert.deepEqual(rows.map(r => `${r.disposition}:${r.denyReason ?? ''}:${r.persona}`), [
      'sent::admin', 'denied_policy:privileged_side_effect_get:admin', 'sent::admin',
    ])
    broker.disposeRun(runId)
    assert.deepEqual(broker.sessionEndRoutes(runId, site.grant), [])
  })

  test('readOnlyPrivileged WireTap: a malformed % never hides an encoded destructive verb; a harmless one still reads', async () => {
    const runId = `run-${randomUUID()}`
    const { broker, calls } = wireBroker()
    const readOnlyPrivileged = { primaryHref: `${APP}/home` }
    const { site } = makeSite({ runId, broker, tier: 2, persona: 'admin', readOnlyPrivileged })
    const hidden = ['/api/%64elete', '/api/%64elete?x=%ZZ', '/api/%64elete/%zz', '/api/%ff%64elete', '/api/items?action=%64estroy&q=100%']
    for (const path of hidden) {
      assert.equal((await tap(site, { url: `${APP}${path}` })).aborted, 'blockedbyclient', path)
    }
    assert.deepEqual(calls, [])
    for (const path of ['/api/items?q=100%', '/api/caf%C3%A9?q=%ff']) {
      assert.equal((await tap(site, { url: `${APP}${path}` })).fulfilled?.status, 200, path)
    }
    assert.equal(calls.length, 2)
  })

  test('byte-bounded ledger reports ledger_truncated telemetry and is disposed with its run', () => {
    const intent: OperationIntent = { origin: API, method: 'GET', routeTemplate: '/a', opKey: 'GET /a', transport: 'rest', isReadOperation: true, bodyShape: [], headerNames: [] }
    const sent = { persona: null, stateId: '0', disposition: 'sent', delivery: 'fulfilled', source: 'wire' } as const
    const small = new OperationLedger('run-cap', 400)
    const warn = console.warn
    console.warn = () => undefined
    try {
      for (let i = 0; i < 5; i += 1) {
        small.record({ ...intent, opKey: `GET /a/${i}`, routeTemplate: `/a/${i}` }, sent)
      }
    } finally { console.warn = warn }
    const snap = small.snapshot()
    assert.ok(snap.rows.length >= 1 && snap.rows.length < 5)
    assert.deepEqual(snap.truncation, { code: 'ledger_truncated', droppedRows: 5 - snap.rows.length, capBytes: 400 })

    const runId = `run-${randomUUID()}`
    operationLedgerForRun(runId).record(intent, sent)
    assert.equal(operationLedgerForRun(runId).snapshot().rows.length, 1)
    runAllRunDisposers(runId)
    assert.equal(operationLedgerForRun(runId).snapshot().rows.length, 0)
  })

  test('installWireTap installs exactly one route handler', async () => {
    const patterns: string[] = []
    await installWireTap({ route: async p => { patterns.push(p) } }, deps, () => null)
    assert.deepEqual(patterns, ['**/*'])
    assert.match(affordanceFingerprint(['admin', APP, '/x', '#/tab']), /^[0-9a-f]{16}$/)
  })

  test('ScopedBrowser inspect context installs exactly ONE route handler: the WireTap', async t => {
    const contexts: Array<{ patterns: string[]; scripts: string[]; handler?: (route: WireTapRoute) => Promise<void> | void }> = []
    const fakeBrowser = {
      newContext: async () => {
        const ctx: (typeof contexts)[number] = { patterns: [], scripts: [] }
        contexts.push(ctx)
        return {
          addInitScript: async (script: string | (() => void)) => { ctx.scripts.push(String(script)) },
          route: async (pattern: string, handler: (route: WireTapRoute) => Promise<void> | void) => { ctx.patterns.push(pattern); ctx.handler = handler },
          newPage: async () => { throw new Error('stop-after-route-install') },
          close: async () => undefined,
        }
      },
      isConnected: () => true,
      close: async () => undefined,
    }
    const { broker, calls } = wireBroker()
    const scoped = new ScopedBrowser(broker, { launchBrowser: async () => fakeBrowser })
    t.after(() => scoped.close())
    const grant = { canRead: (o: string) => o === APP || o === API, audit: () => undefined, allowLocalLab: false, tier: 1 } as unknown as Grant
    const runId = `run-${randomUUID()}`
    const signal = () => AbortSignal.timeout(5_000)
    await assert.rejects(
      scoped.visitPage(
        { origin: APP, pathAndQuery: '/inspect', runId, universe: CANONICAL_LOGIN, requestGuard: UNGUARDED_REQUESTS },
        grant,
        signal(),
      ),
      /stop-after-route-install/,
    )
    assert.equal(contexts.length, 1)
    for (const ctx of contexts) {
      assert.deepEqual(ctx.patterns, ['**/*'], 'exactly one route handler per context')
      assert.ok(ctx.scripts.every(s => !/pushState|replaceState/.test(s)), 'no host script patches the page history API')
    }
    // The inspect context's handler is live WireTap: a cross-origin XHR is brokered and attributed to its TRUE origin.
    const { route, out } = fakeRoute({ url: `${API}/v2/orders`, headers: { referer: `${APP}/inspect` }, resourceType: 'xhr' })
    await contexts[0]!.handler!(route)
    assert.equal(out.fulfilled?.status, 200)
    assert.deepEqual(calls.map(c => `${c.origin}${c.pathAndQuery}`), [`${API}/v2/orders`])
    assert.deepEqual(operationLedgerForRun(runId).snapshot().rows.map(r => `${r.origin} ${r.opKey} ${r.disposition}`), [`${API} GET /v2/orders sent`])
  })
})
