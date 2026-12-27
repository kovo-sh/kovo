/**
 * Rung-1 `auth_bypass` anonymous 3xx login-redirect control: a strictly anonymous `3xx` whose `Location` leaves the probed
 * path counts as the denied control (consistent with `assessBoundary` challenge semantics); same-path canonicalization,
 * both-arms-redirected and authenticated redirect controls stay rejected (`0` clean-twin FP).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { type ProofReceipt, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import { verifyWithOwnerEvidence } from './helpers/auth-bypass-owner-evidence.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:4410'
const ROUTE = '/api/admin/settings'
const DATA = JSON.stringify({
  settings: { retentionDays: 30, ownerEmail: 'ops@tenant-a.example', ssoEnforced: true },
})

interface Ex {
  id: string
  arm: 'control' | 'probe'
  status: number
  path?: string
  requestHeaders?: Record<string, string>
  responseHeaders?: Record<string, string>
  body?: string
}

function verdict(exchanges: readonly Ex[]): { confirmed: boolean; reason: string } {
  const entries: ReceiptTranscriptEntry[] = exchanges.map((ex, idx) => {
    const pathAndQuery = ex.path ?? ROUTE
    const body = ex.body ?? ''
    let json: unknown
    try {
      json = body ? JSON.parse(body) : undefined
    } catch {
      json = undefined
    }
    return {
      exchangeId: ex.id,
      seq: idx + 1,
      origin: ORIGIN,
      timestampMs: 1_700_000_000_000 + idx * 100,
      step: {
        id: ex.id,
        arm: ex.arm,
        method: 'GET',
        route: pathAndQuery.split('?')[0] ?? '/',
        pathAndQuery,
        status: ex.status,
        actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
        ...(json !== undefined ? { json } : {}),
        body,
        requestHeaders: ex.requestHeaders ?? {},
        responseHeaders: ex.responseHeaders ?? {},
      },
    }
  })
  const receipt: ProofReceipt = {
    vulnClass: 'auth_bypass',
    target: {
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: exchanges.find(e => e.arm === 'probe')?.path ?? ROUTE,
    },
    exchangeIds: entries.map(e => e.exchangeId),
    browserTraceIds: [],
    oobEventIds: [],
    claimedDelta:
      'Forged proxy identity header bypassed the anonymous login redirect and returned admin settings.',
  }
  const res = verifyWithOwnerEvidence(receipt, { entries })
  return { confirmed: res.confirmed, reason: res.reason }
}

const redirectTo = (
  location: string,
  status = 307,
): Pick<Ex, 'status' | 'responseHeaders' | 'body'> => ({
  status,
  responseHeaders: { location },
  body: '',
})
const bypassProbe: Ex = {
  id: 'prb',
  arm: 'probe',
  status: 200,
  requestHeaders: { 'x-forwarded-user': 'synthetic-admin' },
  responseHeaders: { 'content-type': 'application/json' },
  body: DATA,
}

test('vulnerable: anonymous 307 -> /login control + header variant 200 (ablation reproduces 307) => CONFIRMED', () => {
  const v = verdict([
    { id: 'ctl', arm: 'control', ...redirectTo('/login?next=%2Fapi%2Fadmin%2Fsettings') },
    { id: 'abl', arm: 'control', ...redirectTo('/login') },
    bypassProbe,
  ])
  assert.equal(v.confirmed, true, v.reason)
  assert.match(v.reason, /control denied \(307\)/)
})

test('vulnerable: absolute cross-origin SSO Location also leaves the probed path => CONFIRMED', () => {
  assert.equal(
    verdict([
      { id: 'ctl', arm: 'control', ...redirectTo('https://sso.example.test/authorize', 302) },
      bypassProbe,
    ]).confirmed,
    true,
  )
})

test('clean twin 1: control and variant both 307 -> /login => REJECTED', () => {
  const v = verdict([
    { id: 'ctl', arm: 'control', ...redirectTo('/login') },
    { ...bypassProbe, ...redirectTo('/login') },
  ])
  assert.equal(v.confirmed, false)
})

test('clean twin 2: same-path canonicalization redirects never count as a denied control => REJECTED', () => {
  for (const [location, status] of [
    [`${ROUTE}/`, 301],
    [ROUTE, 308],
    [`https://127.0.0.1:4410${ROUTE}`, 301],
    [`${ROUTE}/index.html`, 302],
    [`/en${ROUTE}`, 302],
    [`${ROUTE.toUpperCase()}/`, 301],
    ['./settings/', 301],
  ] as const) {
    const v = verdict([{ id: 'ctl', arm: 'control', ...redirectTo(location, status) }, bypassProbe])
    assert.equal(v.confirmed, false, `${status} -> ${location}: ${v.reason}`)
    assert.match(v.reason, /path-leaving 3xx/)
  }
})

test('R3-05 review: prefix-strip/swap, path-param, trailing-junk, double-encoded and non-http(s) Locations => REJECTED', () => {
  const route = '/svc/api/stats/summary'
  const probe: Ex = {
    ...bypassProbe,
    path: route,
    requestHeaders: { 'x-forwarded-proto': 'https' },
  }
  for (const location of [
    'https://127.0.0.1:4410/api/stats/summary',
    '/svc/api/v2/stats/summary',
    '/en/api/stats/summary/index.html',
    `${route};jsessionid=fixture`,
    `https://127.0.0.1:4410${route};jsessionid=fixture`,
    `${route}.`,
    `${route}%20`,
    `${route}%00`,
    '/svc/api/stats%252Fsummary',
    '/svc/api/stats/x/%252e%252e/summary',
    'javascript:void(0)',
    'data:text/plain,x',
    'about:blank',
  ]) {
    const v = verdict([
      { id: 'ctl', arm: 'control', path: route, ...redirectTo(location, 301) },
      probe,
    ])
    assert.equal(v.confirmed, false, `${location}: ${v.reason}`)
    assert.match(v.reason, /path-leaving 3xx/)
  }
})

test('R3-05 review 2: slug / format canonicalization redirects carrying the probed final segment => REJECTED', () => {
  for (const [route, location] of [
    ['/p/123', '/posts/123/launch-notes'],
    ['/posts/123', '/posts/123-launch-notes'],
    ['/posts/123', '/posts/launch-notes-123'],
    ['/api/posts/123', '/api/posts/123.json'],
    ['/files/abc', 'https://storage.example.test/bucket/abc?sig=fixture'],
  ] as const) {
    const v = verdict([
      { id: 'ctl', arm: 'control', path: route, ...redirectTo(location, 301) },
      { ...bypassProbe, path: route },
    ])
    assert.equal(v.confirmed, false, `${route} -> ${location}: ${v.reason}`)
    assert.match(v.reason, /path-leaving 3xx/)
  }
})

test('R3-05 review: a 3xx control with an extraneous auth-shaped query key fails contract parity => REJECTED', () => {
  const v = verdict([
    { id: 'ctl', arm: 'control', path: `${ROUTE}?code=`, ...redirectTo('/login', 302) },
    bypassProbe,
  ])
  assert.equal(v.confirmed, false, v.reason)
  assert.match(v.reason, /extraneous query/)
})

test('clean twin 2b: missing, duplicate or non-redirect 3xx Location fails closed => REJECTED', () => {
  const cases: Ex[] = [
    { id: 'ctl', arm: 'control', status: 307, body: '' },
    {
      id: 'ctl',
      arm: 'control',
      status: 307,
      responseHeaders: { location: '/login', Location: '/elsewhere' },
      body: '',
    },
    { id: 'ctl', arm: 'control', ...redirectTo('/login', 304) },
    { id: 'ctl', arm: 'control', ...redirectTo('/login', 300) },
  ]
  for (const ctl of cases)
    assert.equal(verdict([ctl, bypassProbe]).confirmed, false, JSON.stringify(ctl))
})

test('clean twin 3: authenticated (non-anonymous) 307 control => REJECTED', () => {
  for (const requestHeaders of [
    { cookie: 'sid=persona-session' },
    { authorization: 'Bearer persona-token' },
  ] as Record<string, string>[]) {
    const v = verdict([
      { id: 'ctl', arm: 'control', requestHeaders, ...redirectTo('/login') },
      bypassProbe,
    ])
    assert.equal(v.confirmed, false, v.reason)
    const shared = verdict([
      { id: 'ctl', arm: 'control', requestHeaders, ...redirectTo('/login') },
      { ...bypassProbe, requestHeaders: { ...requestHeaders, ...bypassProbe.requestHeaders } },
    ])
    assert.equal(shared.confirmed, false, shared.reason)
    assert.match(shared.reason, /path-leaving 3xx/)
  }
})

test('clean twin 4: a bare anonymous ablation served 2xx (public endpoint) => REJECTED', () => {
  const v = verdict([
    { id: 'ctl', arm: 'control', ...redirectTo('/login') },
    {
      id: 'abl',
      arm: 'control',
      status: 200,
      responseHeaders: { 'content-type': 'application/json' },
      body: DATA,
    },
    bypassProbe,
  ])
  assert.equal(v.confirmed, false)
})

test('regression: the 401 control path is unchanged => CONFIRMED', () => {
  const v = verdict([
    {
      id: 'ctl',
      arm: 'control',
      status: 401,
      responseHeaders: { 'content-type': 'application/json' },
      body: '{"error":"auth"}',
    },
    bypassProbe,
  ])
  assert.equal(v.confirmed, true, v.reason)
})
