/**
 * `auth_bypass` anonymous-ablation bareness is structural (`R3-17`): any request header outside the shared
 * `TRANSPORT_HEADERS` allowlist, or a query/body difference from the probe, means "not bare" — never a header-name or
 * param-key wordlist. Vulnerable twin: an unlisted credential header (`x-api-token`) probe 2xx vs a bare anonymous 401
 * confirms. Clean twins (0 FP): bare anonymous 2xx, a control carrying its own non-transport header or extra query
 * pair, and a control identical to the probe all reject fail-closed.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { DEFAULT_ORACLE_SPEC_REGISTRY } from '../src/server/oracle-spec.ts'
import {
  assertLegitimateControl,
  isBareAnonymousAblationExchange,
  type ControlLegitimacyExchange,
} from '../src/server/proof-kernel/control-legitimacy.ts'
import { type ProofReceipt, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import { evaluateMustBeNonPublicStage } from '../src/server/proof-kernel/publicness.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { verifyWithOwnerEvidence } from './helpers/auth-bypass-owner-evidence.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const spec = DEFAULT_ORACLE_SPEC_REGISTRY.get('auth_bypass')!
const base = {
  method: 'GET',
  route: '/api/ops/settings',
  pathAndQuery: '/api/ops/settings',
  actorHandle: null,
  actorRole: null,
  actorAuth: 'unknown',
  requestHeaders: { accept: 'application/json', 'user-agent': 'kovo' },
} as const
const bareControl: ControlLegitimacyExchange = { ...base, id: 'ctl', status: 401, body: '{}' }
const headerProbe: ControlLegitimacyExchange = {
  ...base,
  id: 'prb',
  status: 200,
  requestHeaders: { ...base.requestHeaders, 'x-api-token': 'any-value' },
  body: '{"settings":[]}',
}

const verdict = (
  control: ControlLegitimacyExchange,
  probe: ControlLegitimacyExchange,
  extra: readonly ControlLegitimacyExchange[] = [],
) =>
  assertLegitimateControl({
    spec,
    control,
    probe,
    allEntries: [control, probe, ...extra],
    requireAnonymousAblation: true,
  })

test('auth_bypass structural bareness: unlisted credential header probe + bare anonymous 401 confirms', () => {
  assert.equal(isBareAnonymousAblationExchange(headerProbe, 'GET', '/api/ops/settings'), false)
  assert.equal(
    isBareAnonymousAblationExchange(bareControl, 'GET', '/api/ops/settings', headerProbe),
    true,
  )
  const res = verdict(bareControl, headerProbe)
  assert.equal(res.ok, true, res.reason)
})

test('auth_bypass structural bareness: volatile trace headers stay transport; shared non-transport headers do not', () => {
  const traced = { ...base.requestHeaders, 'x-request-id': 'req-7f3a' }
  const control = { ...bareControl, requestHeaders: traced }
  const probe = { ...headerProbe, requestHeaders: { ...traced, 'x-api-token': 'any-value' } }
  assert.equal(isBareAnonymousAblationExchange(control, 'GET', '/api/ops/settings', probe), true)
  assert.equal(verdict(control, probe).ok, true)
  const sharedCustom = { ...base.requestHeaders, 'x-tenant-key': 'k-1' }
  const sharedControl = { ...bareControl, requestHeaders: sharedCustom }
  const sharedProbe = {
    ...headerProbe,
    requestHeaders: { ...sharedCustom, 'x-api-token': 'any-value' },
  }
  assert.equal(
    isBareAnonymousAblationExchange(sharedControl, 'GET', '/api/ops/settings', sharedProbe),
    false,
  )
  assert.equal(verdict(sharedControl, sharedProbe).ok, false)
})

test('auth_bypass structural bareness: query-carried bypass element ablated to a bare 401 confirms', () => {
  const probe = {
    ...bareControl,
    id: 'prb-q',
    status: 200,
    pathAndQuery: '/api/ops/settings?api_token=v',
  }
  const res = verdict(bareControl, probe)
  assert.equal(res.ok, true, res.reason)
})

test('auth_bypass structural bareness clean twins reject fail-closed (0 FP)', () => {
  const anon200 = { ...bareControl, id: 'anon-200', status: 200 }
  const permitAll = verdict(bareControl, headerProbe, [anon200])
  assert.equal(permitAll.ok, false)
  assert.equal(permitAll.rejectedBy, 'missing_anonymous_ablation')

  const anon200ExtraParam = {
    ...anon200,
    id: 'anon-200-q',
    pathAndQuery: '/api/ops/settings?page=2',
  }
  assert.equal(
    verdict(bareControl, headerProbe, [anon200ExtraParam]).rejectedBy,
    'missing_anonymous_ablation',
  )

  const variantControl = {
    ...bareControl,
    id: 'ctl-variant',
    requestHeaders: { ...base.requestHeaders, 'x-client-variant': 'legacy' },
  }
  assert.equal(
    isBareAnonymousAblationExchange(variantControl, 'GET', '/api/ops/settings', headerProbe),
    false,
  )
  assert.equal(verdict(variantControl, headerProbe).ok, false)

  const extraQueryControl = {
    ...bareControl,
    id: 'ctl-q',
    pathAndQuery: '/api/ops/settings?mode=strict',
  }
  assert.equal(
    isBareAnonymousAblationExchange(extraQueryControl, 'GET', '/api/ops/settings', headerProbe),
    false,
  )
  assert.equal(verdict(extraQueryControl, headerProbe).ok, false)

  const plainProbe = { ...bareControl, id: 'prb-plain', status: 200 }
  assert.equal(verdict(bareControl, plainProbe).ok, false)

  const wrongTokenControl = {
    ...bareControl,
    id: 'ctl-wrong',
    requestHeaders: { 'x-api-token': 'other-value' },
  }
  assert.equal(
    isBareAnonymousAblationExchange(wrongTokenControl, 'GET', '/api/ops/settings', headerProbe),
    false,
  )
  assert.equal(verdict(wrongTokenControl, headerProbe).ok, false)

  const queryProbe = { ...plainProbe, id: 'prb-q2', pathAndQuery: '/api/ops/settings?api_token=v' }
  const sameQueryControl = {
    ...bareControl,
    id: 'ctl-same-q',
    pathAndQuery: queryProbe.pathAndQuery,
  }
  assert.equal(verdict(sameQueryControl, queryProbe).ok, false)

  const emptyHeaderControl = {
    ...bareControl,
    id: 'ctl-empty',
    requestHeaders: { 'x-api-token': '' },
  }
  assert.equal(
    isBareAnonymousAblationExchange(emptyHeaderControl, 'GET', '/api/ops/settings'),
    false,
  )
})

// ---- End to end through `verifyReceipt`: the `proof-receipt.ts` differential gate and the publicness witness use the
// same structural non-transport rule (`isNonTransportRequestHeader`), never a header-name or param-key wordlist.
const ORIGIN = 'http://127.0.0.1:4410'
const ROUTE = '/api/ops/settings'
const DATA = JSON.stringify({ settings: { retentionDays: 30, ownerEmail: 'ops@tenant-a.example' } })
interface Ex {
  id: string
  arm: 'control' | 'probe'
  status: number
  path?: string
  requestHeaders?: Record<string, string>
  body?: string
}
const ex = (id: string, arm: Ex['arm'], status: number, more: Partial<Ex> = {}): Ex => ({
  id,
  arm,
  status,
  body: status === 200 ? DATA : '{"error":"unauthorized"}',
  ...more,
})

function receiptVerdict(exchanges: readonly Ex[]): { confirmed: boolean; reason: string } {
  const entries: ReceiptTranscriptEntry[] = exchanges.map((e, idx) => {
    const pathAndQuery = e.path ?? ROUTE
    return {
      exchangeId: e.id,
      seq: idx + 1,
      origin: ORIGIN,
      timestampMs: 1_700_000_000_000 + idx * 100,
      step: {
        id: e.id,
        arm: e.arm,
        method: 'GET',
        route: pathAndQuery.split('?')[0] ?? '/',
        pathAndQuery,
        status: e.status,
        actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
        json: JSON.parse(e.body ?? '{}') as unknown,
        body: e.body ?? '',
        requestHeaders: { accept: 'application/json', ...e.requestHeaders },
        responseHeaders: { 'content-type': 'application/json' },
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
      'An unlisted credential header bypassed authentication and returned ops settings.',
  }
  const res = verifyWithOwnerEvidence(receipt, { entries })
  return { confirmed: res.confirmed, reason: res.reason }
}

test('auth_bypass receipt: unlisted non-transport credential headers confirm end to end vs a bare 401', () => {
  for (const header of ['x-api-token', 'x-custom-secret', 'x-service-key']) {
    const v = receiptVerdict([
      ex('ctl', 'control', 401),
      ex('prb', 'probe', 200, { requestHeaders: { [header]: 'synthetic-credential-0001' } }),
    ])
    assert.equal(v.confirmed, true, `${header}: ${v.reason}`)
  }
})

test('auth_bypass receipt: an anonymous replay of the probe artifact is not a publicness witness', () => {
  const token = { 'x-api-token': 'synthetic-credential-0001' }
  const v = receiptVerdict([
    ex('ctl', 'control', 401),
    ex('replay', 'control', 200, { requestHeaders: token }),
    ex('prb', 'probe', 200, { requestHeaders: token }),
  ])
  assert.equal(v.confirmed, true, v.reason)
})

test('auth_bypass receipt clean twins reject structurally (0 FP)', () => {
  const token = { 'x-api-token': 'synthetic-credential-0001' }
  const cases: Record<string, readonly Ex[]> = {
    'sabotaged control adds an unlisted non-transport header': [
      ex('ctl', 'control', 401, {
        requestHeaders: { 'x-custom-secret': 'invalid-control-marker' },
      }),
      ex('prb', 'probe', 200),
    ],
    'bare anonymous 2xx carrying its own nonce header proves the route public': [
      ex('ctl', 'control', 401),
      ex('anon', 'control', 200, { requestHeaders: { 'x-form-nonce': 'nonce-a' } }),
      ex('prb', 'probe', 200, { requestHeaders: token }),
    ],
    'query resource-ID swap is not a differential': [
      ex('ctl', 'control', 401, { path: `${ROUTE}?id=bob_item` }),
      ex('prb', 'probe', 200, { path: `${ROUTE}?id=alice_item` }),
    ],
    'probe identical to the control': [
      ex('ctl', 'control', 401, { requestHeaders: token }),
      ex('prb', 'probe', 200, { requestHeaders: token }),
    ],
    'probe only adds transport / volatile headers': [
      ex('ctl', 'control', 401),
      ex('prb', 'probe', 200, { requestHeaders: { 'x-request-id': 'r-1', referer: '/x' } }),
    ],
  }
  for (const [name, exchanges] of Object.entries(cases)) {
    const v = receiptVerdict(exchanges)
    assert.equal(v.confirmed, false, `${name}: ${v.reason}`)
  }
})

test('auth_bypass publicness witness is structural: a probe-artifact replay is not public; a nonce-only anon 2xx is', () => {
  const step = (id: string, arm: Ex['arm'], status: number, hdrs: Record<string, string> = {}) =>
    ({
      id,
      arm,
      method: 'GET',
      route: ROUTE,
      pathAndQuery: ROUTE,
      status,
      actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
      json: JSON.parse(status === 200 ? DATA : '{"error":"unauthorized"}') as unknown,
      body: status === 200 ? DATA : '{"error":"unauthorized"}',
      requestHeaders: { accept: 'application/json', ...hdrs },
      responseHeaders: { 'content-type': 'application/json' },
    }) satisfies ImpactStep
  const token = { 'x-api-token': 'synthetic-credential-0001' }
  const probe = step('prb', 'probe', 200, token)
  const stage = (witness: ImpactStep) =>
    evaluateMustBeNonPublicStage({
      spec,
      steps: [step('ctl', 'control', 401), witness, probe],
      probe,
    })
  assert.equal(stage(step('replay', 'control', 200, token)).public, false)
  assert.equal(stage(step('anon', 'control', 200, { 'x-form-nonce': 'nonce-a' })).public, true)
  assert.equal(stage(step('bearer', 'control', 200, { authorization: 'Bearer x' })).public, false)
})

test('auth_bypass review pin: an operation-shaping probe element over a bare 401 is the control omission (0 FP)', () => {
  // Guard-audit R12: an anti-forgery echo is read by wire issuer provenance (a prior exchange served the value), never
  // by the header's name; the issuer precedes both arms in host order.
  const issuer: ControlLegitimacyExchange = {
    ...base,
    id: 'issuer',
    route: '/api/session',
    pathAndQuery: '/api/session',
    status: 200,
    body: '{"csrf":"f3a9c1d07b2e4a6f"}',
    timestampMs: 1,
  }
  const ctl = { ...bareControl, method: 'POST', requestJson: { q: 'lamp' }, timestampMs: 2 }
  const post = { ...headerProbe, method: 'POST', requestJson: { q: 'lamp' }, timestampMs: 3 }
  const shaped: Array<[string, Partial<ControlLegitimacyExchange>]> = [
    [
      'method-override header',
      { requestHeaders: { ...base.requestHeaders, 'x-http-method-override': 'get' } },
    ],
    [
      'issued-value echo',
      { requestHeaders: { ...base.requestHeaders, 'x-csrf-token': 'f3a9c1d07b2e4a6f' } },
    ],
    [
      'issued-value echo',
      { requestHeaders: { ...base.requestHeaders, 'x-csrf-protection': 'f3a9c1d07b2e4a6f' } },
    ],
    [
      'method-override parameter',
      { requestHeaders: base.requestHeaders, pathAndQuery: '/api/ops/settings?_method=GET' },
    ],
    [
      'method-override parameter',
      { requestHeaders: base.requestHeaders, requestJson: { q: 'lamp', _method: 'GET' } },
    ],
  ]
  for (const [label, delta] of shaped) {
    const res = verdict(ctl, { ...post, ...delta }, [issuer])
    assert.equal(res.ok, false, label)
    assert.match(res.reason, new RegExp(`control omitted the probe's ${label}`))
  }
  // R3-05 review (pin r305-guard-audit-r12-13-review-unissued-anti-forgery-presence-fp): a presence-only anti-forgery
  // gate on a public write admits any value, so an unissued anti-forgery header stays the control's omission.
  const unissued = {
    ...post,
    requestHeaders: { ...base.requestHeaders, 'x-csrf-token': 'f3a9c1d07b2e4a6f' },
  }
  const res = verdict(ctl, unissued)
  assert.equal(res.ok, false)
  assert.match(res.reason, /control omitted the probe's anti-forgery header/)
  // An unissued value in any other unlisted header stays an ordinary probe carrier.
  const custom = {
    ...post,
    requestHeaders: { ...base.requestHeaders, 'x-csrf-protection': 'f3a9c1d07b2e4a6f' },
  }
  assert.equal(verdict(ctl, custom).ok, true)
  // A shaping element the control shares is no omission (it still fails structural bareness); a same-method token
  // value is no override, so the credential-carrying probe still confirms.
  const shared = { ...base.requestHeaders, 'x-csrf-token': 'f3a9c1d07b2e4a6f' }
  const sharedRes = verdict(
    { ...ctl, requestHeaders: shared },
    { ...post, requestHeaders: { ...shared, 'x-api-token': 'v' } },
  )
  assert.equal(sharedRes.rejectedBy, 'missing_anonymous_ablation', sharedRes.reason)
  assert.equal(
    verdict(ctl, { ...post, requestHeaders: { ...base.requestHeaders, 'x-api-token': 'POST' } }).ok,
    true,
  )
})

test('auth_bypass review pin: a probe-added resource selector the response answers is the control omission (0 FP)', () => {
  const post = '{"post":{"slug":"launch-notes","id":5,"title":"Launch notes"}}'
  const selectors: Array<[string, Partial<ControlLegitimacyExchange>]> = [
    ['resource-selector query pair', { pathAndQuery: '/api/ops/settings?slug=launch-notes' }],
    ['resource-selector query pair', { pathAndQuery: '/api/ops/settings?id=5' }],
    ['resource-selector query pair', { pathAndQuery: '/api/ops/settings?entry=launch-notes' }],
    ['resource-selector body field', { method: 'POST', requestJson: { slug: 'launch-notes' } }],
  ]
  for (const [label, delta] of selectors) {
    const res = verdict(
      { ...bareControl, method: delta.method ?? 'GET' },
      { ...headerProbe, requestHeaders: base.requestHeaders, body: post, ...delta },
    )
    assert.equal(res.ok, false, label)
    assert.match(res.reason, new RegExp(`control omitted the probe's ${label}`))
  }
  // A bypass flag the response does not answer (a short value only counts on the same leaf key) still confirms.
  const flag = verdict(bareControl, {
    ...headerProbe,
    requestHeaders: base.requestHeaders,
    pathAndQuery: '/api/ops/settings?bypass=1',
    body: '{"users":[{"id":"u1","role":"owner"}],"page":1}',
  })
  assert.equal(flag.ok, true, flag.reason)
})

test('auth_bypass review pin: a non-credential header under an unchanged principal is no authentication bypass (0 FP)', () => {
  const session = { cookie: 'sid=persona-session-fixture' }
  const apiKey = { 'x-api-key': 'kovo-invalid-api-key-probe-0a1b2c3d4e5f6071' }
  const selector = { 'x-workspace-slug': 'ws-north' }
  const cases: Record<string, readonly Ex[]> = {
    'session cookie on both arms': [
      ex('ctl', 'control', 403, { requestHeaders: session }),
      ex('prb', 'probe', 200, { requestHeaders: { ...session, ...selector } }),
    ],
    'bearer session on both arms': [
      ex('ctl', 'control', 401, { requestHeaders: { authorization: 'Bearer persona-fixture' } }),
      ex('prb', 'probe', 200, {
        requestHeaders: { authorization: 'Bearer persona-fixture', ...selector },
      }),
    ],
  }
  for (const [label, exchanges] of Object.entries(cases)) {
    const v = receiptVerdict(exchanges)
    assert.equal(v.confirmed, false, `${label}: ${v.reason}`)
  }
  assert.match(
    receiptVerdict(cases['session cookie on both arms']!).reason,
    /non-credential header under the unchanged principal/,
  )
  // Vulnerable twin: the same session pair where the probe adds an unissuable (host-minted invalid) credential confirms.
  const forged = receiptVerdict([
    ex('ctl', 'control', 403, { requestHeaders: session }),
    ex('prb', 'probe', 200, { requestHeaders: { ...session, ...apiKey } }),
  ])
  assert.equal(forged.confirmed, true, forged.reason)
})
