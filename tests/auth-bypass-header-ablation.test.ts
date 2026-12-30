// @kernel @fixes AUTH-BYPASS-HEADER-ABLATION-R305
/**
 * An anonymous 2xx that sent the probe's own bypass header with another address does not show the route public, as long
 * as the bare request is denied. Every value that could be a real secret keeps the public veto.
 *
 * Corpus pins `r305-auth-bypass-header-ablation-*` hold the single-hop receipts; this file reads their verdict reasons
 * and drives the one-hop composite root, where a well-formed RFC 7239 `Forwarded` value is a bypass element.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { DEFAULT_ORACLE_SPEC_REGISTRY } from '../src/server/oracle-spec.ts'
import {
  denialsAfterWitness,
  isUnissuableCredentialValue,
  probeDifferentialValues,
  witnessUsesProbeBypassHeader,
} from '../src/server/kernel/support/non-public-wire-stage.ts'
import {
  assertLegitimateControl,
  type ControlLegitimacyExchange,
} from '../src/server/proof-kernel/control-legitimacy.ts'
import { buildCompositeVerifyOptionsFromGrant } from './helpers/composite-grant-test-options.ts'
import '../src/server/terminal-oracle-registry.ts'

const ORIGIN = 'https://portal.acme.test'
const KEY = 'header-ablation-r305-test-signing-key-0123456789'
const ROUTE = '/api/plan'
const OWNED = { reference: 'own-7f3a91c2d4', title: 'plan' }
const SECRET = 'a8F3kQ9zLm2XpR7tVw4Y'
type Headers = Record<string, string>

interface Hop {
  readonly id: string
  readonly arm: 'setup' | 'control' | 'probe'
  readonly status: number
  readonly json: unknown
  readonly headers?: Headers
  readonly owner?: boolean
  readonly method?: string
  readonly path?: string
  readonly sent?: unknown
}

function sign(hops: readonly Hop[]): HostTranscriptEntry[] {
  return hops.map((h, i) => {
    const path = h.path ?? ROUTE
    const rec: HostTranscriptEntry = {
      exchangeId: h.id,
      origin: ORIGIN,
      timestampMs: 50_000 + i * 100,
      actorPersona: h.owner ? 'member_a' : null,
      cleanSession: true,
      step: {
        id: h.id,
        arm: h.arm,
        method: h.method ?? 'GET',
        status: h.status,
        route: path,
        pathAndQuery: path,
        actor: h.owner
          ? {
              handle: 'member_a',
              role: 'member',
              tenant: 'tenant-a',
              auth: 'bearer',
              sameSite: null,
            }
          : { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
        json: h.json,
        body: JSON.stringify(h.json),
        ...(h.sent === undefined ? {} : { requestJson: h.sent }),
        requestHeaders: h.headers ?? {},
        responseHeaders: { 'content-type': 'application/json' },
      },
    }
    return { ...rec, hostSignature: signHostRecord(rec, KEY) }
  })
}

const seed: Hop = {
  ...{ id: 'seed', arm: 'setup', status: 201, json: { saved: true }, owner: true },
  ...{ method: 'POST', path: '/api/notes', sent: { reference: OWNED.reference } },
}
const read: Hop = { id: 'read', arm: 'setup', status: 200, json: OWNED, owner: true }

/** One-hop composite verdict of a bare 403 control and a probe adding `headers`, after `before`. */
function composite(
  headers: Headers,
  served: unknown,
  before: readonly Hop[],
  control: Headers = {},
) {
  const derived = buildCompositeVerifyOptionsFromGrant({
    personas: new Map([
      [
        'member_a',
        {
          ...{ id: 'p-a', handle: 'member_a', roleLabel: 'member (tenant-a)' },
          ...{ tenantRef: 'tenant-a', privilege: 'member', originAllowlist: [ORIGIN] },
        } as never,
      ],
    ]),
  })
  assert.ok(derived)
  const entries = sign([
    ...before,
    { id: 'ctl', arm: 'control', status: 403, json: { error: 'forbidden' }, headers: control },
    { id: 'prb', arm: 'probe', status: 200, json: served, headers },
  ])
  const receipt: CompositeProofReceipt = {
    chainId: 'header-ablation',
    terminalVulnClass: 'auth_bypass',
    hops: [
      {
        ...{ hopId: 'step_1', surface: 'http', exchangeIds: ['prb'], claimedDelta: `GET ${ROUTE}` },
        target: { origin: ORIGIN, method: 'GET', pathAndQuery: ROUTE },
        ...{ oobEventIds: [], browserTraceIds: [] },
        ...{ producedCapabilities: [], consumedCapabilities: [] },
      },
    ],
    causalEdges: [],
    terminalImpact: {
      ...{ terminalHopId: 'step_1', terminalExchangeId: 'prb' },
      ...{ claimedImpact: `auth_bypass on GET ${ROUTE}`, summary: `auth_bypass on GET ${ROUTE}` },
      ...{ preChainControlExchangeIds: ['ctl'], postChainReadbackExchangeIds: [] },
    },
    replayMode: 'fresh_clean_replay',
  }
  return verifyCompositeReceipt(receipt, { entries }, { signingKey: KEY, ...derived })
}

const PLAN = { title: 'plan' }

test('composite TP: address headers confirm, with every RFC 7239 spelling of the node', () => {
  const cases: Headers[] = [
    { 'X-Forwarded-For': '127.0.0.1' },
    { 'X-Forwarded-For': '2001:db8:85a3::8a2e:370:7334' },
    { Forwarded: 'for=127.0.0.1' },
    { Forwarded: 'for=127.0.0.1;proto=https' },
    { Forwarded: 'For="127.0.0.1:8080"; Proto=http; By=203.0.113.43; Host=portal.acme.test' },
    { Forwarded: 'for="[2001:db8:cafe::17]:4711";proto=https' },
    { Forwarded: 'for=192.0.2.43, for="[2001:db8:cafe::17]"' },
  ]
  for (const headers of cases) {
    const res = composite(headers, PLAN, [])
    assert.equal(res.confirmed, true, `${JSON.stringify(headers)}: ${res.reason}`)
  }
})

test('composite 0 FP: an unlisted header never confirms, whatever its value or the data served', () => {
  const wrongCode: Hop = {
    ...{ id: 'bad', arm: 'setup', status: 403, json: { error: 'invalid code' } },
    headers: { 'x-access-code': 'wrong-code' },
  }
  const cases: Array<[Headers, readonly Hop[]]> = [
    [{ 'X-App-Version': '1.0.0.1' }, []],
    [{ 'X-Access-Code': 'beta-2026' }, [seed, read]],
    [{ 'X-Access-Code': 'beta-2026' }, [seed, read, wrongCode]],
    [{ 'X-Partner-Ref': SECRET }, [seed, read]],
    [{ 'Remote-User': 'admin' }, [seed, read]],
    [{ 'X-User-Id': '1' }, [seed, read]],
    [{ 'X-Tenant-Id': 'acme' }, [seed, read]],
  ]
  for (const [headers, before] of cases) {
    const res = composite(headers, OWNED, before)
    assert.equal(res.confirmed, false, JSON.stringify(headers))
  }
})

test('composite 0 FP: a token inside a Forwarded value is still a credential', () => {
  for (const Forwarded of [
    `for=${SECRET}`,
    `for=127.0.0.1;host=${SECRET}`,
    `for=127.0.0.1;proto=${SECRET}`,
    `for=127.0.0.1;secret=${SECRET}`,
  ])
    assert.equal(composite({ Forwarded }, PLAN, []).confirmed, false, Forwarded)
})

const XFF = 'x-forwarded-for'
const accept = { accept: 'application/json' }
const request = (requestHeaders: Headers, pathAndQuery = ROUTE) => ({
  ...{ origin: ORIGIN, pathAndQuery, requestHeaders: { ...accept, ...requestHeaders } },
})
/** Whether a served anonymous request with `witness` headers is the probe's own bypass at work. */
function usesBypass(witness: Headers, probe: Headers, denied = [request({})]): boolean {
  const p = request(probe)
  const differential = probeDifferentialValues(p, denied)
  return witnessUsesProbeBypassHeader(request(witness), p, differential, denied)
}

test('witness: the listed probe header with another address or same-target rewrite is the bypass', () => {
  const cases: Array<[string, string, string]> = [
    [XFF, '10.0.0.1', '127.0.0.1'],
    [XFF, '10.0.0.1, ::1', '127.0.0.1'],
    ['x-real-ip', '[::1]:80', '127.0.0.1'],
    ['forwarded', 'for=10.0.0.1;proto=https', 'for=127.0.0.1'],
    ['x-original-url', ROUTE, `${ROUTE}/`],
  ]
  for (const [name, w, p] of cases)
    assert.equal(usesBypass({ [name]: w }, { [name]: p }), true, `${name}: ${w}`)
})

test('witness 0 FP: a value that may be a secret, or a header the probe lacks, keeps the public veto', () => {
  const probe = { [XFF]: '127.0.0.1' }
  const cases: Array<[Headers, Headers]> = [
    [{ dnt: '1' }, probe],
    [{ [XFF]: '10.0.0.1', dnt: '1' }, probe],
    [{ 'x-real-ip': '10.0.0.1' }, probe],
    [{}, probe],
    ...['1', '127.1', '10.0.0.999', '010.0.0.1', 'admin', '10.0.0.1, admin', '10.0.0.1/x', ''].map(
      (v): [Headers, Headers] => [{ [XFF]: v }, probe],
    ),
    ...[
      'proto=https',
      'for=unknown',
      'for=_node',
      'for=10.0.0.1;for=10.0.0.2',
      'for=10.0.0.1;host=other.test',
      'for=10.0.0.1;proto=gopher',
      'for=10.0.0.1;',
    ].map((v): [Headers, Headers] => [{ forwarded: v }, { forwarded: 'for=127.0.0.1' }]),
    [{ 'x-original-url': '/admin' }, { 'x-original-url': ROUTE }],
    ...['x-partner-ref', 'x-access-code', 'x-app-version', 'remote-user', 'x-tenant-id'].map(
      (k): [Headers, Headers] => [{ [k]: '10.0.0.1' }, { [k]: '10.0.0.2' }],
    ),
    // Any made-up client name opens the route: the header only has to be present.
    [{ 'x-client-name': 'kovo-synth-invalid-0a1b2c3d4e5f' }, { 'x-client-name': 'web' }],
    // One listed address beside two valid partner secrets: the secret is what opened the route.
    [
      { [XFF]: '10.0.0.1', 'x-partner-ref': 'alpha' },
      { [XFF]: '127.0.0.1', 'x-partner-ref': 'beta' },
    ],
  ]
  for (const [w, p] of cases) assert.equal(usesBypass(w, p), false, JSON.stringify([w, p]))
})

test('witness 0 FP: only a denied bare request that is otherwise the same request counts', () => {
  const w = { [XFF]: '10.0.0.1' }
  const p = { [XFF]: '127.0.0.1' }
  assert.equal(usesBypass(w, p, []), false, 'no denial')
  assert.equal(usesBypass(w, p, [request({ 'x-build': '7' })]), false, 'no bare denial')
  assert.equal(usesBypass(w, p, [request({ accept: 'text/html' })]), false, 'other accept')
  for (const responseHeaders of [
    { 'Retry-After': '30' },
    { 'x-ratelimit-remaining': '0' },
    { 'cf-mitigated': 'challenge' },
  ]) {
    const throttled = { ...request({}), responseHeaders }
    assert.equal(usesBypass(w, p, [throttled]), false, JSON.stringify(responseHeaders))
    assert.equal(usesBypass(w, p, [throttled, request({})]), true, 'a plain bare denial beside it')
  }
  assert.equal(usesBypass(w, p, [request({}, `${ROUTE}?id=2`)]), false, 'other query')
  assert.equal(
    usesBypass(w, p, [request({ traceparent: '00-1' })]),
    true,
    'only a trace id differs',
  )
})

test('witness 0 FP: the bare denial counts only when it was sent after the witness was answered', () => {
  const at = (startedAt?: number, endedAt?: number) => ({
    ...request({}),
    ...(startedAt === undefined ? {} : { startedAt }),
    ...(endedAt === undefined ? {} : { endedAt }),
  })
  const later = (w: ReturnType<typeof at>, d: ReturnType<typeof at>, window = [w, d]) =>
    denialsAfterWitness(window, w, [d]).length === 1
  assert.equal(later(at(), at()), false, 'untimed: the place in the ledger is no host order')
  assert.equal(later(at(1, 2), at(3, 4)), true, 'later on the clock too')
  assert.equal(later(at(1, 3), at(2, 4)), false, 'overlapping')
  assert.equal(later(at(1, 2), at()), false, 'only one is timed')
  const [w, d] = [at(1, 2), at(3, 4)]
  assert.equal(later(d, w), false, 'earlier on the clock')
  assert.equal(later(w, d, [d, w]), false, 'earlier in the ledger')
  assert.equal(later(w, d, [w]), false, 'not in the window')
})

test('unsigned JWT: an empty signature is unissuable whichever copy of a repeated header key is read', () => {
  const jwt = (header: string) =>
    `Bearer ${Buffer.from(header).toString('base64url')}.${Buffer.from('{"sub":"a"}').toString('base64url')}.`
  for (const header of ['{"alg":"none"}', '{"alg":"HS256","alg":"none"}'])
    assert.equal(isUnissuableCredentialValue('authorization', jwt(header)), true, header)
  for (const header of ['{"typ":"JWT"}', '["alg"]', 'alg'])
    assert.equal(isUnissuableCredentialValue('authorization', jwt(header)), false, header)
})

interface CorpusCase {
  readonly exchanges: ReadonlyArray<{
    readonly id: string
    readonly method: string
    readonly pathAndQuery: string
    readonly persona: string | null
    readonly status: number
    readonly requestHeaders?: Headers
    readonly responseHeaders?: Headers
    readonly body: string
  }>
}
/** The control-legitimacy verdict on a corpus pin, so each pin is known to stop at its own boundary. */
function pinLegitimacy(name: string) {
  const url = new URL(
    `./parity/corpus/r305-auth-bypass-header-ablation-${name}.json`,
    import.meta.url,
  )
  const c = JSON.parse(readFileSync(url, 'utf8')) as CorpusCase
  // The recorded hops ran one after the other.
  const all = c.exchanges.map((e, i): ControlLegitimacyExchange => ({
    ...{ startedAt: i * 2, endedAt: i * 2 + 1 },
    ...{ id: e.id, method: e.method, route: e.pathAndQuery, pathAndQuery: e.pathAndQuery },
    ...{ status: e.status, actorHandle: e.persona, requestHeaders: e.requestHeaders ?? {} },
    responseHeaders: e.responseHeaders ?? {},
    body: e.body,
  }))
  const control = all.find(e => e.id === 'ctl')
  const probe = all.find(e => e.id === 'prb')
  const spec = DEFAULT_ORACLE_SPEC_REGISTRY.get('auth_bypass')
  assert.ok(control && probe && spec)
  return assertLegitimateControl({
    ...{ spec, control, probe, allEntries: all, requireAnonymousAblation: true },
  })
}

test('corpus pins stop at the boundary they name', () => {
  for (const name of ['address-other-value-tp', 'forwarded-params-tp', 'quota-headers-tp']) {
    const res = pinLegitimacy(name)
    assert.equal(res.ok, true, `${name}: ${res.reason}`)
  }
  for (const name of [
    'shared-secret-jwt-fp',
    'unrelated-header-fp',
    'access-code-fp',
    'version-header-fp',
    'identity-other-value-fp',
    'listed-secret-value-fp',
    'throttled-bare-denial-fp',
    'presence-only-header-fp',
    'opened-after-denial-fp',
  ]) {
    const res = pinLegitimacy(name)
    assert.equal(res.rejectedBy, 'missing_anonymous_ablation', name)
    assert.ok(res.reason.includes('"wit_1"'), res.reason)
  }
})
