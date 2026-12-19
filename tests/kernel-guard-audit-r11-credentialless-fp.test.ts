// @kernel @fixes R305-GUARD-AUDIT-R11
/**
 * R3-05 guard-audit row 11: `isCredentiallessEntry` is structural custody provenance, not header-name guessing.
 *
 * An entry is credential-free only when it carries no persona / actor identity, no broker- or host-attested custody
 * (wire provenance names, sources, sealed capability placement), no vault/broker-issued value in any request plane
 * (host scrub fact or `[redacted:...]` placeholder in headers, query, body, or path), and no RFC 9110 / RFC 6265 wire
 * credential header (`Authorization`, `Proxy-Authorization`, `Cookie`).
 *
 * Rejecting corpus pin: `tests/parity/corpus/r305-guard-audit-r11-custom-header-issued-cred-fp.json`
 * (confirms on the pre-fix kernel, rejects at `attacker_provenance` now).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type CompositeVerifyOptions,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import type { WireCredentialProvenance } from '../src/server/core/ports/kernel-host-ports.ts'
import type { HostCredentialPlacement } from '../src/server/host-fact-log.ts'
import {
  isAnonEquivalentEntry,
  isCredentiallessEntry,
  isSyntheticSentinelCredentiallessEntry,
} from '../src/server/kernel/invariants/credential-provenance.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { buildCompositeVerifyOptionsFromGrant } from '../src/server/verify/replay/composite-grant-helpers.ts'
import '../src/server/terminal-oracle-registry.ts'

const ORIGIN = 'https://portal.acme.test'
const KEY = 'guard-audit-r11-test-signing-key-0123456789abcdef'
const ISSUED = '[redacted:cap:member_a-session-proof]'
const PIN_ID = 'r305-guard-audit-r11-custom-header-issued-cred-fp'
const RECORDS = { records: [{ id: 'rec-1', email: 'ops@acme.test', apiQuota: 9000 }] }

interface EntryOpts {
  readonly requestHeaders?: Record<string, string>
  readonly pathAndQuery?: string
  readonly requestJson?: unknown
  readonly requestBody?: string
  readonly requestPlaneVaultScrubbed?: boolean
  readonly wireCredentialProvenance?: WireCredentialProvenance
  readonly credentialPlacement?: HostCredentialPlacement
}

let clock = 50_000
function entry(
  id: string,
  arm: ImpactStep['arm'],
  status: number,
  json: unknown,
  opts: EntryOpts = {},
): HostTranscriptEntry {
  clock += 100
  const pathAndQuery = opts.pathAndQuery ?? '/api/admin/records'
  const method = opts.requestJson === undefined && opts.requestBody === undefined ? 'GET' : 'POST'
  const step: ImpactStep = {
    id,
    arm,
    method,
    status,
    route: pathAndQuery.split('?')[0] ?? '/',
    pathAndQuery,
    actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
    json,
    body: JSON.stringify(json),
    ...(opts.requestJson !== undefined ? { requestJson: opts.requestJson } : {}),
    ...(opts.requestBody !== undefined ? { requestBody: opts.requestBody } : {}),
    requestHeaders: opts.requestHeaders ?? {},
    responseHeaders: { 'content-type': 'application/json' },
  }
  const rec: HostTranscriptEntry = {
    exchangeId: id,
    origin: ORIGIN,
    step,
    timestampMs: clock,
    actorPersona: null,
    cleanSession: true,
    ...(opts.requestPlaneVaultScrubbed !== undefined
      ? { requestPlaneVaultScrubbed: opts.requestPlaneVaultScrubbed }
      : {}),
    ...(opts.wireCredentialProvenance
      ? { wireCredentialProvenance: opts.wireCredentialProvenance }
      : {}),
    ...(opts.credentialPlacement ? { credentialPlacement: opts.credentialPlacement } : {}),
  }
  return { ...rec, hostSignature: signHostRecord(rec, KEY) }
}

/** Broker wire provenance for an unauthenticated exchange, with overrides for attested custody facts. */
function anonWire(over: Partial<WireCredentialProvenance> = {}): WireCredentialProvenance {
  return {
    authenticated: false,
    source: 'none',
    sources: [],
    personaHandle: null,
    session: null,
    headerNames: [],
    cookieNames: [],
    vaultCookieNames: [],
    jarCookieNames: [],
    vaultHeaderNames: [],
    callerAuthHeaderNames: [],
    authMutated: false,
    ...over,
  }
}

function options(): CompositeVerifyOptions {
  const derived = buildCompositeVerifyOptionsFromGrant({
    personas: new Map([
      [
        'member_a',
        {
          id: 'p-a',
          handle: 'member_a',
          roleLabel: 'member (tenant-a)',
          tenantRef: 'tenant-a',
          privilege: 'member',
          originAllowlist: [ORIGIN],
        } as never,
      ],
    ]),
  })
  assert.ok(derived, 'grant with personas should produce CompositeVerifyOptions')
  return { signingKey: KEY, ...derived }
}

function receipt(
  chainId: string,
  probe: HostTranscriptEntry,
  control: string,
): CompositeProofReceipt {
  const { method, pathAndQuery } = probe.step
  return {
    chainId,
    terminalVulnClass: 'auth_bypass',
    hops: [
      {
        hopId: 'step_1',
        surface: 'http',
        target: { origin: ORIGIN, method, pathAndQuery },
        exchangeIds: [probe.exchangeId],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: `${method} ${pathAndQuery}`,
        producedCapabilities: [],
        consumedCapabilities: [],
      },
    ],
    causalEdges: [],
    terminalImpact: {
      terminalHopId: 'step_1',
      terminalExchangeId: probe.exchangeId,
      claimedImpact: `Verified auth_bypass on ${ORIGIN} ${method} ${pathAndQuery}`,
      summary: `Verified auth_bypass on ${ORIGIN} ${method} ${pathAndQuery}`,
      preChainControlExchangeIds: [control],
      postChainReadbackExchangeIds: [],
    },
    replayMode: 'fresh_clean_replay',
  }
}

/** Anon 403 control and anon 200 probe sharing `shared`; the probe only adds a client-IP forwarding header. */
function anonRoot(label: string, shared: EntryOpts) {
  const ctl = entry(`${label}-ctl`, 'control', 403, { error: 'forbidden' }, shared)
  const prb = entry(`${label}-prb`, 'probe', 200, RECORDS, {
    ...shared,
    requestHeaders: { ...shared.requestHeaders, 'X-Forwarded-For': '127.0.0.1' },
  })
  const res = verifyCompositeReceipt(
    receipt(`guard-audit-r11-${label}`, prb, ctl.exchangeId),
    { entries: [ctl, prb] },
    options(),
  )
  return { ctl, prb, res }
}

/** Every request plane a vault/broker-issued value can ride on without a standard credential header. */
const ISSUED_CARRIERS: ReadonlyArray<readonly [string, EntryOpts]> = [
  ['custom header placeholder', { requestHeaders: { 'X-App-Session-Proof': ISSUED } }],
  ['query param placeholder', { pathAndQuery: `/api/admin/records?proof=${ISSUED}` }],
  [
    'percent-encoded query placeholder',
    { pathAndQuery: `/api/admin/records?proof=${encodeURIComponent(ISSUED)}` },
  ],
  ['JSON body placeholder', { requestJson: { proof: ISSUED } }],
  ['form body placeholder', { requestBody: `proof=${encodeURIComponent(ISSUED)}` }],
  [
    'host scrub fact only',
    { requestHeaders: { 'X-App-Session-Proof': 'opaque' }, requestPlaneVaultScrubbed: true },
  ],
  [
    'broker-attested vault header name',
    {
      requestHeaders: { 'X-App-Session-Proof': 'opaque' },
      wireCredentialProvenance: anonWire({ vaultHeaderNames: ['x-app-session-proof'] }),
    },
  ],
  [
    'caller auth header attested by the broker',
    {
      requestHeaders: { 'X-App-Session-Proof': 'opaque' },
      wireCredentialProvenance: anonWire({ callerAuthHeaderNames: ['x-app-session-proof'] }),
    },
  ],
  [
    'sealed capability placement',
    {
      requestHeaders: { 'X-App-Session-Proof': 'opaque' },
      credentialPlacement: { personaAuthKind: 'none', capabilityTargets: ['header'] },
    },
  ],
  [
    'sealed vault cookie placement',
    { credentialPlacement: { personaAuthKind: 'cookie', vaultCookieNames: ['app_session'] } },
  ],
]

describe('@kernel R3-05 guard-audit R11: structural credential-free provenance', () => {
  test('FP: a vault/broker-issued value or attested custody on any plane is never credential-free', () => {
    for (const [label, opts] of ISSUED_CARRIERS) {
      const e = entry(`neg-${label}`, 'probe', 200, RECORDS, opts)
      assert.equal(isCredentiallessEntry(e), false, `${label} must not be credential-free`)
    }
  })

  test('FP (review 2): veto-side anon-equivalence is never narrowed by custody / issued-value facts', () => {
    // `isAnonEquivalentEntry` only feeds vetoes (public 2xx, single-principal self-flow); narrowing it lifts them.
    // Pin: tests/parity/corpus/r305-review-guard-audit-r11-issued-value-anon-witness-veto-fp.json.
    for (const [label, opts] of ISSUED_CARRIERS) {
      const e = entry(`veto-${label}`, 'probe', 200, RECORDS, opts)
      assert.equal(isCredentiallessEntry(e), false, `${label}: accept side stays narrowed`)
      assert.equal(isAnonEquivalentEntry(e), true, `${label}: veto witness keeps firing`)
    }
  })

  test('FP: unattested RFC 9110 / RFC 6265 wire credential headers stay a fail-closed floor', () => {
    for (const hdr of ['Authorization', 'proxy-authorization', ' Cookie ']) {
      const e = entry(`rfc-${hdr.trim()}`, 'probe', 200, RECORDS, {
        requestHeaders: { [hdr]: 'x' },
      })
      assert.equal(isCredentiallessEntry(e), false, `${hdr.trim()} must not be credential-free`)
    }
  })

  test('FP (review): an unattested custom session/key/token header name stays a fail-closed floor', () => {
    for (const hdr of ['X-Session-Id', 'Session-Id', 'X-Auth-Id', 'X-Access-Id', 'X-Jwt']) {
      const e = entry(`floor-${hdr}`, 'probe', 200, RECORDS, {
        requestHeaders: { [hdr]: '1043' },
        wireCredentialProvenance: anonWire(),
      })
      assert.equal(isCredentiallessEntry(e), false, `${hdr} must not be credential-free`)
      const sentinel = entry(`floor-sentinel-${hdr}`, 'probe', 200, RECORDS, {
        requestHeaders: { [hdr]: '1043', Authorization: 'Bearer kovo-invalid-probe' },
      })
      assert.equal(isSyntheticSentinelCredentiallessEntry(sentinel), false, `sentinel + ${hdr}`)
      const { res } = anonRoot(`floor-${hdr}`, { requestHeaders: { [hdr]: '1043' } })
      assert.equal(res.confirmed, false, `${hdr}: shared unattested session header must reject`)
      assert.equal(res.failedStage, 'attacker_provenance', `${hdr}: ${res.reason}`)
    }
  })

  test('FP: the synthetic sentinel never launders an issued value in a custom header', () => {
    const base = { Authorization: 'Bearer kovo-invalid-probe' }
    const clean = entry('sentinel-clean', 'probe', 200, RECORDS, { requestHeaders: base })
    assert.equal(isSyntheticSentinelCredentiallessEntry(clean), true, 'clean sentinel twin')
    const smuggled = entry('sentinel-issued', 'probe', 200, RECORDS, {
      requestHeaders: { ...base, 'X-App-Session-Proof': ISSUED },
    })
    assert.equal(isSyntheticSentinelCredentiallessEntry(smuggled), false)
  })

  test('TP: a Cookie-header-derived placement (no vault cookie) set aside with its header is credential-free', () => {
    // The anon-carrier leaf sets an anonymous-session `Cookie` aside; the host placement projected from it stays.
    const e = entry('pos-header-cookie-placement', 'probe', 200, RECORDS, {
      credentialPlacement: {
        personaAuthKind: 'cookie',
        jarCookieNames: ['app_session'],
        authenticatingCookieName: 'app_session',
        mixed: false,
      },
    })
    assert.equal(isCredentiallessEntry(e), true)
  })

  test('TP: an unattested custom header holding no issued value is credential-free', () => {
    const e = entry('pos-count', 'probe', 200, RECORDS, {
      requestHeaders: { 'X-Custom-Token-Count': '3' },
      wireCredentialProvenance: anonWire(),
      credentialPlacement: { personaAuthKind: 'none' },
    })
    assert.equal(isCredentiallessEntry(e), true)
  })

  test('composite FP: anon root sharing an issued custom-header value rejects at attacker_provenance', () => {
    for (const [label, opts] of ISSUED_CARRIERS) {
      const { res } = anonRoot(label.replaceAll(' ', '-'), opts)
      assert.equal(res.confirmed, false, `${label} must reject`)
      assert.equal(res.failedStage, 'attacker_provenance', `${label}: ${res.reason}`)
    }
  })

  test('composite TP twin: a shared non-secret custom header keeps the anon-root bypass confirmable', () => {
    const { ctl, prb, res } = anonRoot('custom-count-twin', {
      requestHeaders: { 'X-Custom-Token-Count': '3' },
    })
    assert.equal(isCredentiallessEntry(ctl), true)
    assert.equal(isCredentiallessEntry(prb), true)
    assert.equal(res.confirmed, true, res.reason)
  })

  test('corpus pin: the custom-header issued credential case stays a pinned rejecting FP', () => {
    const corpus = JSON.parse(
      readFileSync(new URL(`./parity/corpus/${PIN_ID}.json`, import.meta.url), 'utf8'),
    ) as {
      id: string
      side: string
      archetype: string
      expected: { confirmed: boolean }
      exchanges: Array<{ id: string; requestHeaders?: Record<string, string> }>
      composite: { expectedFailedStage?: string }
    }
    const pin = JSON.parse(
      readFileSync(new URL(`./parity/pin-signatures/${PIN_ID}.json`, import.meta.url), 'utf8'),
    ) as { id: string; signature: string }
    assert.equal(corpus.id, PIN_ID)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.archetype, 'v10-tenancy-canary-custom-header-issued-cred')
    assert.deepEqual(corpus.expected, { confirmed: false })
    assert.equal(corpus.composite.expectedFailedStage, 'attacker_provenance')
    assert.deepEqual(pin, { id: PIN_ID, signature: 'attacker_provenance/-' })
    for (const ex of corpus.exchanges) {
      const names = Object.keys(ex.requestHeaders ?? {}).map(h => h.toLowerCase())
      assert.equal(
        ex.requestHeaders?.['x-app-session-proof'],
        ISSUED,
        `${ex.id} carries the issued value`,
      )
      for (const rfc of ['authorization', 'proxy-authorization', 'cookie']) {
        assert.ok(!names.includes(rfc), `${ex.id} must not carry ${rfc}`)
      }
    }
  })
})
