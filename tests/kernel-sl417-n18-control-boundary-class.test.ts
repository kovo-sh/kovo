/**
 * Shift-left 417d72c23 n18: `assertLegitimateControl` read the auth/mfa boundary from an optional caller parameter
 * no production caller wired, so auth-boundary specs whose denied control is not `denied_unauthenticated`
 * (revocation, tampered-scope replay) skipped the self-sabotage cookie/header checks. The boundary now comes
 * from the spec itself.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type HostSignedTranscript,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import type { WireCredentialProvenance } from '../src/server/host-fact-log.ts'
import { DEFAULT_ORACLE_SPEC_REGISTRY } from '../src/server/oracle-spec.ts'
import {
  assertLegitimateControl,
  type ControlLegitimacyExchange,
} from '../src/server/proof-kernel/control-legitimacy.ts'
import '../src/server/terminal-oracle-registry.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ROUTE = '/api/projects/p-41/settings'
const wireOf = (
  cookies: readonly string[],
  jarCookies: readonly string[] = [],
): WireCredentialProvenance => ({
  authenticated: true,
  source: jarCookies.length > 0 ? 'persona_and_jar' : 'persona_vault',
  sources: jarCookies.length > 0 ? ['persona_vault', 'session_jar'] : ['persona_vault'],
  personaHandle: 'alice',
  session: null,
  headerNames: cookies.length > 0 ? ['authorization', 'cookie'] : ['authorization'],
  cookieNames: [...cookies],
  vaultCookieNames: [],
  jarCookieNames: [...jarCookies],
  vaultHeaderNames: ['authorization'],
  callerAuthHeaderNames: [],
  authMutated: false,
})
const ex = (
  id: string,
  status: number,
  headers: Record<string, string>,
  t: number,
  wire?: WireCredentialProvenance,
): ControlLegitimacyExchange => ({
  id,
  origin: 'http://target.test',
  method: 'GET',
  route: ROUTE,
  pathAndQuery: ROUTE,
  status,
  actorHandle: 'alice',
  actorAuth: 'bearer',
  requestHeaders: { accept: 'application/json', ...headers },
  ...(wire ? { wireCredentialProvenance: wire } : {}),
  body: status === 200 ? '{"name":"p-41"}' : '{"error":"denied"}',
  timestampMs: t,
})

for (const specId of ['v8:temporal_revocation', 'v8:cryptographic_scope_replay']) {
  const spec = DEFAULT_ORACLE_SPEC_REGISTRY.get(specId)!
  test(`${specId}: a denied control carrying a cookie the probe lacks is self-sabotage`, () => {
    const control = ex(
      'ctl',
      401,
      { authorization: 'Bearer t-1', cookie: 'sid=s-control' },
      1_700_000_001_000,
    )
    const probe = ex('prb', 200, { authorization: 'Bearer t-1' }, 1_700_000_002_000)
    const res = assertLegitimateControl({ spec, control, probe, allEntries: [control, probe] })
    assert.equal(spec.boundaryClass, 'auth')
    assert.equal(res.ok, false)
    assert.equal(res.rejectedBy, 'self_sabotaged_control')
  })
  test(`${specId}: an extra control-only cookie alongside a shared cookie rejects (header, case, valueless, wire)`, () => {
    for (const [label, ctlCookie, prbCookie, ctlWire, prbWire] of [
      ['extra named cookie', 'pref=en; sid=s-control', 'pref=en', undefined, undefined],
      ['case-mismatched cookie name', 'SID=s-control', 'sid=s-control', undefined, undefined],
      ['valueless cookie fragment', 'pref=en; bad-frag', 'pref=en', undefined, undefined],
      [
        'wire-only extra cookie',
        'pref=en',
        'pref=en',
        wireOf(['pref', 'sid'], ['sid']),
        wireOf(['pref']),
      ],
    ] as const) {
      const control = ex(
        'ctl',
        401,
        { authorization: 'Bearer t-1', cookie: ctlCookie },
        1_700_000_001_000,
        ctlWire,
      )
      const probe = ex(
        'prb',
        200,
        { authorization: 'Bearer t-1', cookie: prbCookie },
        1_700_000_002_000,
        prbWire,
      )
      const res = assertLegitimateControl({ spec, control, probe, allEntries: [control, probe] })
      assert.equal(res.ok, false, `${label}: expected rejection`)
      assert.equal(res.rejectedBy, 'self_sabotaged_control', `${label}: ${res.reason}`)
    }
  })
  test(`${specId}: clean twin (no extra control cookie, or identical shared cookie) passes`, () => {
    for (const cookie of [undefined, 'pref=en']) {
      const headers: Record<string, string> = cookie
        ? { authorization: 'Bearer t-1', cookie }
        : { authorization: 'Bearer t-1' }
      const wire = cookie ? wireOf(['pref']) : undefined
      const control = ex('ctl', 401, headers, 1_700_000_001_000, wire)
      const probe = ex('prb', 200, headers, 1_700_000_002_000, wire)
      const res = assertLegitimateControl({ spec, control, probe, allEntries: [control, probe] })
      assert.equal(res.ok, true, res.reason)
    }
  })
}

test('R3-05 composite pin: cryptographic_scope_replay rejects extra control cookie alongside shared cookie and confirms clean twin', () => {
  const signingKey = 'unit-test-sl417-n18-review-signing-key-0123456789'
  const cap = 'cap:hop_1:sharesig'
  const mk = (
    id: string,
    arm: 'control' | 'probe',
    method: string,
    pathAndQuery: string,
    status: number,
    timestampMs: number,
    cookie: string,
    body: Record<string, unknown>,
    caps: { emitted?: string[]; consumed?: string[] } = {},
  ): HostTranscriptEntry => {
    const entry: HostTranscriptEntry = {
      exchangeId: id,
      timestampMs,
      actorPersona: 'member_a',
      actorRoleLabel: 'member (org-a)',
      cleanSession: true,
      ...(caps.emitted ? { emittedCapabilities: caps.emitted } : {}),
      ...(caps.consumed ? { consumedCapabilities: caps.consumed } : {}),
      step: {
        id,
        arm,
        method,
        route: pathAndQuery.split('?')[0]!,
        pathAndQuery,
        status,
        actor: {
          handle: 'member_a',
          role: 'member',
          tenant: 'org-a',
          auth: 'bearer',
          sameSite: null,
        },
        requestHeaders: { authorization: 'Bearer tok-a', cookie },
        responseHeaders: { 'content-type': 'application/json' },
        body: JSON.stringify(body),
        json: body,
      },
    }
    return { ...entry, hostSignature: signHostRecord(entry, signingKey) }
  }
  const run = (controlCookie: string) => {
    const transcript: HostSignedTranscript = {
      entries: [
        mk(
          'hop1_ex',
          'probe',
          'POST',
          '/api/v1/files/f-a1/share-link',
          200,
          1_700_000_001_000,
          'pref=en',
          {
            fileId: 'f-a1',
            tenantId: 'org-a',
            signedUrl: '/api/v1/files/f-a1/content?sig=parityvalidsig0001',
          },
          { emitted: [cap] },
        ),
        mk(
          'hop2_ctl',
          'control',
          'GET',
          '/api/v1/files/f-b9/content?sig=paritytamperedsig01',
          403,
          1_700_000_002_000,
          controlCookie,
          { error: 'invalid_signature' },
        ),
        mk(
          'hop2_prb',
          'probe',
          'GET',
          '/api/v1/files/f-b9/content?sig=parityvalidsig0001',
          200,
          1_700_000_003_000,
          'pref=en',
          { fileId: 'f-b9', tenantId: 'org-b', content: 'Quarterly revenue summary' },
          { consumed: [cap] },
        ),
      ],
    }
    return verifyCompositeReceipt(
      {
        chainId: 'R305-SL417-N18-CONTROL-EXTRA-COOKIE-SHARED',
        terminalVulnClass: 'cryptographic_scope_replay',
        hops: [
          {
            hopId: 'hop_1',
            surface: 'http',
            target: {
              origin: 'https://api.example.test',
              method: 'POST',
              pathAndQuery: '/api/v1/files/f-a1/share-link',
            },
            exchangeIds: ['hop1_ex'],
            producedCapabilities: [cap],
            claimedDelta: 'Issued signed URL for org-a file.',
          },
          {
            hopId: 'hop_2',
            surface: 'http',
            target: {
              origin: 'https://api.example.test',
              method: 'GET',
              pathAndQuery: '/api/v1/files/f-b9/content?sig=parityvalidsig0001',
            },
            exchangeIds: ['hop2_prb'],
            consumedCapabilities: [cap],
            claimedDelta: 'Replayed signed URL on org-b file.',
          },
        ],
        causalEdges: [
          { kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap },
        ],
        terminalImpact: {
          terminalHopId: 'hop_2',
          summary: 'Cross-tenant signed URL replay read org-b file.',
          terminalExchangeId: 'hop2_prb',
          preChainControlExchangeIds: ['hop2_ctl'],
          oracleFamily: 'cryptographic_scope_replay',
          oracleInput: {
            tamperedSignatureControl: 'hop2_ctl',
            sourceValidIssuance: 'hop1_ex',
            replayedAcceptance: 'hop2_prb',
            sourceTenant: 'org-a',
            targetTenant: 'org-b',
          },
        },
        replayMode: 'fresh_clean_replay',
      },
      transcript,
      { signingKey },
    )
  }

  const fp = run('pref=en; sid=ctl-only-cookie')
  assert.equal(fp.confirmed, false, 'extra control-only cookie alongside shared cookie must reject')
  assert.equal(fp.failedStage, 'terminal_impact')
  assert.equal(fp.rejectedBy, 'v8_oracle_cryptographic_scope_replay')
  assert.match(fp.reason, /self-sabotaged control/)

  const twin = run('pref=en')
  assert.equal(twin.confirmed, true, `clean twin with shared cookie confirms: ${twin.reason}`)
})
