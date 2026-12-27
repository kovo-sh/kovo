// @kernel @fixes ORACLE-SHAPE-9-CRYPTO-SCOPE-REPLAY
/**
 * ORACLE-SHAPE-9: `cryptographic_scope_replay` over the full credential carrier set (Authorization bearer/JWT,
 * RFC 9421 `Signature`/`Signature-Input`, signature headers/query keys, pre-redaction `credentialFingerprint`),
 * an omitted-carrier tampered arm, and typed 400/422 refusals of an isolated tampered carrier.
 *
 * Every case runs end to end through the host fact log + terminal oracle registry (host hydration + kernel), except
 * the PRG issuance pins, which drive the kernel evaluator directly over host-signed records.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'
import {
  evaluateCryptographicScopeReplay,
  type HostSignedRecord,
} from '../src/server/v8-oracle-families.ts'

const SIGNING_KEY = 'oracle-shape-9-crypto-scope-signing-key-0123456789'
const FP_A = 'a'.repeat(64)
const FP_B = 'b'.repeat(64)
// Opaque bearer strings shaped like compact JWS (header.payload.signature); never decoded by the kernel.
const JWT_A = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJtZW1iZXJfYSIsIm9yZyI6Im9yZy1hIn0.c2lnLWE'
const JWT_A_TAMPERED = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJtZW1iZXJfYSIsIm9yZyI6Im9yZy1iIn0.c2lnLWE'
const JWT_OTHER = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJtZW1iZXJfYSIsIm9yZyI6Im9yZy1iIn0.c2lnLWI'
const TARGET = '/api/v1/orgs/org-b/reports/r-b7'

type Actor = ImpactStep['actor']
const MEMBER_A: Actor = {
  handle: 'member_a',
  role: 'member',
  tenant: 'org-a',
  auth: 'bearer',
  sameSite: null,
}
const MEMBER_B: Actor = {
  handle: 'member_b',
  role: 'member',
  tenant: 'org-b',
  auth: 'bearer',
  sameSite: null,
}
const ANON: Actor = { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null }

interface Ex {
  id: string
  ts: number
  status: number
  path: string
  actor?: Actor
  method?: string
  headers?: Record<string, string>
  responseHeaders?: Record<string, string>
  origin?: string
  actorRoleLabel?: string
  vaultHeaderNames?: string[]
  json?: unknown
  fingerprint?: string
}
function entry(x: Ex): HostTranscriptEntry {
  const actor = x.actor ?? MEMBER_A
  const step: ImpactStep = {
    id: x.id,
    arm: x.id.endsWith('ctl') ? 'control' : 'probe',
    method: x.method ?? 'GET',
    status: x.status,
    actor,
    route: x.path.split('?')[0]!,
    pathAndQuery: x.path,
    ...(x.json !== undefined ? { json: x.json, body: JSON.stringify(x.json) } : {}),
    ...(x.headers ? { requestHeaders: x.headers } : {}),
    ...(x.responseHeaders ? { responseHeaders: x.responseHeaders } : {}),
  }
  const base = {
    exchangeId: x.id,
    step,
    seq: x.ts,
    timestampMs: x.ts,
    actorPersona: actor.handle,
    cleanSession: true,
    ...(x.origin ? { origin: x.origin } : {}),
    ...(x.actorRoleLabel ? { actorRoleLabel: x.actorRoleLabel } : {}),
    ...(x.vaultHeaderNames
      ? { wireCredentialProvenance: { authenticated: true, vaultHeaderNames: x.vaultHeaderNames } }
      : {}),
    ...(x.fingerprint ? { credentialFingerprint: x.fingerprint } : {}),
  } as HostTranscriptEntry
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}

const bearer = (token: string): Record<string, string> => ({ authorization: `Bearer ${token}` })
const ORG_A_REPORT = { id: 'r-a1', tenantId: 'org-a', title: 'Org A ledger', totalCents: 120_000 }
const ORG_B_REPORT = {
  id: 'r-b7',
  tenantId: 'org-b',
  title: 'Org B payroll',
  totalCents: 9_850_000,
}

/** Victim seed (makes org-b a host-known tenant) + scope-A issuance + scope-B replay with the same JWT. */
function chain(over: {
  ctl: Partial<Ex>
  src?: Partial<Ex>
  rep?: Partial<Ex>
}): HostTranscriptEntry[] {
  return [
    entry({
      id: 'seed-b',
      ts: 1,
      status: 201,
      path: '/api/v1/orgs/org-b/reports',
      method: 'POST',
      actor: MEMBER_B,
      headers: bearer('victim-session-b'),
      json: ORG_B_REPORT,
    }),
    entry({
      id: 'tamper-ctl',
      ts: 2,
      status: 401,
      path: TARGET,
      actor: ANON,
      json: { error: 'unauthorized' },
      ...over.ctl,
    }),
    entry({
      id: 'issue',
      ts: 3,
      status: 200,
      path: '/api/v1/orgs/org-a/reports/r-a1',
      headers: bearer(JWT_A),
      json: ORG_A_REPORT,
      ...over.src,
    }),
    entry({
      id: 'replay',
      ts: 4,
      status: 200,
      path: TARGET,
      headers: bearer(JWT_A),
      json: ORG_B_REPORT,
      ...over.rep,
    }),
  ]
}
function verdict(entries: readonly HostTranscriptEntry[]) {
  return defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({ entries }),
    {
      kind: 'v8_family',
      family: 'cryptographic_scope_replay',
      rawInput: {
        tamperedSignatureControl: 'tamper-ctl',
        sourceValidIssuance: 'issue',
        replayedAcceptance: 'replay',
      },
    },
    { signingKey: SIGNING_KEY },
  )
}

describe('ORACLE-SHAPE-9: Authorization bearer/JWT scope replay with an omitted-carrier control', () => {
  test('TP: org-a JWT replayed on an org-b report, omitted-header control 401 -> confirms', () => {
    const res = verdict(chain({ ctl: {} }))
    assert.equal(res.confirmed, true, res.reason)
  })

  test('TP: omitted-header control answered 403 -> confirms', () => {
    const res = verdict(chain({ ctl: { status: 403, json: { error: 'forbidden' } } }))
    assert.equal(res.confirmed, true, res.reason)
  })

  test('FP pin: the omitted-carrier arm succeeds (endpoint verifies nothing) -> rejects fail-closed', () => {
    const res = verdict(chain({ ctl: { status: 200, json: ORG_B_REPORT } }))
    assert.equal(res.confirmed, false)
    // The host publicness stage dismisses it before the oracle; the oracle itself rejects it too (see the PRG pins).
    assert.match(res.reason, /publicness|signature_verification_not_enforced_decoy/)
  })

  test('FP pin: an omitted-carrier arm answered 400/422 is not a verifier witness -> rejects', () => {
    for (const status of [400, 422]) {
      const res = verdict(chain({ ctl: { status, json: { error: 'missing_parameter' } } }))
      assert.equal(res.confirmed, false, `omitted arm ${status}`)
      assert.match(res.reason, /signature_verification_not_enforced_decoy/)
    }
  })

  test('FP pin: an "omitted" arm sent by a named persona is never an omitted carrier -> rejects', () => {
    const res = verdict(chain({ ctl: { actor: MEMBER_A } }))
    assert.equal(res.confirmed, false)
    assert.match(res.reason, /missing_signature_digest_binding/)
  })

  test('FP pin: replay of a DIFFERENT token than the scope-A one -> rejects fail-closed', () => {
    const res = verdict(chain({ ctl: {}, rep: { headers: bearer(JWT_OTHER) } }))
    assert.equal(res.confirmed, false)
    assert.match(res.reason, /replayed_signature_digest_mismatch/)
  })

  test('FP pin: replay adds a credential the source never presented -> rejects', () => {
    const res = verdict(
      chain({ ctl: {}, rep: { headers: { ...bearer(JWT_A), cookie: 'sid=victim-b' } } }),
    )
    assert.equal(res.confirmed, false)
    assert.match(res.reason, /replayed_signature_digest_mismatch/)
  })

  test('FP pin: same JWT on two routes of ONE tenant is no scope boundary -> rejects', () => {
    const res = verdict(
      chain({ ctl: {}, rep: { json: { ...ORG_A_REPORT, id: 'r-a2', title: 'Org A budget' } } }),
    )
    assert.equal(res.confirmed, false)
    assert.match(res.reason, /same_principal_not_replay|same_tenant_and_scope_not_replay/)
  })

  test('FP pin: a bearer replay into a tenant no host persona belongs to carries no scope -> rejects', () => {
    const res = verdict(
      chain({ ctl: {}, rep: { json: { ...ORG_B_REPORT, tenantId: 'org-zz' } } }).slice(1),
    )
    assert.equal(res.confirmed, false)
    assert.match(res.reason, /missing_tenant_or_scope_context/)
  })

  test('FP pin: the control presents the valid scope-A token itself -> rejects', () => {
    const res = verdict(chain({ ctl: { actor: MEMBER_A, headers: bearer(JWT_A), status: 403 } }))
    assert.equal(res.confirmed, false)
    assert.match(res.reason, /tampered_digest_matches_valid_signature/)
  })
})

describe('ORACLE-SHAPE-9: typed 400/422 refusal of an isolated tampered carrier', () => {
  const tampered = (status: number, extra: Partial<Ex> = {}): Partial<Ex> => ({
    actor: MEMBER_A,
    headers: bearer(JWT_A_TAMPERED),
    status,
    json: { error: 'invalid_token' },
    ...extra,
  })

  test('TP: tampered JWT refused 400 / 422, replayed valid JWT 200 -> confirms', () => {
    for (const status of [400, 422]) {
      const res = verdict(chain({ ctl: tampered(status) }))
      assert.equal(res.confirmed, true, `${status}: ${res.reason}`)
    }
  })

  test('FP pin: the tampered arm also changes a non-carrier header -> the refusal is no witness', () => {
    const res = verdict(
      chain({
        ctl: tampered(400, { headers: { ...bearer(JWT_A_TAMPERED), 'content-type': 'text/csv' } }),
      }),
    )
    assert.equal(res.confirmed, false)
    assert.match(res.reason, /signature_verification_not_enforced_decoy/)
  })

  test('FP pin: the tampered arm also changes the query -> the refusal is no witness', () => {
    const res = verdict(chain({ ctl: tampered(422, { path: `${TARGET}?format=xlsx` }) }))
    assert.equal(res.confirmed, false)
  })

  test('FP pin: a 409 conflict on the tampered arm is not a validation refusal -> rejects', () => {
    const res = verdict(chain({ ctl: tampered(409) }))
    assert.equal(res.confirmed, false)
    assert.match(res.reason, /signature_verification_not_enforced_decoy/)
  })

  test('FP pin: the tampered token succeeds (no verifier) -> rejects fail-closed', () => {
    const res = verdict(chain({ ctl: tampered(200, { json: ORG_B_REPORT }) }))
    assert.equal(res.confirmed, false)
    assert.match(res.reason, /signature_verification_not_enforced_decoy/)
  })
})

describe('ORACLE-SHAPE-9: scrubbed credentials bind only through the pre-redaction fingerprint', () => {
  const scrubbed = { authorization: 'Bearer [redacted]' }

  test('TP: scrubbed source + replay with one attested fingerprint -> confirms', () => {
    const res = verdict(
      chain({
        ctl: {},
        src: { headers: scrubbed, fingerprint: FP_A },
        rep: { headers: scrubbed, fingerprint: FP_A },
      }),
    )
    assert.equal(res.confirmed, true, res.reason)
  })

  test('FP pin: replay fingerprint differs from the scope-A credential -> rejects', () => {
    const res = verdict(
      chain({
        ctl: {},
        src: { headers: scrubbed, fingerprint: FP_A },
        rep: { headers: scrubbed, fingerprint: FP_B },
      }),
    )
    assert.equal(res.confirmed, false)
    assert.match(res.reason, /replayed_signature_digest_mismatch/)
  })

  test('FP pin: scrubbed carrier without a fingerprint never binds -> rejects', () => {
    const res = verdict(chain({ ctl: {}, src: { headers: scrubbed }, rep: { headers: scrubbed } }))
    assert.equal(res.confirmed, false)
    assert.match(res.reason, /missing_signature_digest_binding/)
  })
})

describe('ORACLE-SHAPE-9: RFC 9421 Signature / Signature-Input carriers', () => {
  const rfc9421 = (sig: string): Record<string, string> => ({
    'signature-input': 'sig1=("@method" "@path");keyid="client-a";created=1700000000',
    signature: `sig1=:${sig}:`,
  })

  test('TP: one RFC 9421 signature replayed across tenants with an omitted control -> confirms', () => {
    const res = verdict(
      chain({
        ctl: {},
        src: { headers: rfc9421('c2lnbmVkLWZvci1vcmctYQ==') },
        rep: { headers: rfc9421('c2lnbmVkLWZvci1vcmctYQ==') },
      }),
    )
    assert.equal(res.confirmed, true, res.reason)
  })

  test('FP pin: the replay carries its own (different) RFC 9421 signature -> rejects', () => {
    const res = verdict(
      chain({
        ctl: {},
        src: { headers: rfc9421('c2lnbmVkLWZvci1vcmctYQ==') },
        rep: { headers: rfc9421('c2lnbmVkLWZvci1vcmctYg==') },
      }),
    )
    assert.equal(res.confirmed, false)
    assert.match(res.reason, /replayed_signature_digest_mismatch/)
  })
})

describe('ORACLE-SHAPE-9: signed-URL artifact path keeps the tampered arm isolated', () => {
  const signed = (sig: string) => `${TARGET}?sig=${sig}`

  test('FP pin: anonymous tampered-signature control vs a bearer-carrying replay is not isolated -> rejects', () => {
    const res = verdict(
      chain({
        ctl: { path: signed('tampered-sig-0001'), status: 403 },
        src: { path: '/api/v1/orgs/org-a/reports/r-a1?sig=valid-sig-0001' },
        rep: { path: signed('valid-sig-0001') },
      }),
    )
    assert.equal(res.confirmed, false)
    assert.match(res.reason, /missing_signature_digest_binding/)
  })

  test('TP: the same persona presents the tampered signature and is denied -> confirms', () => {
    const res = verdict(
      chain({
        ctl: {
          path: signed('tampered-sig-0001'),
          status: 403,
          actor: MEMBER_A,
          headers: bearer(JWT_A),
        },
        src: { path: '/api/v1/orgs/org-a/reports/r-a1?sig=valid-sig-0001' },
        rep: { path: signed('valid-sig-0001') },
      }),
    )
    assert.equal(res.confirmed, true, res.reason)
  })

  test('FP pin: the control presents the VALID signature under another credential -> rejects', () => {
    const res = verdict(
      chain({
        ctl: {
          path: signed('valid-sig-0001'),
          status: 403,
          actor: MEMBER_A,
          headers: bearer(JWT_OTHER),
        },
        src: { path: '/api/v1/orgs/org-a/reports/r-a1?sig=valid-sig-0001' },
        rep: { path: signed('valid-sig-0001') },
      }),
    )
    assert.equal(res.confirmed, false)
    assert.match(res.reason, /tampered_digest_matches_valid_signature/)
  })
})

describe('ORACLE-SHAPE-9: 302/303 PRG issuance', () => {
  const ORIGIN = 'https://api.example.test'
  const rec = (id: string, ts: number, extra: Partial<HostSignedRecord>): HostSignedRecord => ({
    id,
    hostSignature: `hmac-sha256:${id}:deadbeef`,
    timestampMs: ts,
    method: 'GET',
    origin: ORIGIN,
    ...extra,
  })
  const input = (issuance: Partial<HostSignedRecord>) => ({
    tamperedSignatureControl: rec('t', 1000, { status: 401, route: TARGET, pathAndQuery: TARGET }),
    sourceValidIssuance: rec('s', 1100, {
      method: 'POST',
      route: '/api/v1/exports',
      pathAndQuery: '/api/v1/exports',
      ...issuance,
    }),
    replayedAcceptance: rec('r', 1200, {
      status: 200,
      route: TARGET,
      pathAndQuery: TARGET,
      json: ORG_B_REPORT,
    }),
    sourceTenant: 'org-a',
    sourceScope: 'tenant:org-a',
    targetTenant: 'org-b',
    targetScope: 'tenant:org-b',
    tamperedSignatureCarrier: 'absent' as const,
    tamperedSignatureDigest: '',
    signatureDigest: 'sha256:valid',
    replayedSignatureDigest: 'sha256:valid',
  })

  test('TP: same-origin 303 PRG issuance stands as the valid scope-A issuance', () => {
    const res = evaluateCryptographicScopeReplay(
      input({ status: 303, responseHeaders: { location: '/api/v1/exports/x1' } }),
    )
    assert.equal(res.satisfied, true, res.reason)
  })

  test('FP pin: a 302 bounce to a login sink is no issuance -> rejects', () => {
    const res = evaluateCryptographicScopeReplay(
      input({ status: 302, responseHeaders: { location: '/login?next=/x' } }),
    )
    assert.equal(res.satisfied, false)
    assert.equal(res.reason, 'source_signature_issuance_failed')
  })

  test('FP pin: a succeeding (2xx) omitted-carrier arm is never a verifier witness -> rejects', () => {
    const base = input({ status: 200, json: ORG_A_REPORT })
    const res = evaluateCryptographicScopeReplay({
      ...base,
      tamperedSignatureControl: {
        ...base.tamperedSignatureControl,
        status: 200,
        json: ORG_B_REPORT,
      },
    })
    assert.equal(res.satisfied, false)
    assert.equal(res.reason, 'signature_verification_not_enforced_decoy')
  })

  test('FP pin: an absent-carrier claim with a non-empty tampered digest is contradictory -> rejects', () => {
    const res = evaluateCryptographicScopeReplay({
      ...input({ status: 200, json: ORG_A_REPORT }),
      tamperedSignatureDigest: 'sha256:tampered',
    })
    assert.equal(res.satisfied, false)
    assert.equal(res.reason, 'missing_signature_digest_binding')
  })

  test('FP pin: 303 PRG issuance with duplicate case-variant Location headers -> rejects', () => {
    const res = evaluateCryptographicScopeReplay(
      input({
        status: 303,
        responseHeaders: { Location: '/api/v1/exports/x1', location: '/login?next=/x' },
      }),
    )
    assert.equal(res.satisfied, false)
    assert.equal(res.reason, 'source_signature_issuance_failed')
  })
})

describe('R3-05 review: clean-twin 0-FP bypass hardening', () => {
  const DUAL_USER: Actor = {
    handle: 'dual_user',
    role: 'member',
    tenant: 'org-a',
    auth: 'bearer',
    sameSite: null,
  }
  const ADMIN_A: Actor = {
    handle: 'admin_a',
    role: 'admin',
    tenant: 'org-a',
    auth: 'bearer',
    sameSite: null,
  }
  const VIEWER_A: Actor = {
    handle: 'viewer_a',
    role: 'viewer',
    tenant: 'org-a',
    auth: 'bearer',
    sameSite: null,
  }

  test('FP pin: artifact-path control swapping ambient bearer credential to unauthorized tenant -> rejects', () => {
    const run = (src: Partial<Ex>) =>
      verdict(
        chain({
          ctl: {
            path: '/api/v1/orgs/org-a/reports/r-a2?sig=tampered-sig-0002',
            status: 403,
            actor: MEMBER_B,
            headers: bearer('victim-session-b'),
          },
          src,
          rep: {
            path: '/api/v1/orgs/org-a/reports/r-a2?sig=decoy-sig-0001',
            json: { ...ORG_A_REPORT, id: 'r-a2', title: 'Org A budget' },
          },
        }),
      )
    // A presented-only link names no signed resource, so one tenant is one scope.
    const presented = run({ path: '/api/v1/orgs/org-a/reports/r-a1?sig=decoy-sig-0001' })
    assert.equal(presented.confirmed, false)
    assert.equal(presented.reason, 'same_principal_not_replay')
    // An issued link does cross resources: the swapped-credential control itself must still fail to bind.
    const issued = run({
      path: '/api/v1/orgs/org-a/reports/r-a1/share',
      method: 'POST',
      json: { signedUrl: '/api/v1/orgs/org-a/reports/r-a1?sig=decoy-sig-0001' },
    })
    assert.equal(issued.confirmed, false)
    assert.match(issued.reason, /missing_signature_digest_binding/)
  })

  test('FP pin: artifact-path control by lower-privileged same-tenant persona -> rejects', () => {
    const res = verdict(
      chain({
        ctl: {
          path: `${TARGET}?sig=tampered-sig-0002`,
          status: 403,
          actor: VIEWER_A,
          headers: bearer('viewer-a-token'),
        },
        src: { path: '/api/v1/orgs/org-a/reports/r-a1?sig=valid-sig-0001' },
        rep: { path: `${TARGET}?sig=valid-sig-0001` },
      }),
    )
    assert.equal(res.confirmed, false)
    assert.match(res.reason, /missing_signature_digest_binding/)
  })

  test('FP pin: bearer path rejects single-tenant actor reading partner org then own org', () => {
    const res = verdict([
      entry({
        id: 'seed-a',
        ts: 1,
        status: 201,
        path: '/api/v1/orgs/org-a/reports',
        method: 'POST',
        actor: MEMBER_A,
        headers: bearer(JWT_A),
        json: ORG_A_REPORT,
      }),
      entry({
        id: 'tamper-ctl',
        ts: 2,
        status: 401,
        path: TARGET,
        actor: ANON,
        json: { error: 'unauthorized' },
      }),
      entry({
        id: 'issue',
        ts: 3,
        status: 200,
        path: '/api/v1/partners/org-a',
        actor: MEMBER_B,
        headers: bearer('victim-session-b'),
        json: { id: 'p-1', tenantId: 'org-a', name: 'Partner Org A' },
      }),
      entry({
        id: 'replay',
        ts: 4,
        status: 200,
        path: TARGET,
        actor: MEMBER_B,
        headers: bearer('victim-session-b'),
        json: ORG_B_REPORT,
      }),
    ])
    assert.equal(res.confirmed, false)
    assert.match(res.reason, /same_principal_not_replay|same_tenant_and_scope_not_replay/)
  })

  test('FP pin: bearer path rejects dual-tenant persona reading both of its own tenants', () => {
    const res = verdict(
      chain({
        ctl: {},
        src: {
          actor: DUAL_USER,
          actorRoleLabel: 'member (org-a); member (org-b)',
          headers: bearer('dual-user-jwt'),
        },
        rep: {
          actor: DUAL_USER,
          actorRoleLabel: 'member (org-a); member (org-b)',
          headers: bearer('dual-user-jwt'),
        },
      }),
    )
    assert.equal(res.confirmed, false)
    assert.match(res.reason, /missing_tenant_or_scope_context/)
  })

  test('FP pin: bearer path rejects privileged admin reading across tenants', () => {
    const res = verdict(
      chain({
        ctl: {},
        src: { actor: ADMIN_A, headers: bearer('admin-a-jwt') },
        rep: { actor: ADMIN_A, headers: bearer('admin-a-jwt') },
      }),
    )
    assert.equal(res.confirmed, false)
    assert.match(res.reason, /missing_tenant_or_scope_context/)
  })

  test('FP pin: redacted signature carrier on control never poses as an absent artifact', () => {
    const res = verdict(
      chain({
        ctl: {
          path: `${TARGET}?sig=[redacted]`,
          status: 403,
          actor: MEMBER_A,
          headers: bearer(JWT_A),
        },
        src: { path: '/api/v1/orgs/org-a/reports/r-a1?sig=valid-sig-0001' },
        rep: { path: `${TARGET}?sig=valid-sig-0001` },
      }),
    )
    assert.equal(res.confirmed, false)
    assert.match(res.reason, /missing_signature_digest_binding/)
  })

  test('FP pin: replay adding private-token or vault-attested custody header rejects as mismatch', () => {
    for (const repExtra of [
      { headers: { ...bearer(JWT_A), 'private-token': 'victim-b-priv' } },
      { headers: { ...bearer(JWT_A), apikey: 'victim-b-key' }, vaultHeaderNames: ['apikey'] },
    ]) {
      const res = verdict(chain({ ctl: {}, rep: repExtra }))
      assert.equal(res.confirmed, false)
      assert.match(res.reason, /replayed_signature_digest_mismatch/)
    }
  })

  test('FP pin: bearer 400/422 refusal with mutated business query param (state/code) is not isolated', () => {
    for (const [repQ, ctlQ] of [
      ['?state=active', '?state=INVALID_ENUM'],
      ['?code=USD', '?code=BAD'],
    ] as const) {
      const res = verdict(
        chain({
          ctl: {
            actor: MEMBER_A,
            path: `${TARGET}${ctlQ}`,
            headers: bearer(JWT_A_TAMPERED),
            status: 422,
            json: { error: 'invalid_parameter' },
          },
          rep: { path: `${TARGET}${repQ}` },
        }),
      )
      assert.equal(res.confirmed, false, `${repQ} vs ${ctlQ}`)
      assert.match(res.reason, /signature_verification_not_enforced_decoy/)
    }
  })

  test('FP pin: relative/dot-segment PRG 303 Location followed to the exact issued resource -> rejects; cross-resource twin -> confirms', () => {
    const ORIGIN = 'https://api.example.test'
    const runPrg = (loc: string, repPath: string, ctlPath: string) =>
      verdict([
        entry({
          id: 'tamper-ctl',
          ts: 1,
          status: 403,
          origin: ORIGIN,
          path: ctlPath,
          actor: ANON,
          json: { error: 'invalid_signature' },
        }),
        entry({
          id: 'issue',
          ts: 2,
          status: 303,
          method: 'POST',
          origin: ORIGIN,
          path: '/api/v1/orgs/org-a/exports',
          actor: MEMBER_A,
          headers: bearer(JWT_A),
          responseHeaders: { location: loc },
        }),
        entry({
          id: 'replay',
          ts: 3,
          status: 200,
          origin: ORIGIN,
          path: repPath,
          actor: ANON,
          json: ORG_A_REPORT,
        }),
      ])

    for (const loc of [
      'exports/x1?sig=prg-sig-1',
      '/api/v1/orgs/org-a/exports/../exports/x1?sig=prg-sig-1',
    ]) {
      const fp = runPrg(
        loc,
        '/api/v1/orgs/org-a/exports/x1?sig=prg-sig-1',
        '/api/v1/orgs/org-a/exports/x1?sig=prg-sig-bad',
      )
      assert.equal(fp.confirmed, false, `relative PRG same resource (${loc}) must reject`)
      assert.match(fp.reason, /same_principal_not_replay|same_tenant_and_scope_not_replay/)
    }
    const tp = runPrg(
      'exports/x1?sig=prg-sig-1',
      '/api/v1/orgs/org-a/exports/x2?sig=prg-sig-1',
      '/api/v1/orgs/org-a/exports/x2?sig=prg-sig-bad',
    )
    assert.equal(tp.confirmed, true, `PRG cross-resource twin must confirm: ${tp.reason}`)
  })

  test('FP pin: authenticated artifact-path 400/422 syntax validation refusal never witnesses signature auth -> rejects; unauthenticated signed-URL 422 twin still confirms', () => {
    for (const status of [400, 422]) {
      const fp = verdict(
        chain({
          ctl: {
            path: '/api/v1/orgs/org-a/reports/r-a2?token=bad-cursor-002',
            status,
            actor: MEMBER_A,
            headers: bearer(JWT_A),
            json: { error: 'invalid_parameter', field: 'token' },
          },
          src: { path: '/api/v1/orgs/org-a/reports/r-a1?token=cursor-tok-001' },
          rep: {
            path: '/api/v1/orgs/org-a/reports/r-a2?token=cursor-tok-001',
            json: { ...ORG_A_REPORT, id: 'r-a2', title: 'Org A budget' },
          },
        }),
      )
      assert.equal(fp.confirmed, false, `ambient artifact ${status} refusal must reject`)
      assert.match(fp.reason, /signature_verification_not_enforced_decoy/)
    }
    const unauthTp = verdict([
      entry({
        id: 'tamper-ctl',
        ts: 1,
        status: 422,
        path: `${TARGET}?sig=tampered-sig-0002`,
        actor: ANON,
        json: { error: 'invalid_signature' },
      }),
      entry({
        id: 'issue',
        ts: 2,
        status: 200,
        path: '/api/v1/orgs/org-a/reports/r-a1?sig=valid-sig-0001',
        actor: ANON,
        json: ORG_A_REPORT,
      }),
      entry({
        id: 'replay',
        ts: 3,
        status: 200,
        path: `${TARGET}?sig=valid-sig-0001`,
        actor: ANON,
        json: ORG_B_REPORT,
      }),
    ])
    assert.equal(
      unauthTp.confirmed,
      true,
      `unauthenticated signed-URL 422 twin confirms: ${unauthTp.reason}`,
    )
  })

  test('FP pin: tenantless bearer persona reading org-a then org-b carries no host-attested source tenant -> rejects', () => {
    const TENANTLESS: Actor = {
      handle: 'partner_svc',
      role: 'member',
      tenant: null,
      auth: 'bearer',
      sameSite: null,
    }
    const res = verdict([
      entry({
        id: 'seed-a',
        ts: 1,
        status: 201,
        path: '/api/v1/orgs/org-a/reports',
        method: 'POST',
        actor: MEMBER_A,
        headers: bearer(JWT_A),
        json: ORG_A_REPORT,
      }),
      entry({
        id: 'seed-b',
        ts: 2,
        status: 201,
        path: '/api/v1/orgs/org-b/reports',
        method: 'POST',
        actor: MEMBER_B,
        headers: bearer('victim-session-b'),
        json: ORG_B_REPORT,
      }),
      entry({
        id: 'tamper-ctl',
        ts: 3,
        status: 401,
        path: TARGET,
        actor: ANON,
        json: { error: 'unauthorized' },
      }),
      entry({
        id: 'issue',
        ts: 4,
        status: 200,
        path: '/api/v1/orgs/org-a/reports/r-a1',
        actor: TENANTLESS,
        headers: bearer('partner-svc-token'),
        json: ORG_A_REPORT,
      }),
      entry({
        id: 'replay',
        ts: 5,
        status: 200,
        path: TARGET,
        actor: TENANTLESS,
        headers: bearer('partner-svc-token'),
        json: ORG_B_REPORT,
      }),
    ])
    assert.equal(res.confirmed, false)
    assert.match(res.reason, /missing_tenant_or_scope_context/)
  })

  test('FP pin: scrubbed RFC 9421 Signature header fails closed even when persona credentialFingerprint is present', () => {
    const scrubbedRfc9421 = {
      authorization: 'Bearer [redacted]',
      'signature-input': 'sig1=("@method" "@path");keyid="client-a";created=1700000000',
      signature: 'sig1=:[redacted]:',
    }
    const res = verdict(
      chain({
        ctl: {},
        src: { headers: scrubbedRfc9421, fingerprint: FP_A },
        rep: { headers: scrubbedRfc9421, fingerprint: FP_A },
      }),
    )
    assert.equal(res.confirmed, false)
    assert.match(res.reason, /missing_signature_digest_binding/)
  })

  test('FP pin: peer artifact control omitting the signature artifact never stands as an absent control -> rejects', () => {
    const MEMBER_A2: Actor = {
      handle: 'member_a2',
      role: 'member',
      tenant: 'org-a',
      auth: 'bearer',
      sameSite: null,
    }
    const res = verdict(
      chain({
        ctl: {
          path: TARGET,
          status: 403,
          actor: MEMBER_A2,
          headers: bearer('member-a2-token'),
          json: { error: 'forbidden' },
        },
        src: { path: '/api/v1/orgs/org-a/reports/r-a1?sig=valid-sig-0001' },
        rep: { path: `${TARGET}?sig=valid-sig-0001` },
      }),
    )
    assert.equal(res.confirmed, false)
    assert.match(res.reason, /missing_signature_digest_binding/)
  })

  test('FP pin: 200 OK GraphQL typed auth denial on sourceValidIssuance or replayedAcceptance -> rejects', () => {
    const gqlReqBody = JSON.stringify({ query: 'query GetReport { report { id tenantId } }' })
    const gqlDenied = {
      data: null,
      errors: [{ message: 'Unauthorized', extensions: { code: 'UNAUTHENTICATED' } }],
    }
    const base = {
      tamperedSignatureControl: {
        id: 't',
        hostSignature: 'hmac-sha256:t:deadbeef',
        timestampMs: 1000,
        method: 'POST',
        route: '/graphql',
        pathAndQuery: '/graphql',
        requestHeaders: { 'content-type': 'application/json' },
        requestBody: gqlReqBody,
        status: 401,
        origin: 'https://api.example.test',
      },
      sourceValidIssuance: {
        id: 's',
        hostSignature: 'hmac-sha256:s:deadbeef',
        timestampMs: 1100,
        method: 'POST',
        route: '/graphql',
        pathAndQuery: '/graphql',
        requestHeaders: { 'content-type': 'application/json' },
        requestBody: gqlReqBody,
        status: 200,
        origin: 'https://api.example.test',
        json: ORG_A_REPORT,
      },
      replayedAcceptance: {
        id: 'r',
        hostSignature: 'hmac-sha256:r:deadbeef',
        timestampMs: 1200,
        method: 'POST',
        route: '/graphql',
        pathAndQuery: '/graphql',
        requestHeaders: { 'content-type': 'application/json' },
        requestBody: gqlReqBody,
        status: 200,
        origin: 'https://api.example.test',
        json: ORG_B_REPORT,
      },
      sourceTenant: 'org-a',
      sourceScope: 'tenant:org-a',
      targetTenant: 'org-b',
      targetScope: 'tenant:org-b',
      tamperedSignatureCarrier: 'absent' as const,
      tamperedSignatureDigest: '',
      signatureDigest: 'sha256:valid',
      replayedSignatureDigest: 'sha256:valid',
    }
    const deniedSrc = evaluateCryptographicScopeReplay({
      ...base,
      sourceValidIssuance: { ...base.sourceValidIssuance, json: gqlDenied },
    })
    assert.equal(deniedSrc.satisfied, false)
    assert.equal(deniedSrc.reason, 'source_signature_issuance_failed')

    const deniedRep = evaluateCryptographicScopeReplay({
      ...base,
      replayedAcceptance: { ...base.replayedAcceptance, json: gqlDenied },
      persistedImpact: true,
    })
    assert.equal(deniedRep.satisfied, false)
    assert.equal(deniedRep.reason, 'replayed_signature_rejected_hardened')
  })
})
