/**
 * @kernel BH37 control-not-bound-to-operation: a cryptographic scope replay on a single-endpoint transport
 * (`POST /graphql`) binds the tampered-signature control to the replay's decoded operation, even when the
 * control is a plain HTTP 401/403 (not only a typed GraphQL denial).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  evaluateCryptographicScopeReplay,
  evaluateWireFramingAndCacheDifferential,
  type CryptographicScopeReplayInput,
  type HostSignedRecord,
} from '../src/server/v8-oracle-families.ts'

const T0 = 1_760_000_000_000
const GQL_HEADERS = { 'content-type': 'application/json' }

const gqlBody = (query: string): string => JSON.stringify({ query })

function rec(overrides: Partial<HostSignedRecord> & { id: string }): HostSignedRecord {
  return {
    hostSignature: `hmac-sha256:${overrides.id}:deadbeefcafebabe`,
    timestampMs: T0,
    status: 200,
    method: 'POST',
    route: '/graphql',
    pathAndQuery: '/graphql',
    surface: 'graphql',
    requestHeaders: GQL_HEADERS,
    ...overrides,
  }
}

const EXPORT_OP =
  'query { exportDownload(reportId: "rpt_9a71") { id tenantId title totalCents rows } }'
const AUDIT_OP = 'query { adminAudit { id action } }'

const input = (controlQuery: string): CryptographicScopeReplayInput => ({
  tamperedSignatureControl: rec({
    id: 'sig-tampered',
    status: 403,
    requestBody: gqlBody(controlQuery),
    artifactDigest: 'sha256:tampered-sig',
  }),
  sourceValidIssuance: rec({
    id: 'sig-source',
    route: '/api/signatures/issue',
    pathAndQuery: '/api/signatures/issue',
    surface: 'http',
    timestampMs: T0 + 100,
    requestBody: '{}',
    artifactDigest: 'sha256:valid-sig-beta',
  }),
  replayedAcceptance: rec({
    id: 'sig-replay',
    timestampMs: T0 + 200,
    requestBody: gqlBody(EXPORT_OP),
    artifactDigest: 'sha256:valid-sig-beta',
    json: {
      data: {
        exportDownload: {
          id: 'rpt_9a71',
          tenantId: 'org_alpha',
          title: 'Q3 settlement ledger',
          totalCents: 4_410_000,
          rows: ['inv_5521 settled 120000', 'inv_5522 settled 98000'],
        },
      },
    },
  }),
  sourceTenant: 'org_beta',
  sourceScope: 'sandbox:export',
  targetTenant: 'org_alpha',
  targetScope: 'prod:export',
  tamperedSignatureDigest: 'sha256:tampered-sig',
  signatureDigest: 'sha256:valid-sig-beta',
  replayedSignatureDigest: 'sha256:valid-sig-beta',
})

describe('cryptographic_scope_replay binds the HTTP-denied control to the decoded GraphQL operation', () => {
  test('clean twin: a 403 control on the SAME operation still confirms', () => {
    const res = evaluateCryptographicScopeReplay(input(EXPORT_OP))
    assert.equal(res.satisfied, true, res.reason)
  })

  test('FP pin: a 403 control on a DIFFERENT operation at the same /graphql path never witnesses the replay', () => {
    const res = evaluateCryptographicScopeReplay(input(AUDIT_OP))
    assert.equal(res.satisfied, false)
  })
})

describe('R3-05 review: opMismatch keeps the typed-denial REST operation binding', () => {
  const REC_JSON = { id: 'rec-1', tenantId: 'tenant-b', note: 'quarterly payroll export' }
  const run = (pathAndQuery: string) =>
    evaluateWireFramingAndCacheDifferential({
      property: 'header_normalization',
      controlWireValue: 'x-forwarded-for: a',
      variantWireValue: 'x-forwarded-for : a',
      // A REST 302 login redirect is a typed (non-401/403) denial; the record carries no `route`.
      control: rec({
        id: 'wire-ctl',
        method: 'GET',
        route: undefined,
        surface: 'http',
        pathAndQuery,
        status: 302,
        responseHeaders: { location: '/login' },
      }),
      variant: rec({
        id: 'wire-var',
        method: 'GET',
        route: '/api/v1/admin/records/:id',
        surface: 'http',
        pathAndQuery: '/api/v1/admin/records/rec-1',
        timestampMs: T0 + 200,
        json: REC_JSON,
        body: JSON.stringify(REC_JSON),
        artifactDigest: 'sha256:variant',
      }),
    })

  test('clean twin: a typed-denial control on the same REST operation still confirms', () => {
    const res = run('/api/v1/admin/records/rec-1')
    assert.equal(res.satisfied, true, res.reason)
  })

  test('FP pin: a typed-denial control on an unrelated REST path never witnesses the variant', () => {
    const res = run('/public/landing')
    assert.equal(res.satisfied, false)
    assert.equal(res.reason, 'control_and_variant_route_mismatch')
  })
})
