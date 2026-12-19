// @kernel
/**
 * QA-A0D3863D2-WIRE-CONTROL-PRINCIPAL: the wire differential's unauthenticated-baseline veto reads the
 * same unauthenticated-control fold as the access differential (`unauthenticatedControl`), so a typed structured
 * denial served to another (or no) principal never witnesses the reference principal's variant; a login redirect is an
 * untyped refusal (canonical `isLoginBounce`) and never credits a denied control at all, on any principal.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  evaluateWireFramingAndCacheDifferential,
  type HostSignedRecord,
} from '../src/server/v8-oracle-families.ts'

const T0 = 1_760_000_000_000
const PATH = '/api/v1/records/rec-1'
const REC_JSON = { id: 'rec-1', tenantId: 'tenant-b', note: 'quarterly payroll export' }

const rec = (id: string, overrides: Partial<HostSignedRecord>): HostSignedRecord => ({
  id,
  hostSignature: `sig-${id}-0123456789`,
  timestampMs: T0,
  method: 'GET',
  route: PATH,
  pathAndQuery: PATH,
  surface: 'http',
  actorId: 'member_b',
  ...overrides,
})

const variant = rec('wire-var', {
  status: 200,
  timestampMs: T0 + 200,
  json: REC_JSON,
  body: JSON.stringify(REC_JSON),
  artifactDigest: 'sha256:variant',
})

const run = (control: Partial<HostSignedRecord>) =>
  evaluateWireFramingAndCacheDifferential({
    property: 'header_normalization',
    controlWireValue: 'x-forwarded-for: a',
    variantWireValue: 'x-forwarded-for : a',
    control: rec('wire-ctl', control),
    variant,
    principalActorId: 'member_b',
  })

const LOGIN_REDIRECT = { status: 302, responseHeaders: { location: '/login' } }
const GQL_DENIED_JSON = {
  data: null,
  errors: [{ message: 'denied', extensions: { code: 'UNAUTHENTICATED' } }],
}
const GQL_REQUEST = {
  surface: 'graphql',
  method: 'POST',
  route: '/graphql',
  pathAndQuery: '/graphql',
  requestHeaders: { 'content-type': 'application/json' },
  requestBody: JSON.stringify({ query: 'query Rec { record(id: "rec-1") { id note } }' }),
} as const
const GQL_TYPED_DENIAL = {
  ...GQL_REQUEST,
  status: 200,
  json: GQL_DENIED_JSON,
  body: JSON.stringify(GQL_DENIED_JSON),
} as const

describe('wire differential: denied control must be served to the reference principal', () => {
  test('clean twin: a wire 403 control under the same principal still confirms', () => {
    const res = run({ status: 403 })
    assert.equal(res.satisfied, true, res.reason)
  })

  test('FP pin: a same-principal login-redirect control is untyped, never a denied control', () => {
    const res = run(LOGIN_REDIRECT)
    assert.equal(res.satisfied, false)
    assert.equal(res.reason, 'control_not_denied')
  })

  test('FP pin: a raw 401 control under another principal is vetoed', () => {
    assert.equal(
      run({ status: 401, actorId: 'anonymous' }).reason,
      'unauthenticated_baseline_control',
    )
  })

  test('FP pin: a login-redirect control under another principal is vetoed', () => {
    const res = run({ ...LOGIN_REDIRECT, actorId: 'anonymous' })
    assert.equal(res.satisfied, false)
    assert.equal(res.reason, 'control_not_denied')
  })

  test('FP pin: a login-redirect control with no recorded principal is vetoed', () => {
    const res = run({ ...LOGIN_REDIRECT, actorId: undefined })
    assert.equal(res.satisfied, false)
    assert.equal(res.reason, 'control_not_denied')
  })

  test('FP pin: a typed structured denial under another principal is vetoed', () => {
    const gqlRun = (actorId: string) =>
      evaluateWireFramingAndCacheDifferential({
        property: 'header_normalization',
        controlWireValue: 'x-forwarded-for: a',
        variantWireValue: 'x-forwarded-for : a',
        control: rec('wire-ctl', { ...GQL_TYPED_DENIAL, actorId }),
        variant: { ...variant, ...GQL_REQUEST, json: { data: { record: REC_JSON } } },
        principalActorId: 'member_b',
      })
    const twin = gqlRun('member_b')
    assert.equal(twin.satisfied, true, twin.reason)
    const res = gqlRun('anonymous')
    assert.equal(res.satisfied, false)
    assert.equal(res.reason, 'unauthenticated_baseline_control')
  })
})
