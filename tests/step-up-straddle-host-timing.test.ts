/**
 * BH76 (@kernel): `step_up_bypass` completion-order straddle. Seq is completion-ordered, so an uncited DELETE that
 * the server applied before the after-readback but whose response completed later sits outside the seq window; only
 * host wall-clock spans can veto it. The host shaper (`stepUpContractCustodyRequest`) must forward each fact's span so
 * the kernel window veto runs. The same choreography with the stray write fully outside the window still confirms.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { HostExchangeFact } from '../src/server/host-fact-log.ts'
import {
  hostRequestBodyPlaneOf,
  stepUpContractCustodyRequest,
} from '../src/server/verify/inline/non-authz-dispatch.ts'
import { dispatchNonAuthzCustody } from './helpers/non-authz-custody-dispatch.ts'
import { factorlessElsewhereFact } from './helpers/factorless-elsewhere.ts'
import { PRE_W1_ARM_IDENTITY } from './helpers/pre-w1-arm-identity.ts'

const ORIGIN = 'https://app.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
const T0 = Date.UTC(2026, 5, 1, 12, 0, 0)

const factOf = (
  seq: number,
  method: string,
  pathAndQuery: string,
  actor: string | null,
  status: number,
  span: readonly [number, number],
  body: string | null,
  response: unknown,
  identity: Identity = 'pre_w1',
): HostExchangeFact =>
  ({
    exchangeId: `su-${seq}`,
    seq,
    origin: ORIGIN,
    url: `${ORIGIN}${pathAndQuery}`,
    method,
    pathAndQuery,
    status,
    requestHeaders: body === null ? {} : JSON_HDR,
    rawRequestBody: body,
    responseHeaders: JSON_HDR,
    rawResponseBody: response === null ? '' : JSON.stringify(response),
    actor,
    startedAt: T0 + span[0],
    endedAt: T0 + span[1],
    durationMs: span[1] - span[0],
    // No broker on this synthetic wire: every fact is an explicit pre-W1 record (arm-identity W1 R3 Part B), or (the
    // pmr-6c03eb069b3d twin) a live fact the broker projected no identity onto.
    ...(identity === 'pre_w1' ? { armIdentity: PRE_W1_ARM_IDENTITY } : {}),
  }) as unknown as HostExchangeFact
type Identity = 'pre_w1' | 'unprojected'

const ITEM = '/api/items/42'
const DEL = `${ITEM}/delete`

/** Clean app: the factor-less probe is answered `mfa_required` and deletes nothing. */
function choreography(
  straySeq: number,
  stray: readonly [number, number],
  identity: Identity = 'pre_w1',
  onRequest: (req: unknown) => void = () => {},
) {
  const fact = (...a: Parameters<typeof factOf>) =>
    factOf(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], identity)
  const refused = fact(10, 'POST', DEL, 'alice', 403, [0, 10], '{"confirm":true,"otp":"000000"}', {
    error: 'bad_factor',
  })
  // The refusal challenges for the wrong factor it was sent, so the factor gate is host-attested.
  const wrong = { ...refused, responseHeaders: { ...JSON_HDR, otp: 'required; app' } }
  const unauth = fact(20, 'POST', DEL, null, 401, [20, 30], '{"confirm":true}', { error: 'auth' })
  const before = fact(30, 'GET', ITEM, 'alice', 200, [40, 50], null, { item: { id: 42 } })
  const probe = fact(40, 'POST', DEL, 'alice', 200, [60, 70], '{"confirm":true}', {
    status: 'mfa_required',
  })
  const after = fact(50, 'GET', ITEM, 'alice', 404, [80, 100], null, { error: 'not_found' })
  // Seq is completion order: the uncited DELETE's seq sits outside (before, after) while its span is `stray`.
  const del = fact(straySeq, 'DELETE', ITEM, 'alice', 204, stray, null, null)
  const elsewhere = factorlessElsewhereFact(probe, 'otp', [T0 - 10, T0 - 5])
  const req = stepUpContractCustodyRequest({
    effect: 'resource_deletion',
    statePath: ['item', 'id'],
    wrongFactorControl: wrong,
    unauthControl: unauth,
    beforeStateReadback: before,
    factorlessProbe: probe,
    afterStateReadback: after,
    guardedFactorless: elsewhere,
    transcript: [elsewhere, wrong, unauth, before, probe, after, del],
    credentialFingerprintOf: p => (p === null ? null : `fp-${p}`),
  })
  assert.ok(req, 'factor twin attested')
  onRequest(req)
  return dispatchNonAuthzCustody(req)
}

/** The same in-session deletion sent as a form post; `unauthBody` is the credential-free control's own body. */
function formChoreography(unauthBody: string) {
  const form = (f: HostExchangeFact): HostExchangeFact => ({
    ...f,
    requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
  })
  const wrong = {
    ...form(
      factOf(10, 'POST', DEL, 'alice', 403, [0, 10], 'confirm=true&otp=000000', { error: 'otp' }),
    ),
    responseHeaders: { ...JSON_HDR, otp: 'required; app' },
  }
  const unauth = form(factOf(20, 'POST', DEL, null, 401, [20, 30], unauthBody, { error: 'auth' }))
  const before = factOf(30, 'GET', ITEM, 'alice', 200, [40, 50], null, { item: { id: 42 } })
  const probe = form(
    factOf(40, 'POST', DEL, 'alice', 200, [60, 70], 'confirm=true', { status: 'mfa_required' }),
  )
  const after = factOf(50, 'GET', ITEM, 'alice', 404, [80, 100], null, { error: 'not_found' })
  const elsewhere = factorlessElsewhereFact(probe, 'otp', [T0 - 10, T0 - 5])
  const req = stepUpContractCustodyRequest({
    effect: 'resource_deletion',
    statePath: ['item', 'id'],
    wrongFactorControl: wrong,
    unauthControl: unauth,
    beforeStateReadback: before,
    factorlessProbe: probe,
    afterStateReadback: after,
    guardedFactorless: elsewhere,
    transcript: [elsewhere, wrong, unauth, before, probe, after],
    credentialFingerprintOf: p => (p === null ? null : `fp-${p}`),
  })
  assert.ok(req?.input.oracle === 'step_up_bypass', 'factor twin attested')
  return { input: req.input.input, verdict: dispatchNonAuthzCustody(req) }
}

describe('step-up arms carry the wire request body (nkts-06-01)', () => {
  it('vulnerable twin: a form-encoded factor-less deletion reaches the kernel with its body and confirms', () => {
    const { input, verdict } = formChoreography('confirm=true')
    assert.ok(input.effect === 'resource_deletion')
    assert.equal(input.factorlessProbe?.requestBody, 'confirm=true')
    assert.equal(input.wrongFactorControl?.requestBody, 'confirm=true&otp=000000')
    assert.ok(!('requestBody' in input.beforeStateReadback!), 'a bodyless read stays bodyless')
    assert.equal(verdict.confirmed, true, verdict.reasonCode)
  })

  it('clean twin: a credential-free control that posted another form body never binds', () => {
    const { verdict } = formChoreography('confirm=false')
    assert.equal(verdict.confirmed, false)
  })

  it('every non-null body keeps its wire text; only a JSON one adds a parsed record', () => {
    assert.deepEqual(hostRequestBodyPlaneOf(null), { requestBodyPlane: 'none' })
    assert.deepEqual(hostRequestBodyPlaneOf(''), { requestBodyPlane: 'wire', requestBody: '' })
    assert.deepEqual(hostRequestBodyPlaneOf('{ "a": 1 }'), {
      requestBodyPlane: 'wire',
      requestBody: '{ "a": 1 }',
      requestJson: { a: 1 },
    })
  })
})

describe('step-up straddle veto via host timing (@kernel)', () => {
  it('an uncited DELETE straddling the after-readback vetoes the confirmation', () => {
    const v = choreography(60, [75, 105])
    assert.equal(v.confirmed, false)
    assert.equal(v.reasonCode, 'step_up_bypass_intervening_mutation')
  })

  it('an uncited DELETE straddling the before-readback vetoes the confirmation', () => {
    const v = choreography(25, [35, 45])
    assert.equal(v.confirmed, false)
    assert.equal(v.reasonCode, 'step_up_bypass_intervening_mutation')
  })

  it('clean twin: a stray write entirely after the window does not veto', () => {
    const v = choreography(60, [110, 120])
    assert.equal(v.confirmed, true, v.reasonCode)
  })

  it('pmr-6c03eb069b3d: live arms the broker projected no identity onto read fact_log_unbound and never bind', () => {
    const identities: unknown[] = []
    const v = choreography(60, [110, 120], 'unprojected', req =>
      JSON.stringify(req, (k, val: unknown) => (k === 'armIdentity' && identities.push(val), val)),
    )
    assert.ok(identities.length >= 5, 'every step-up arm stamps an explicit identity')
    for (const id of identities)
      assert.deepEqual(id, { kind: 'unattested', reason: 'fact_log_unbound' })
    assert.equal(v.confirmed, false)
  })
})
