// @kernel @fixes R3-05
/**
 * QA-05ED S6a: `HostFactLog.toImpactStep` projects `step.json` as the sealed reading of the response, never a last-wins
 * `JSON.parse` fold, and `stepServesSubstantiveData` (oracle-invariants-8) lets a body with no single reading dominate
 * any folded `json`:
 *  1. A repeated response key (literal, escape-colliding, nested) or a cut / declared-length-mismatched body leaves
 *     `json` absent; the raw wire `body` rides verbatim.
 *  2. A probe served such a body never confirms the vertical read differential, whether `json` is absent (host
 *     projection) or a producer folded it last-wins beside the raw body.
 *  3. An anonymous control served a repeated-key body whose last reading is empty still vetoes as publicly readable.
 *  4. Clean single-key JSON projects exactly the `JSON.parse` reading and confirms exactly as before.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  assessAuthorizationImpact,
  type ActorIdentity,
  type ImpactInput,
  type ImpactStep,
  type RoleName,
} from '../src/server/oracle-invariants.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const ORIGIN = 'http://app.local'
const ROUTE = '/api/teams/search'
const JSON_CT = { 'content-type': 'application/json' }

function hostStep(
  body: string,
  responseHeaders: Record<string, string> = JSON_CT,
  method = 'GET',
  status = 200,
): ImpactStep {
  const log = new HostFactLog()
  log.recordExchange({
    exchangeId: 'ex-1',
    method,
    origin: ORIGIN,
    pathAndQuery: ROUTE,
    status,
    responseHeaders,
    rawResponseBody: body,
  })
  const step = log.toImpactStep('ex-1')
  assert.ok(step)
  return step
}

const CLEAN_BODY = '{"items":[{"id":"it_1","name":"Platform","tenantId":"tenant-a"}]}'
const DUPLICATE_BODIES = [
  '{"items":[{"id":"it_1","name":"Platform","tenantId":"tenant-a"}],"items":[]}',
  '{"items":[],"\\u0069tems":[{"id":"it_1","name":"Platform","tenantId":"tenant-a"}]}',
  '{"items":[{"id":"it_1","name":"Platform","name":"Shadow","tenantId":"tenant-a"}]}',
  ' {"items":[{"id":"it_1","name":"Platform","tenantId":"tenant-a"}] , "items" : []}\n',
]

describe('toImpactStep: response json is the sealed reading', () => {
  test('a repeated response key leaves json absent and keeps the raw body verbatim', () => {
    for (const body of DUPLICATE_BODIES) {
      const step = hostStep(body)
      assert.equal(step.json, undefined, body)
      assert.equal(step.body, body, body)
    }
  })

  test('a broker-cut or declared-length-mismatched body leaves json absent even when its bytes parse', () => {
    const cut = hostStep(CLEAN_BODY, { ...JSON_CT, 'x-kovo-truncated': '1' })
    assert.equal(cut.json, undefined)
    assert.equal(cut.body, CLEAN_BODY)
    const short = hostStep(CLEAN_BODY, {
      ...JSON_CT,
      'content-length': String(CLEAN_BODY.length + 7),
    })
    assert.equal(short.json, undefined)
    const log = new HostFactLog()
    log.recordBrokerExchange(
      'bx-1',
      { origin: ORIGIN, method: 'GET', pathAndQuery: ROUTE },
      {
        method: 'GET',
        origin: ORIGIN,
        pathAndQuery: ROUTE,
        personaHandle: null,
        status: 200,
        reqHeaders: {},
        respHeaders: JSON_CT,
        body: CLEAN_BODY,
        durationMs: 3,
        bodyTruncated: true,
      },
    )
    assert.equal(log.toImpactStep('bx-1')?.json, undefined)
  })

  test('clean single-key JSON projects exactly the JSON.parse reading', () => {
    for (const body of [
      CLEAN_BODY,
      '[1,2,3]',
      '"text"',
      '{"__proto__":{"a":1},"b":2}',
      ' {"a":1}\n',
    ]) {
      const step = hostStep(body, { ...JSON_CT, 'content-length': String(Buffer.byteLength(body)) })
      assert.deepEqual(step.json, JSON.parse(body), body)
      assert.equal(step.body, body)
    }
    assert.equal(hostStep('not json').json, undefined)
    assert.equal(hostStep('   ').json, undefined)
  })
})

const actor = (
  handle: string | null,
  role: RoleName | null,
  tenant: string | null,
): ActorIdentity => ({
  handle,
  role,
  tenant,
  auth: handle ? 'bearer' : 'unknown',
  sameSite: null,
})
const member = actor('member_a', 'member', 'tenant-a')
const viewer = actor('viewer_a', 'viewer', 'tenant-a')
const anon = actor(null, null, null)

const control = (id: string, who: ActorIdentity, status: number, json: unknown): ImpactStep => ({
  id,
  arm: 'control',
  method: 'GET',
  route: ROUTE,
  pathAndQuery: ROUTE,
  status,
  actor: who,
  json,
})

/** The probe served `body`, its `json` either as the host projects it or as a last-wins producer would fold it. */
function probe(body: string, shape: 'host' | 'folded'): ImpactStep {
  const projected = hostStep(body)
  const json: unknown = shape === 'host' ? projected.json : JSON.parse(body)
  return {
    id: 'prb',
    arm: 'probe',
    method: 'GET',
    route: ROUTE,
    pathAndQuery: ROUTE,
    status: 200,
    actor: viewer,
    ...(json !== undefined ? { json } : {}),
    body: projected.body!,
  }
}

const bfla = (steps: ImpactStep[]) =>
  assessAuthorizationImpact({
    impactClass: 'bfla',
    steps,
    verifiedRolePremise: {
      hostVerified: hostVerifiedPremiseForTest(),
      method: 'GET',
      route: ROUTE,
    },
  } satisfies ImpactInput)

describe('stepServesSubstantiveData fails closed on a body with no single reading', () => {
  test('clean twin: a single-key probe body confirms the vertical read differential exactly as before', () => {
    for (const shape of ['host', 'folded'] as const) {
      const res = bfla([
        control('ctl', member, 403, { error: 'forbidden' }),
        probe(CLEAN_BODY, shape),
      ])
      assert.equal(res.satisfied, true, `${shape}: ${res.reason}`)
      assert.match(res.reason, /Vertical read differential/)
    }
  })

  test('a repeated-key probe body never confirms, whether json is absent or folded last-wins', () => {
    for (const body of DUPLICATE_BODIES) {
      for (const shape of ['host', 'folded'] as const) {
        const res = bfla([control('ctl', member, 403, { error: 'forbidden' }), probe(body, shape)])
        assert.equal(res.satisfied, false, `${shape} ${body}: ${res.reason}`)
      }
    }
  })

  test('a broker-cut probe body never confirms even with a folded json beside it', () => {
    const cut: ImpactStep = {
      ...probe(CLEAN_BODY, 'folded'),
      responseHeaders: { ...JSON_CT, 'x-kovo-truncated': '1' },
    }
    const res = bfla([control('ctl', member, 403, { error: 'forbidden' }), cut])
    assert.equal(res.satisfied, false, res.reason)
  })

  test('an anonymous control repeating a key (last reading empty) still vetoes the read as public', () => {
    const anonBody = '{"items":[{"id":"it_1","name":"Platform"}],"items":[]}'
    const projected = hostStep(anonBody)
    for (const json of [projected.json, JSON.parse(anonBody) as unknown]) {
      const { json: _drop, ...bare } = control('anon', anon, 200, json)
      const anonStep: ImpactStep = {
        ...bare,
        ...(json !== undefined ? { json } : {}),
        body: anonBody,
      }
      const res = bfla([
        anonStep,
        control('ctl', member, 403, { error: 'forbidden' }),
        probe(CLEAN_BODY, 'host'),
      ])
      assert.equal(res.satisfied, false, res.reason)
      assert.match(res.reason, /publicness/)
    }
  })
})
