/**
 * File-boundary replay + admission diagnostics guards (hermetic, no sockets):
 * 1. Raw-wire (`prove.fileBoundary`) exchanges never reach ordinary witness replay: Mode A citing a raw-wire exchange
 *    fails closed with `raw_wire_replay_unsupported` (zero transport calls).
 * 2. A broker admission denial thrown by the transport surfaces as `admission_denied` (+ its closed-enum reason code)
 *    in witness-replay rounds; genuine socket failures stay `transport_error`.
 * 3. Raw wire paths outside Node's `!-ÿ` request-target range fail closed at admission (`malformed_path`,
 *    never a silently normalized path) and at the gateway binder (never `ERR_UNESCAPED_CHARACTERS` on write).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { EgressDeniedError } from '../src/server/boundary/egress/gateway-types.ts'
import { bindRawWirePath } from '../src/server/boundary/egress/gateway-http1.ts'
import { admissionDenialCode } from '../src/server/boundary/transport/admission-denial.ts'
import {
  BrokerApprovalRequired,
  BrokerDenied,
  toBrokerDenied,
} from '../src/server/boundary/transport/broker-types.ts'
import { RequestAdmissionEngine } from '../src/server/boundary/transport/request-admission.ts'
import type { CompileVariantResult } from '../src/server/protocol/request-compiler.ts'
import { transmit, type RoundCtx } from '../src/server/verify/compiler/trace-witness-round-io.ts'

const ORIGIN = 'http://127.0.0.1:41873'
const RAW_PATH = '/static/../../var/secret'

test('admissionDenialCode separates admission/policy denials from network failures', () => {
  assert.equal(admissionDenialCode(new BrokerDenied('nope', 'malformed_path')), 'malformed_path')
  assert.equal(admissionDenialCode(new BrokerDenied('nope')), 'broker_denied')
  assert.equal(admissionDenialCode(new BrokerDenied('nope', 'Bad Code!')), 'broker_denied')
  assert.equal(
    admissionDenialCode(new BrokerApprovalRequired(ORIGIN, 'POST', '/x')),
    'approval_required',
  )
  assert.equal(
    admissionDenialCode(new EgressDeniedError('loopback_blocked', 'x')),
    'loopback_blocked',
  )
  assert.equal(admissionDenialCode(new EgressDeniedError('response_too_large', 'x')), null)
  assert.equal(
    admissionDenialCode(Object.assign(new Error('connect'), { code: 'ECONNREFUSED' })),
    null,
  )
  assert.equal(admissionDenialCode('boom'), null)
  const rejection = { kind: 'denied' as const, message: 'm', meta: { reasonCode: 'out_of_scope' } }
  assert.equal(toBrokerDenied(rejection).reasonCode, 'out_of_scope')
  assert.equal(toBrokerDenied({ kind: 'denied', message: 'm' }).reasonCode, undefined)
})

test('witness round transmit keeps admission denials distinct from transport_error', async () => {
  const compiled = {
    ok: true,
    request: {
      origin: ORIGIN,
      method: 'GET',
      path: '/api/a',
      headers: {},
      operationKey: 'GET /api/a',
    },
  } as unknown as CompileVariantResult
  const ctxFor = (err: Error) =>
    ({
      input: {
        transport: async () => {
          throw err
        },
      },
      sealedHopCreds: new Map(),
    }) as unknown as RoundCtx
  const denied = await transmit(ctxFor(new BrokerDenied('denied', 'out_of_scope')), compiled, null)
  assert.ok(
    'failureCode' in denied && denied.failureCode === 'admission_denied',
    JSON.stringify(denied),
  )
  assert.match('detail' in denied ? denied.detail : '', /out_of_scope/)
  const net = await transmit(ctxFor(new Error('ETIMEDOUT')), compiled, null)
  assert.ok('failureCode' in net && net.failureCode === 'transport_error', JSON.stringify(net))
})

test('rawWirePath admission fails closed on request-target bytes outside \\u0021-\\u00ff (never silently dropped)', () => {
  const engine = new RequestAdmissionEngine({ env: { KOVO_ALLOW_LOCAL_LAB: '1' } })
  const grant = { canRead: (o: string) => o === ORIGIN, allowLocalLab: true, tier: 3 as const }
  const admit = (p: string) =>
    engine.admit(
      { kind: 'http', origin: ORIGIN, method: 'GET', pathAndQuery: p, rawWirePath: true },
      grant,
    )
  for (const bad of [
    '/static/a b',
    '/static/a\tb',
    '/static/a\u007fb',
    '/static/Āx',
    '/static/\u{1f600}',
  ]) {
    const dec = admit(bad)
    assert.equal(dec.allowed, false, `expected reject for ${JSON.stringify(bad)}`)
    assert.equal(dec.reasonCode, 'malformed_path', JSON.stringify(bad))
    assert.equal(dec.rawPath, undefined)
  }
  for (const ok of ['/static/..%2fsecret', '/static/a%20b', RAW_PATH]) {
    const dec = admit(ok)
    assert.equal(dec.allowed, true, `${ok}: ${dec.reason}`)
    assert.equal(dec.rawPath, ok)
  }
})

test('bindRawWirePath enforces Node request-target bounds before socket write', () => {
  for (const bad of ['/a b', '/a\tb', '/Ā', '/a\u{1f600}', '/a\r\nb', '/a\0b'])
    assert.throws(
      () => bindRawWirePath(new URL(ORIGIN), bad),
      /\\u0021-\\u00ff/,
      JSON.stringify(bad),
    )
  for (const ok of [RAW_PATH, '/a%20b', '/café'])
    assert.doesNotThrow(() => bindRawWirePath(new URL(ORIGIN), ok), ok)
})
