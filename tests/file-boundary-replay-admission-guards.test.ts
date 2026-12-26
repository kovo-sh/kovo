/**
 * File-boundary replay + admission diagnostics guards (hermetic, no sockets):
 * 1. A broker denial rejection carries its admission reason code (`toBrokerDenied`).
 * 2. Raw wire paths outside Node's `!-ÿ` request-target range fail closed at admission (`malformed_path`,
 *    never a silently normalized path) and at the gateway binder (never `ERR_UNESCAPED_CHARACTERS` on write).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { originFormOf } from '../src/server/boundary/egress/gateway-http1.ts'
import { toBrokerDenied } from '../src/server/boundary/transport/broker-types.ts'
import { RequestAdmissionEngine } from '../src/server/boundary/transport/request-admission.ts'

const ORIGIN = 'http://127.0.0.1:41873'
const RAW_PATH = '/static/../../var/secret'

test('toBrokerDenied carries the admission reasonCode', () => {
  const rejection = { kind: 'denied' as const, message: 'm', meta: { reasonCode: 'out_of_scope' } }
  assert.equal(toBrokerDenied(rejection).reasonCode, 'out_of_scope')
  assert.equal(toBrokerDenied({ kind: 'denied', message: 'm' }).reasonCode, undefined)
})

test('single-hop admission fails closed on request-target bytes outside \\u0021-\\u00ff (never silently dropped)', () => {
  const engine = new RequestAdmissionEngine({ env: { KOVO_ALLOW_LOCAL_LAB: '1' } })
  const grant = { canRead: (o: string) => o === ORIGIN, allowLocalLab: true, tier: 3 as const }
  const admit = (p: string) =>
    engine.admit(
      { kind: 'http', origin: ORIGIN, method: 'GET', pathAndQuery: p, singleHop: true },
      grant,
    )
  for (const bad of [
    '/static/..%2fa b',
    '/static/..%2fa\tb',
    '/static/..%2fa\u007fb',
    '/static/..%2fĀx',
    '/static/..%2f\u{1f600}',
  ]) {
    const dec = admit(bad)
    assert.equal(dec.allowed, false, `expected reject for ${JSON.stringify(bad)}`)
    assert.equal(dec.reasonCode, 'malformed_path', JSON.stringify(bad))
    assert.equal(dec.target, undefined)
  }
  for (const ok of ['/static/..%2fsecret', '/static/a%20b', RAW_PATH]) {
    const dec = admit(ok)
    assert.equal(dec.allowed, true, `${ok}: ${dec.reason}`)
    // A path every parser reads alike needs no verbatim target: its URL is already it.
    const sent = dec.target?.kind === 'ambiguous' ? dec.target.raw : dec.target?.path
    assert.equal(sent, ok)
  }
})

test('originFormOf enforces Node request-target bounds before socket write', () => {
  for (const bad of ['/a b', '/a\tb', '/Ā', '/a\u{1f600}', '/a\r\nb', '/a\0b'])
    assert.throws(() => originFormOf(new URL(ORIGIN), bad), /\\u0021-\\u00ff/, JSON.stringify(bad))
  for (const ok of [RAW_PATH, '/a%20b', '/café'])
    assert.equal(originFormOf(new URL(ORIGIN), ok), ok)
})
