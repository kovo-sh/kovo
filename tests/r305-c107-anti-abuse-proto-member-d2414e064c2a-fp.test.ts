// @kernel @fixes pmr-fe6a16bfac56
/**
 * The record boundary of an HTTP-200 login burst. An object under a root member the envelope grammar does not name may be
 * the served record even beside `ok: false`, and nothing on the wire tells constant metadata from a constant record, so
 * such a burst is no proof of failed logins. A constant scalar, an object inside the error object, and a wire 401 carrying
 * the very same root object all keep confirming.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  attestPrincipalValue,
  freezeObservedAuthCustodyFacts,
} from '../src/server/core/http/auth-custody-facts.ts'
import { evaluateAntiAbuseParity, type AntiAbuseParityInput } from '../src/server/kernel/index.ts'

type PinInput = Omit<AntiAbuseParityInput, 'authCustody'>
const CASE = 'r305-c107-anti-abuse-proto-member-d2414e064c2a-fp'
const { c107Pins } = JSON.parse(
  readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${CASE}.json`), 'utf8'),
) as { c107Pins: { id: string; input: PinInput }[] }
const base = c107Pins.find(p => p.id === 'c107-proto-member-constant-twin')!.input

const authCustody = freezeObservedAuthCustodyFacts({
  verifiedLoginTargets: [
    { origin: 'https://auth.example.test', method: 'POST', path: '/api/v1/auth/login' },
  ],
  attestedPrincipalValues: [attestPrincipalValue('alice@example.test')],
  authLifecycleNamespaces: ['cookie:sid', 'header:authorization'],
  idpOrigins: [],
  publicRoutes: [],
})

/** The recorded burst with every reply replaced by one constant body. */
const verdictOf = (body: string, status = 200) => {
  const invalidBurst = base.invalidBurst.map(x => ({ ...x, status, responseBody: body }))
  const v = evaluateAntiAbuseParity({ ...base, invalidBurst, authCustody })
  return { confirmed: v.confirmed, rejectedBy: v.rejectedBy ?? null }
}
const REJECTED = { confirmed: false, rejectedBy: 'anti_abuse_non_auth_failure_in_burst' }
const CONFIRMED = { confirmed: true, rejectedBy: null }

const ROOT_OBJECTS = {
  prototype_named: '{"ok":false,"error":"UNAUTHORIZED","__proto__":{"policy":"standard"}}',
  metadata_named: '{"ok":false,"error":"UNAUTHORIZED","meta":{"policy":"standard"}}',
  served_user: '{"ok":false,"error":"UNAUTHORIZED","user":{"id":"u-1","plan":"standard"}}',
  served_list: '{"success":false,"error":"UNAUTHORIZED","items":[{"id":"u-1"}]}',
}

test('FP: a constant root object beside ok:false on HTTP 200 never counts as a failed login', () => {
  for (const [label, body] of Object.entries(ROOT_OBJECTS))
    assert.deepEqual(verdictOf(body), REJECTED, label)
})

test('TP twin: constant failure metadata on HTTP 200 still confirms the unthrottled burst', () => {
  const twins = {
    scalar: '{"ok":false,"error":"UNAUTHORIZED","__proto__":"standard"}',
    scalar_named: '{"ok":false,"error":"UNAUTHORIZED","policy":"standard"}',
    inside_error: '{"ok":false,"error":{"code":"UNAUTHORIZED","meta":{"policy":"standard"}}}',
    empty_object: '{"ok":false,"error":"UNAUTHORIZED","meta":{}}',
  }
  for (const [label, body] of Object.entries(twins))
    assert.deepEqual(verdictOf(body), CONFIRMED, label)
})

test('TP twin: a wire 401 burst confirms with the same root objects', () => {
  for (const [label, body] of Object.entries(ROOT_OBJECTS))
    assert.deepEqual(verdictOf(body, 401), CONFIRMED, label)
})
