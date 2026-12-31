// Boundary security sinks take a `CanonicalOrigin`: an unbranded string is a compile error, and the mints fail closed.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  requireCanonicalOrigin,
  toCanonicalOrigin,
  whenCanonicalOrigin,
} from '../src/server/core/ports/floor-and-load.ts'
import { isOriginInScope } from '../src/server/boundary/auth/persona-auth-cookies.ts'
import { frameForSessionOrigin } from '../src/server/boundary/custody/vault-bundle.ts'
import {
  isLoopbackOriginGranted,
  matchesOriginList,
} from '../src/server/boundary/egress/gateway-address.ts'
import { isLocalLabRedirectTargetOrigin } from '../src/server/boundary/transport/approval-judge-stages.ts'
import { routeCircuitKey } from '../src/server/boundary/transport/broker-types.ts'
import { isOriginInGrantScope } from '../src/server/boundary/transport/request-admission-scope.ts'
import { RequestAdmissionEngine } from '../src/server/boundary/transport/request-admission.ts'

const APP = 'https://app.example.test'
const SPELLINGS = [APP, 'HTTPS://App.Example.TEST:443', `${APP}/a/b?c=1#d`, ` ${APP} `]
const NO_ORIGIN = ['', 'app.example.test', 'file:///etc/hosts', 'data:text/plain,x', 'about:blank']

test('every spelling of one origin reaches a sink as the same canonical origin', () => {
  const session = { headerType: 'bearer' as const, value: 'tok', adapterUsed: 'json' as const }
  for (const spelling of SPELLINGS) {
    const origin = requireCanonicalOrigin(spelling)
    assert.equal(origin, APP)
    assert.equal(matchesOriginList(origin, [APP]), true, spelling)
    assert.equal(isOriginInGrantScope({ canRead: o => o === APP }, origin), true, spelling)
    assert.equal(routeCircuitKey(origin, '/x'), `${APP}\0/x\0GET`)
    const frame = frameForSessionOrigin(session, [APP], origin)
    assert.equal(frame?.headers.Authorization, 'Bearer tok', spelling)
  }
})

test('sibling ports, schemes and hosts stay distinct origins', () => {
  for (const raw of [`${APP}:8443`, 'http://app.example.test', 'https://api.example.test'])
    assert.equal(matchesOriginList(requireCanonicalOrigin(raw), [APP]), false, raw)
})

test('a string without a canonical origin never becomes one', () => {
  for (const raw of NO_ORIGIN) {
    assert.equal(toCanonicalOrigin(raw), null, raw)
    assert.throws(() => requireCanonicalOrigin(raw), TypeError, raw)
    assert.equal(whenCanonicalOrigin(() => true)(raw), false, raw)
  }
})

test('whenCanonicalOrigin refuses userinfo instead of dropping it, and keeps the predicate verdict otherwise', () => {
  const inScope = whenCanonicalOrigin(origin => isOriginInScope(origin, [APP]))
  assert.equal(inScope(APP), true)
  assert.equal(inScope('https://user:pw@app.example.test'), false)
  assert.equal(inScope('https://user@app.example.test'), false)
  assert.equal(inScope('https://other.invalid'), false)
})

test('an account of one service of a lab has no scope at another, under either form of its name', () => {
  const web = 'http://web.shop-0123abcd.localhost:3000'
  const api = 'http://api.shop-0123abcd.localhost:3000'
  const at = (...listed: string[]) => whenCanonicalOrigin(origin => isOriginInScope(origin, listed))
  assert.deepEqual([web, api].map(at(web)), [true, false])
  assert.deepEqual([web, api].map(at(web, api)), [true, true])
  const containers = ['http://shop-0123abcd-web:3000', 'http://shop-0123abcd-api:3000']
  assert.deepEqual(containers.map(at(containers[0]!)), [true, false])
  assert.equal(at(APP)('https://api.example.test'), true)
})

test('a redirect hop to a URL without an http(s) origin is denied, an in-scope hop is admitted', () => {
  const engine = new RequestAdmissionEngine()
  const grant = { tier: 2 as const, canRead: (origin: string) => origin === APP }
  assert.equal(engine.admitScopeHop(new URL(`${APP}/next`), grant).allowed, true)
  for (const raw of ['ftp://app.example.test/x', 'file:///x', 'https://evil.invalid/x'])
    assert.equal(engine.admitScopeHop(new URL(raw), grant).allowed, false, raw)
})

test('raw unbranded strings are compile errors at representative boundary sinks', () => {
  const raw: string = APP
  const rejected = [
    // @ts-expect-error a raw string is not a CanonicalOrigin (auth scope)
    () => isOriginInScope(raw, [APP]),
    // @ts-expect-error a raw string is not a CanonicalOrigin (credential custody)
    () => frameForSessionOrigin(null, [APP], raw),
    // @ts-expect-error a raw string is not a CanonicalOrigin (egress allowlist)
    () => matchesOriginList(raw, [APP]),
    // @ts-expect-error a raw string is not a CanonicalOrigin (loopback grant)
    () => isLoopbackOriginGranted({}, raw),
    // @ts-expect-error a raw string is not a CanonicalOrigin (redirect containment)
    () => isLocalLabRedirectTargetOrigin(raw),
    // @ts-expect-error a raw string is not a CanonicalOrigin (admission scope)
    () => isOriginInGrantScope({ canRead: () => true }, raw),
    // @ts-expect-error a raw string is not a CanonicalOrigin (route circuit)
    () => routeCircuitKey(raw, '/x'),
  ]
  assert.equal(rejected.length, 7)
})
