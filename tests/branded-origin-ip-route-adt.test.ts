// TYPE-SAFETY-ADT-E: branded CanonicalOrigin / ValidatedIpLiteral / CanonicalRouteTemplate lock c75 transport fixes.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  requireCanonicalOrigin,
  toCanonicalOrigin,
  toValidatedIpLiteral,
  type CanonicalOrigin,
  type ValidatedIpLiteral,
} from '../src/server/core/ports/floor-and-load.ts'
import {
  normalizeRouteTemplate,
  toCanonicalRouteTemplate,
  type CanonicalRouteTemplate,
} from '../src/server/core/url/route-template.ts'
import {
  OriginBudgetBreaker,
  normalizeBreakerOrigin,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import { isLocalLabRedirectTargetOrigin } from '../src/server/boundary/transport/approval-judge-stages.ts'

test('toCanonicalOrigin normalizes scheme, host case, and default port', () => {
  assert.equal(
    toCanonicalOrigin('HTTPS://App.Example.TEST:443/a/b?c=1#d'),
    'https://app.example.test',
  )
  assert.equal(toCanonicalOrigin('http://app.test:80'), 'http://app.test')
  assert.equal(toCanonicalOrigin('  http://app.test:8080/x  '), 'http://app.test:8080')
  assert.equal(toCanonicalOrigin('wss://Socket.Test:443/ws'), 'wss://socket.test')
  assert.equal(toCanonicalOrigin('http://user:pw@[::1]:80/'), 'http://[::1]')
})

test('toCanonicalOrigin rejects malformed URLs and opaque-origin schemes', () => {
  for (const raw of [
    '',
    'not a url',
    'app.test',
    'http://',
    'file:///etc/hosts',
    'data:text/plain,x',
    'app:3000',
  ]) {
    assert.equal(toCanonicalOrigin(raw), null, raw)
  }
})

test('toValidatedIpLiteral marks IPv4 and IPv6 cloud metadata endpoints', () => {
  const v4 = toValidatedIpLiteral('169.254.169.254')
  assert.ok(v4)
  assert.deepEqual(
    { ip: v4.ip, kind: v4.kind, range: v4.range, isMetadata: v4.isMetadata },
    {
      ip: '169.254.169.254',
      kind: 'ipv4',
      range: 'linkLocal',
      isMetadata: true,
    },
  )
  const v6 = toValidatedIpLiteral('[FD00:EC2:0::254]')
  assert.ok(v6)
  assert.equal(v6.ip, 'fd00:ec2::254')
  assert.equal(v6.kind, 'ipv6')
  assert.equal(v6.isMetadata, true)
  assert.equal(toValidatedIpLiteral('::ffff:169.254.169.254')?.isMetadata, true)
  assert.equal(toValidatedIpLiteral('10.0.0.1')?.isMetadata, false)
  assert.equal(toValidatedIpLiteral('fe80::1%eth0')?.zoned, true)
  assert.equal(toValidatedIpLiteral('fe80::1')?.zoned, false)
})

test('toValidatedIpLiteral rejects non-strict IPv4 and hostnames', () => {
  for (const raw of [
    '1..2.3',
    '127.1',
    '0x7f.0.0.1',
    '010.0.0.1',
    '1.2.3.256',
    '[127.0.0.1]',
    'localhost',
    '',
  ]) {
    assert.equal(toValidatedIpLiteral(raw), null, raw)
  }
})

test('CanonicalRouteTemplate stays assignable to string and normalizeRouteTemplate is unchanged', () => {
  const template: CanonicalRouteTemplate = toCanonicalRouteTemplate('/api/orders/123?x=1')
  const asString: string = template
  assert.equal(asString, '/api/orders/:id')
  assert.equal(normalizeRouteTemplate(null), '/')
  assert.equal(
    normalizeRouteTemplate('/Users/{userId}', { preserveParamNames: true }),
    '/Users/:userId',
  )
})

test('breaker keys are canonical origins; unparsable origins fail closed', () => {
  const breaker = new OriginBudgetBreaker({ tarpitConsecutiveTimeouts: 1 })
  breaker.recordTimeout('HTTPS://Slow.Example.test:443/a', 'timeout')
  assert.equal(breaker.isQuarantined('https://slow.example.test/other/path'), true)
  assert.deepEqual(breaker.quarantinedOrigins(), ['https://slow.example.test'])
  assert.equal(breaker.tryAcquireWirePermit('not a url').ok, false)
  assert.equal(breaker.admit('not a url').quarantined, true)
  assert.equal(normalizeBreakerOrigin('HTTPS://A.Example.test:443/x?y'), 'https://a.example.test')
})

test('redirect containment admits lab ULA literals but never IPv6 IMDS', () => {
  assert.equal(
    isLocalLabRedirectTargetOrigin(requireCanonicalOrigin('http://[fd00::42]:8080')),
    true,
  )
  assert.equal(
    isLocalLabRedirectTargetOrigin(requireCanonicalOrigin('http://[fd00:ec2::254]')),
    false,
  )
})

// Compile-time pins (tsc --noEmit): a raw string can never stand in for a branded value.
function requireOrigin(origin: CanonicalOrigin): string {
  return origin
}
function requireIp(ip: ValidatedIpLiteral): number {
  return ip.bytes.length
}
function requireTemplate(template: CanonicalRouteTemplate): string {
  return template
}

test('raw strings are rejected by branded helpers at compile time', () => {
  const origin = toCanonicalOrigin('http://a.test')
  const ip = toValidatedIpLiteral('192.0.2.1')
  assert.ok(origin && ip)
  assert.equal(requireOrigin(origin), 'http://a.test')
  assert.equal(requireIp(ip), 4)
  assert.equal(requireTemplate(toCanonicalRouteTemplate('/a/1')), '/a/:id')
  // @ts-expect-error raw string is not a CanonicalOrigin
  requireOrigin('http://a.test')
  // @ts-expect-error raw string is not a ValidatedIpLiteral
  assert.throws(() => requireIp('192.0.2.1'))
  // @ts-expect-error raw string is not a CanonicalRouteTemplate
  requireTemplate('/a/:id')
  // @ts-expect-error an unbranded literal with the same fields still lacks the brand
  requireIp({
    ip: '192.0.2.1',
    kind: 'ipv4',
    range: 'unicast',
    isMetadata: false,
    bytes: [],
    embeddedIpv4: null,
    zoned: false,
  })
})
