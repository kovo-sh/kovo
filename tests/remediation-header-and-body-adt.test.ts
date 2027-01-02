/**
 * Remediation header planes: the safe-baseline control reads the canonical `CREDENTIAL_HEADERS` / `HOP_BY_HOP_HEADERS`
 * projections, so every credential carrier (`x-access-token`, `x-auth-token`, `x-session-token`,
 * `proxy-authorization`) is stripped while request-shaping headers (`x-tenant-id`) survive.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { buildSafeBaselineCandidate } from '../src/server/remediation/patch-workflow-baseline.ts'
import { realGrant } from './helpers/real-grant.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const ORIGIN = 'http://127.0.0.1:9'

const CREDENTIAL_CARRIERS = {
  Authorization: 'Bearer a',
  'X-Access-Token': 'acc',
  'x-auth-token': 'auth',
  'x-session-token': 'sess',
  'Proxy-Authorization': 'Basic cA==',
} as const

test('safe baseline control strips every credential carrier and transport framing', t => {
  const candidate = buildSafeBaselineCandidate({
    grant: realGrant(t, { origins: [ORIGIN] }).grant,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/items',
    headers: { ...CREDENTIAL_CARRIERS, 'x-tenant-id': 't-1', upgrade: 'h2c' },
  })
  assert.deepEqual(candidate?.headers, { 'x-tenant-id': 't-1' })
})

test('safe baseline control keeps a header named after an Object.prototype member as an own field', t => {
  const headers = Object.fromEntries([
    ['__proto__', 'p'],
    ['constructor', 'c'],
  ])
  const candidate = buildSafeBaselineCandidate({
    grant: realGrant(t, { origins: [ORIGIN] }).grant,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/items',
    headers,
  })
  assert.deepEqual(Object.entries(candidate?.headers ?? {}), Object.entries(headers))
})

test('safe baseline control never goes to an origin outside the grant', t => {
  const { grant } = realGrant(t, { origins: [ORIGIN] })
  const request = { method: 'GET', pathAndQuery: '/items', grant }
  assert.equal(buildSafeBaselineCandidate({ ...request, origin: ORIGIN })?.origin, ORIGIN)
  assert.equal(buildSafeBaselineCandidate({ ...request, origin: 'http://127.0.0.1:10' }), null)
})
