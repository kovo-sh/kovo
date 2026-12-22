/**
 * Proof (P1 candidate, fail-open): an earlier same-origin, same-actor jar exchange answers one `Set-Cookie` line longer
 * than the broker header ceiling (`HEADER_VALUE_CEILING_CHARS`), so the recorded `responseHeaders` keep only the clipped
 * line and the trailing `SameSite=Strict` is gone. The broker flags the cut (`responseSetCookieHeaderTruncated`), yet
 * `HostFactLog.resolveSameSite` must never read the lost attribute as the CSRF-permissive `'omitted'`: the cut plane is
 * unobserved, so it must stay strict (fail closed, never `'omitted'`). Clean twins: the whole line still reads `Strict`
 * and a genuinely attribute-less, untruncated line still reads `'omitted'`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { HEADER_VALUE_CEILING_CHARS } from '../src/server/boundary/egress/gateway-types.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'

const ORIGIN = 'https://app.example.test'
const LONG_TOKEN = `eyJ${'a'.repeat(HEADER_VALUE_CEILING_CHARS + 64)}`
const FULL_LINE = `sid=${LONG_TOKEN}; Path=/; HttpOnly; Secure; SameSite=Strict`
/** What `normalizeHeaders` keeps of the over-ceiling line: the value prefix, every attribute cut away. */
const CLIPPED_LINE = FULL_LINE.slice(0, HEADER_VALUE_CEILING_CHARS)

function resolveProbeSameSite(setCookie: string, truncated: boolean): string | null {
  const log = new HostFactLog()
  log.recordExchange({
    seq: 1,
    exchangeId: 'jar-session',
    method: 'GET',
    origin: ORIGIN,
    pathAndQuery: '/api/v1/session',
    status: 200,
    actor: 'victim',
    requestHeaders: { cookie: 'sid=victim-session' },
    responseHeaders: { 'set-cookie': setCookie },
    rawResponseBody: '{"ok":true}',
    ...(truncated ? { responseSetCookieHeaderTruncated: true as const } : {}),
  })
  log.recordExchange({
    seq: 2,
    exchangeId: 'csrf-probe',
    method: 'POST',
    origin: ORIGIN,
    pathAndQuery: '/api/v1/registries/r-7',
    status: 200,
    actor: 'victim',
    requestHeaders: {
      cookie: 'sid=victim-session',
      origin: 'https://cross-site.example.net',
      'content-type': 'application/x-www-form-urlencoded',
    },
    rawRequestBody: 'name=x',
    rawResponseBody: '{"ok":true}',
  })
  return log.resolveSameSite('csrf-probe')
}

describe('HostFactLog.resolveSameSite over a broker-truncated Set-Cookie line', () => {
  it('scenario premise: the line exceeds the ceiling and the clipped copy lost its SameSite attribute', () => {
    assert.ok(FULL_LINE.length > HEADER_VALUE_CEILING_CHARS)
    assert.ok(!CLIPPED_LINE.toLowerCase().includes('samesite'))
  })

  it('a truncated Set-Cookie plane never attests the CSRF-permissive omitted SameSite', () => {
    const sameSite = resolveProbeSameSite(CLIPPED_LINE, true)
    assert.notEqual(
      sameSite,
      'omitted',
      'a cut Set-Cookie line (responseSetCookieHeaderTruncated) must not read its lost SameSite as omitted',
    )
  })

  it('a cut landing inside the SameSite attribute reads Strict, never the clipped-token Lax', () => {
    const clippedInAttribute = FULL_LINE.slice(0, FULL_LINE.length - 'ict'.length)
    assert.equal(
      resolveProbeSameSite(clippedInAttribute, false),
      'Lax',
      'premise: the clipped token alone reads Lax',
    )
    assert.equal(resolveProbeSameSite(clippedInAttribute, true), 'Strict')
  })

  it('a truncated plane fails closed to Strict for the cut exchange itself', () => {
    const log = new HostFactLog()
    const fact = log.recordExchange({
      seq: 1,
      exchangeId: 'own-cut',
      method: 'POST',
      origin: ORIGIN,
      pathAndQuery: '/api/v1/session',
      status: 200,
      actor: 'victim',
      requestHeaders: { cookie: 'sid=victim-session' },
      responseHeaders: { 'set-cookie': CLIPPED_LINE },
      rawResponseBody: '{"ok":true}',
      responseSetCookieHeaderTruncated: true,
    })
    assert.equal(fact.sameSite, 'Strict')
    assert.deepEqual(fact.setCookieSameSiteByName, { sid: 'Strict' })
  })

  it('clean twin: the whole untruncated line still reads Strict', () => {
    assert.equal(resolveProbeSameSite(FULL_LINE, false), 'Strict')
  })

  it('clean twin: a genuinely attribute-less untruncated line still reads omitted', () => {
    assert.equal(resolveProbeSameSite('sid=short-session; Path=/; HttpOnly', false), 'omitted')
  })
})
