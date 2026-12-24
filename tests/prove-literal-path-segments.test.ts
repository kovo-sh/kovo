/**
 * Prove literal path segments: interpolated `undefined` / `null` / `NaN` whole path segments fail fast as
 * `sandbox_api_misuse` before the wire (query values, partial segments, other casings and percent-encoded probes
 * stay allowed; an earlier non-2xx hop is named in the refusal, never a pass).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import {
  assertNoStringifiedPathSegment,
  JS_STRINGIFIED_SEGMENTS,
  stringifiedNullishSegmentOf,
} from '../src/server/verify/coding-prove/prove-url-literal-segments.ts'

const OK: readonly { status: number }[] = [{ status: 201 }, { status: 200 }]

describe('prove literal path segments', () => {
  it('flags exact stringified nullish path segments', () => {
    assert.deepEqual(Object.keys(JS_STRINGIFIED_SEGMENTS).sort(), ['NaN', 'null', 'undefined'])
    const rejected: readonly [string, string][] = [
      ['/links/undefined', 'undefined'],
      ['/links/null/edit', 'null'],
      ['https://h.test/a/NaN?x=1', 'NaN'],
      ['/u/undefined#f', 'undefined'],
    ]
    for (const [url, segment] of rejected) {
      assert.equal(stringifiedNullishSegmentOf(url), segment, url)
      assert.throws(() => assertNoStringifiedPathSegment(url, OK), ProveSandboxApiMisuseError, url)
    }
  })

  it('allows query values, partial segments, other casings, encoded probes and the root', () => {
    const allowed = [
      '/links?id=undefined',
      '/api/null-ttl',
      '/nullable/1',
      '/NULL/1',
      '/links/%6Eull',
      '/',
      'https://null/ok',
      'http://h.test',
    ]
    for (const url of allowed) {
      assert.equal(stringifiedNullishSegmentOf(url), null, url)
      assert.doesNotThrow(() => assertNoStringifiedPathSegment(url, []), url)
    }
  })

  it('throws a sandbox_api_misuse error carrying the percent-encoding hint', () => {
    try {
      assertNoStringifiedPathSegment('/links/null/edit', [])
      assert.fail('expected a throw')
    } catch (err) {
      assert.ok(err instanceof ProveSandboxApiMisuseError)
      assert.equal(err.reasonCode, 'sandbox_api_misuse')
      assert.equal(err.name, 'ProveSandboxApiMisuseError')
      assert.match(err.message, /`null` segment/)
      assert.match(err.message, /%6Eull/)
    }
  })

  it('still throws after an earlier non-2xx hop, naming its status as the likely cause', () => {
    for (const status of [503, 404, 403, 302, 101]) {
      const prior = [{ status: 200 }, { status }, { status: 201 }]
      assert.throws(
        () => assertNoStringifiedPathSegment('/api/notes/undefined', prior),
        (err: unknown) =>
          err instanceof ProveSandboxApiMisuseError &&
          err.reasonCode === 'sandbox_api_misuse' &&
          err.message.includes(`answered ${status}`),
        String(status),
      )
    }
    assert.throws(
      () => assertNoStringifiedPathSegment('/api/notes/undefined', OK),
      (err: unknown) => err instanceof Error && !err.message.includes('answered'),
    )
  })
})
