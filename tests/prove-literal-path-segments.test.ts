/**
 * Prove literal path segments: interpolated `undefined` / `null` / `NaN` whole path segments fail fast as
 * `sandbox_api_misuse` before the wire (query values, partial segments, other casings and percent-encoded probes
 * stay allowed), and the worker's kernel-reject streak keys on the attempt's `pathTemplate` too.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { WorkerActivity } from '../src/server/engine/coding-swarm/worker-activity.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import {
  assertNoStringifiedPathSegment,
  JS_STRINGIFIED_SEGMENTS,
  stringifiedNullishSegmentOf,
} from '../src/server/verify/coding-prove/prove-url-literal-segments.ts'

describe('prove literal path segments', () => {
  it('flags exact stringified nullish path segments', () => {
    assert.deepEqual([...JS_STRINGIFIED_SEGMENTS].sort(), ['NaN', 'null', 'undefined'])
    const rejected: readonly [string, string][] = [
      ['/links/undefined', 'undefined'],
      ['/links/null/edit', 'null'],
      ['https://h.test/a/NaN?x=1', 'NaN'],
      ['/u/undefined#f', 'undefined'],
    ]
    for (const [url, segment] of rejected) {
      assert.equal(stringifiedNullishSegmentOf(url), segment, url)
      assert.throws(() => assertNoStringifiedPathSegment(url), ProveSandboxApiMisuseError, url)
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
      assert.doesNotThrow(() => assertNoStringifiedPathSegment(url), url)
    }
  })

  it('throws a sandbox_api_misuse error carrying the percent-encoding hint', () => {
    try {
      assertNoStringifiedPathSegment('/links/null/edit')
      assert.fail('expected a throw')
    } catch (err) {
      assert.ok(err instanceof ProveSandboxApiMisuseError)
      assert.equal(err.reasonCode, 'sandbox_api_misuse')
      assert.equal(err.name, 'ProveSandboxApiMisuseError')
      assert.match(err.message, /`null` segment/)
      assert.match(err.message, /%6Eull/)
    }
  })

  it('keys the reject streak on pathTemplate and omits it when absent', () => {
    const a = new WorkerActivity()
    const reject = { confirmed: false, oracle: 'o1', round: 1, reasonCode: 'r' } as const
    a.noteProveOutcome(reject)
    a.noteProveOutcome(reject)
    assert.deepEqual(a.lastReject, { oracle: 'o1', reasonCode: 'r', count: 2 })
    assert.equal(Object.hasOwn(a.lastReject!, 'pathTemplate'), false)

    a.noteProveOutcome({ ...reject, pathTemplate: '/a/{id}' })
    assert.deepEqual(a.lastReject, {
      oracle: 'o1',
      reasonCode: 'r',
      pathTemplate: '/a/{id}',
      count: 1,
    })
    a.noteProveOutcome({ ...reject, pathTemplate: '/a/{id}' })
    assert.equal(a.lastReject?.count, 2)
    a.noteProveOutcome({ ...reject, pathTemplate: '/b/{id}' })
    assert.deepEqual(a.lastReject, {
      oracle: 'o1',
      reasonCode: 'r',
      pathTemplate: '/b/{id}',
      count: 1,
    })
    a.noteProveOutcome(reject)
    assert.deepEqual(a.lastReject, { oracle: 'o1', reasonCode: 'r', count: 1 })
  })
})
