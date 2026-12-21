/**
 * Prove literal path segments: interpolated `undefined` / `null` / `NaN` whole path segments fail fast as
 * `sandbox_api_misuse` before the wire (query values, partial segments, other casings and percent-encoded probes
 * stay allowed; an earlier non-2xx hop defers to the settlement's upstream attribution), and the worker's kernel-reject streak keys on the attempt's `pathTemplate` too.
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

  it('defers to the settlement when an earlier hop of the round answered non-2xx', () => {
    // A 503 victim setup leaves `created.id` unset: the setup failure (glue) owns the diagnosis, not script misuse.
    for (const status of [503, 404, 302, 101]) {
      const prior = [{ status: 200 }, { status }]
      assert.doesNotThrow(
        () => assertNoStringifiedPathSegment('/api/notes/undefined', prior),
        String(status),
      )
    }
    assert.throws(
      () =>
        assertNoStringifiedPathSegment('/api/notes/undefined', [{ status: 204 }, { status: 299 }]),
      ProveSandboxApiMisuseError,
    )
  })

  it('keys the reject streak on pathTemplate and omits it when absent', () => {
    const a = new WorkerActivity()
    const reject = { confirmed: false, oracle: 'o1', round: 1, reasonCode: 'r' } as const
    const input = { oracle: 'o1' }
    a.noteProveOutcome(input, reject)
    a.noteProveOutcome(input, reject)
    assert.deepEqual(a.lastReject, { oracle: 'o1', reasonCode: 'r', count: 2 })
    assert.equal(Object.hasOwn(a.lastReject!, 'pathTemplate'), false)

    a.noteProveOutcome(input, { ...reject, pathTemplate: '/a/{id}' })
    assert.deepEqual(a.lastReject, {
      oracle: 'o1',
      reasonCode: 'r',
      pathTemplate: '/a/{id}',
      count: 1,
    })
    a.noteProveOutcome(input, { ...reject, pathTemplate: '/a/{id}' })
    assert.equal(a.lastReject?.count, 2)
    a.noteProveOutcome(input, { ...reject, pathTemplate: '/b/{id}' })
    assert.deepEqual(a.lastReject, {
      oracle: 'o1',
      reasonCode: 'r',
      pathTemplate: '/b/{id}',
      count: 1,
    })
    a.noteProveOutcome(input, reject)
    assert.deepEqual(a.lastReject, { oracle: 'o1', reasonCode: 'r', count: 1 })
  })
})
