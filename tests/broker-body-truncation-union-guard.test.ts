/**
 * Broker body truncation union guard (QA c809c31ec structural ask): a broker-cut response body is a PREFIX and must
 * never be read as a complete / sanitized response.
 *
 *  (1) Type level: `CapturedResponseBody` is complete-or-truncated; a `truncated` capture cannot pose as `complete`
 *      and `text` is unreachable without narrowing (`@ts-expect-error`, enforced by `tsc --noEmit`).
 *  (2) The static consumer scan (a broker-result `.body` read must sit in a function that narrows it) is
 *      `scripts/static-invariants/broker-body-truncation-union-guard.mts` (`check-repo-invariants`).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  type CapturedResponseBody,
  readCompleteBrokerBody,
} from '../src/server/boundary/transport/broker-response-custody.ts'

test('(1) a truncated capture never compiles as complete; text needs narrowing', () => {
  const cut: CapturedResponseBody = readCompleteBrokerBody({ body: '{"da', bodyTruncated: true })
  const whole: CapturedResponseBody = readCompleteBrokerBody({ body: '{}', bodyTruncated: false })
  assert.deepEqual(cut, { kind: 'truncated', prefix: '{"da' })
  assert.deepEqual(whole, { kind: 'complete', text: '{}' })
  const truncated = { kind: 'truncated', prefix: 'x' } as const
  // @ts-expect-error a truncated prefix is not a complete body
  const posing: { readonly kind: 'complete'; readonly text: string } = truncated
  assert.equal(posing.kind, 'truncated')
  // @ts-expect-error `text` exists only on the narrowed `complete` variant
  assert.equal(cut.text, undefined)
  // A transport `RawHttpResponse` may omit its body: a cut empty capture stays a (empty) truncated prefix.
  assert.deepEqual(readCompleteBrokerBody({ bodyTruncated: true }), {
    kind: 'truncated',
    prefix: '',
  })
  if (whole.kind === 'complete') assert.equal(whole.text, '{}')
})
