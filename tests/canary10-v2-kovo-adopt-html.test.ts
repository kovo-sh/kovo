/**
 * Rung-1 guard (<5s): host `adoptRecordedValue` over server-rendered (HTML / redirect) responses.
 *   - A well-formed adopt whose response lacks the value (an HTML body, a pointer miss, non-2xx) is a runtime content miss: `ProveAdoptUnusableResponseError` -> `adopt_unusable_response` with its own
 *     `failedStage`, never the call-shape `sandbox_api_misuse` bucket, and it states status, Content-Type, whether a
 *     `Location` is present / adoptable and whether HTML `href` / `action` / `value` attributes name an id.
 *   - Genuine call-shape misuse (the retired `{ from: 'text' }` span, a non-string pointer) stays `sandbox_api_misuse`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  adoptRecordedValue,
  newProveRoundBindings,
  ProveAdoptUnusableResponseError,
} from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'

const PAGE =
  '<table>\n  <tr>\n    <td class="id">\n      4711\n    </td>\n  </tr>\n</table>' +
  '<a href=\'/items/4711/edit\'>edit</a><form action="/items/4711"><input value="4711"></form>'

function htmlExchange(over: Partial<RecordedProveExchange> = {}): RecordedProveExchange {
  return {
    exchangeId: 'page',
    seq: 1,
    origin: 'http://127.0.0.1:1',
    method: 'GET',
    path: '/items',
    pathAndQuery: '/items',
    query: {},
    rawRequestUrl: '/items',
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
    responseBody: PAGE,
    responseJson: undefined,
    actorPersona: 'org_a',
    actorTenant: 'tenant-a',
    actorRole: 'owner',
    credentialFingerprint: 'fp-a',
    usedHandles: [],
    ...over,
  }
}

function adopt(ex: RecordedProveExchange, pointer: unknown, options: unknown) {
  const counters: string[] = []
  const value = adoptRecordedValue(newProveRoundBindings(), [ex], 'page', pointer, options, {
    maskMinted: t => t,
    carriesMint: () => false,
    onCounter: name => counters.push(name),
  })
  return { value, counters }
}

function thrown(fn: () => unknown): Error & { reasonCode?: string } {
  try {
    fn()
  } catch (err) {
    return err as Error & { reasonCode?: string }
  }
  throw new Error('expected a throw')
}

describe('adoptRecordedValue runtime content misses are adopt_unusable_response, not sandbox_api_misuse', () => {
  it('an HTML body is a content miss naming status, Content-Type, Location and the DOMParser read', () => {
    const err = thrown(() => adopt(htmlExchange(), '/id', undefined))
    assert.ok(err instanceof ProveAdoptUnusableResponseError)
    assert.ok(
      err instanceof ProveSandboxApiMisuseError,
      'still a host sandbox error (host narrows it)',
    )
    assert.equal(err.reasonCode, 'adopt_unusable_response')
    assert.equal(err.name, 'ProveAdoptUnusableResponseError')
    assert.match(err.message, /response is not JSON/)
    assert.match(
      err.message,
      /new DOMParser\(\)\.parseFromString\(await res\.text\(\), 'text\/html'\)/,
    )
    assert.match(err.message, /status=200 content-type=text\/html; charset=utf-8/)
    assert.match(err.message, /location=none/)
    assert.doesNotMatch(err.message, /from: 'text'/)
    assert.doesNotMatch(err.message, /Usage:/, 'a content miss never re-prints the API signature')
  })

  it('a JSON pointer miss is a content miss; a "/json/" prefix stays a call-shape misuse', () => {
    const json = htmlExchange({
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{"id":"p-1"}',
      responseJson: { id: 'p-1' },
    })
    const miss = thrown(() => adopt(json, '/missing', undefined))
    assert.equal(miss.reasonCode, 'adopt_unusable_response')
    assert.match(miss.message, /top-level keys: \[id\]/)
    assert.equal(thrown(() => adopt(json, '/json/id', undefined)).reasonCode, 'sandbox_api_misuse')
  })

  it('a non-2xx redirect names its adoptable Location', () => {
    const redirect = htmlExchange({
      method: 'POST',
      status: 302,
      responseHeaders: { location: '/items/4711' },
      responseBody: '',
      headerCustody: { locationCount: 1, headerTruncated: false },
    })
    const err = thrown(() => adopt(redirect, '/id', { from: 'body' }))
    assert.equal(err.reasonCode, 'adopt_unusable_response')
    assert.match(err.message, /answered HTTP 302/)
    assert.match(err.message, /location=adoptable \(\{ pointer: '\/location\/path\/<i>'/)
    assert.equal(adopt(redirect, '/location/path/1', { from: 'location' }).value, '4711')
  })

  it('genuine argument misuse stays sandbox_api_misuse', () => {
    const page = htmlExchange()
    const retired = thrown(() => adopt(page, '<td class="id">', { from: 'text', until: '</td>' }))
    assert.equal(retired.reasonCode, 'sandbox_api_misuse')
    assert.ok(!(retired instanceof ProveAdoptUnusableResponseError))
    assert.match(retired.message, /options must be \{ from\?: 'body' \| 'location' \}/)
    const badPrefix = thrown(() => adopt(page, 42, undefined))
    assert.equal(badPrefix.reasonCode, 'sandbox_api_misuse')
    assert.equal(thrown(() => adopt(page, '/id', 'text')).reasonCode, 'sandbox_api_misuse')
  })
})
