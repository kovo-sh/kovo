/**
 * Rung-1 guard (<5s): host `adoptRecordedValue` (the `kovo.matrix` bind) over server-rendered (HTML / redirect) responses.
 *   - A well-formed adopt whose response lacks the value (text-span miss / repeat / markup-crossing span, pointer miss,
 *     non-2xx) is a runtime content miss: `ProveAdoptUnusableResponseError` -> `adopt_unusable_response` with its own
 *     `failedStage`, never the call-shape `sandbox_api_misuse` bucket, and it states status, Content-Type, whether a
 *     `Location` is present / adoptable and whether HTML `href` / `action` / `value` attributes name an id.
 *   - Genuine call-shape misuse (`{ from: 'text' }` without `until`, a non-string text prefix) stays
 *     `sandbox_api_misuse`.
 *   - A text span tolerates re-indented whitespace and attribute quote style, an exact literal still winning.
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
    resolveHandles: t => t,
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
  it('a text-span miss names status, Content-Type, Location and HTML id attributes', () => {
    const err = thrown(() => adopt(htmlExchange(), 'data-id="', { from: 'text', until: '"' }))
    assert.ok(err instanceof ProveAdoptUnusableResponseError)
    assert.ok(
      err instanceof ProveSandboxApiMisuseError,
      'still a host sandbox error (host narrows it)',
    )
    assert.equal(err.reasonCode, 'adopt_unusable_response')
    assert.equal(err.name, 'ProveAdoptUnusableResponseError')
    assert.match(err.message, /does not occur in page/)
    assert.match(err.message, /status=200 content-type=text\/html; charset=utf-8/)
    assert.match(err.message, /location=none/)
    assert.match(err.message, /html-id-attributes: href=1 action=1 value=1/)
    assert.doesNotMatch(err.message, /Usage:/, 'a content miss never re-prints the API signature')
  })

  it('repeated, unterminated and markup-crossing spans are content misses too', () => {
    const page = htmlExchange()
    for (const [before, until, re] of [
      ['4711', '<', /occurs more than once/],
      ['<td class="id">', '</nope>', /until does not occur/],
      ['<table>', '</table>', /crosses markup/],
    ] as const) {
      const err = thrown(() => adopt(page, before, { from: 'text', until }))
      assert.equal(err.reasonCode, 'adopt_unusable_response', err.message)
      assert.match(err.message, re)
    }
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
    const err = thrown(() => adopt(redirect, '<td class="id">', { from: 'text', until: '</td>' }))
    assert.equal(err.reasonCode, 'adopt_unusable_response')
    assert.match(err.message, /answered HTTP 302/)
    assert.match(err.message, /location=adoptable \(\{ pointer: '\/location\/path\/<i>'/)
    assert.equal(adopt(redirect, '/location/path/1', { from: 'location' }).value, '4711')
  })

  it('genuine argument misuse stays sandbox_api_misuse', () => {
    const page = htmlExchange()
    const noUntil = thrown(() => adopt(page, '<td class="id">', { from: 'text' }))
    assert.equal(noUntil.reasonCode, 'sandbox_api_misuse')
    assert.ok(!(noUntil instanceof ProveAdoptUnusableResponseError))
    assert.match(noUntil.message, /options must be/)
    const badPrefix = thrown(() => adopt(page, 42, { from: 'text', until: '<' }))
    assert.equal(badPrefix.reasonCode, 'sandbox_api_misuse')
    assert.equal(thrown(() => adopt(page, '/id', 'text')).reasonCode, 'sandbox_api_misuse')
  })
})

describe('adoptRecordedValue text spans tolerate whitespace and attribute quote style', () => {
  it('re-indented markup and swapped quotes adopt the one value, counting the tolerant read', () => {
    const page = htmlExchange()
    const wrapped = adopt(page, '<tr> <td class="id">', { from: 'text', until: '</td>' })
    assert.equal(wrapped.value, '4711')
    assert.deepEqual(wrapped.counters, ['prove.adopt.text_span', 'prove.adopt.text_span_tolerant'])
    const quoted = adopt(page, '<a href="/items/', { from: 'text', until: "/edit'" })
    assert.equal(quoted.value, '4711')
    const exact = adopt(page, '<input value="', { from: 'text', until: '"' })
    assert.deepEqual(
      exact.counters,
      ['prove.adopt.text_span'],
      'an exact literal needs no tolerance',
    )
  })

  it('tolerance never widens an exact unique literal into ambiguity', () => {
    const page = htmlExchange({ responseBody: `<i data-k="1">a</i><i data-k='2'>b</i>` })
    assert.equal(adopt(page, `data-k="`, { from: 'text', until: '"' }).value, '1')
    const both = htmlExchange({ responseBody: `<i data-k='1'>a</i><i data-k='2'>b</i>` })
    const err = thrown(() => adopt(both, `data-k="`, { from: 'text', until: '"' }))
    assert.match(err.message, /occurs more than once/)
  })
})
