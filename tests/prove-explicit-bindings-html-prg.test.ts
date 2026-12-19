/**
 * Rung-1 guard (<5s): host `adoptRecordedValue` over server-rendered owner readback pages and PRG redirects.
 *   - A refusal preview masks every host-minted value as its handle (never the plaintext) and keeps the surrounding
 *     markup, centred on the minted row, so the worker can write an exact text-span read.
 *   - `{ from: 'text', before, until, near }` reads the repeated-row span nearest the ONE occurrence of `near` (a
 *     minted handle resolved host-side, or a literal); an absent / repeated anchor or a tie fails closed.
 *   - A PRG `Location` naming no id-shaped segment (`/lists/`) is never advertised or defaulted as adoptable; the
 *     refusal points at the owner readback page, and an explicit `{ from: 'location' }` still reads it.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  adoptRecordedValue,
  newProveRoundBindings,
  ProveAdoptUnusableResponseError,
  type ProveAdoptPorts,
} from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { replaceHandlesRaw } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'

const HANDLE = '__KOVO_MINT_0123456789abcdef__'
const PLAINTEXT = 'kovo_cnry_7f3a9c51d2'
const MINTS = new Map([[HANDLE, { plaintext: PLAINTEXT }]])
const HEAD = `<html><head><title>Lists</title>${'<meta name="x" content="filler">'.repeat(8)}</head><body>`

const listingPage = (name: string): string =>
  `${HEAD}<table>\n` +
  '<tr><td><a href="/lists/41">Groceries</a></td><td>2 items</td></tr>\n' +
  `<tr><td><a href="/lists/42">${name}</a></td><td>0 items</td></tr>\n` +
  '<tr><td><a href="/lists/43">Errands</a></td><td>5 items</td></tr>\n</table></body></html>'

function exchange(over: Partial<RecordedProveExchange> = {}): RecordedProveExchange {
  return {
    exchangeId: 'page',
    seq: 1,
    origin: 'http://127.0.0.1:1',
    method: 'GET',
    path: '/lists/',
    pathAndQuery: '/lists/',
    query: {},
    rawRequestUrl: '/lists/',
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
    responseBody: listingPage(PLAINTEXT),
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
  const ports: ProveAdoptPorts = {
    maskMinted: t => t.split(PLAINTEXT).join(HANDLE),
    resolveHandles: t => replaceHandlesRaw(t, MINTS),
    onCounter: name => counters.push(name),
  }
  const value = adoptRecordedValue(
    newProveRoundBindings(),
    [ex],
    ex.exchangeId,
    pointer,
    options,
    ports,
  )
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

const redirect = (location: string): RecordedProveExchange =>
  exchange({
    exchangeId: 'create',
    method: 'POST',
    status: 302,
    responseHeaders: { location },
    responseBody: '',
    headerCustody: { locationCount: 1, headerTruncated: false },
  })

describe('a refusal preview masks minted values as handles instead of withholding the page', () => {
  it('shows the minted row markup with the handle, never the plaintext', () => {
    const err = thrown(() => adopt(exchange(), 'href="/lists/', { from: 'text', until: '"' }))
    assert.ok(err instanceof ProveAdoptUnusableResponseError)
    assert.equal(err.reasonCode, 'adopt_unusable_response')
    assert.ok(!err.message.includes(PLAINTEXT), 'the minted plaintext never leaks')
    assert.ok(err.message.includes(`<a href=\\"/lists/42\\">${HANDLE}</a>`), err.message)
    assert.match(err.message, /occurs more than once \(3x\).*near:/)
    assert.match(
      err.message,
      /\(chars \d+-\d+ of \d+\) \(host-minted values shown as their handles/,
    )
  })

  it('a mint-free body keeps the plain head preview', () => {
    const err = thrown(() =>
      adopt(exchange({ responseBody: listingPage('Chores') }), 'data-id="', {
        from: 'text',
        until: '"',
      }),
    )
    assert.match(
      err.message,
      /preview="<html><head><title>Lists<\/title>.*" \(first 160 of \d+ chars\)/,
    )
    assert.doesNotMatch(err.message, /shown as their handles/)
  })
})

describe('near anchors a text span on one repeated row', () => {
  it('a minted handle picks its own row (value before or after the anchor)', () => {
    const before = adopt(exchange(), 'href="/lists/', { from: 'text', until: '"', near: HANDLE })
    assert.equal(before.value, '42')
    assert.deepEqual(before.counters, ['prove.adopt.text_span', 'prove.adopt.text_span_near'])
    const editLinks =
      '<tr><td>Groceries</td><td><a href="/lists/41/edit">edit</a></td></tr>\n' +
      `<tr><td>${PLAINTEXT}</td><td><a href="/lists/42/edit">edit</a></td></tr>\n` +
      '<tr><td>Errands</td><td><a href="/lists/43/edit">edit</a></td></tr>'
    const after = adopt(exchange({ responseBody: editLinks }), 'href="/lists/', {
      from: 'text',
      until: '/edit',
      near: HANDLE,
    })
    assert.equal(after.value, '42')
  })

  it('a literal anchor works too; an absent, repeated or tied anchor fails closed', () => {
    const literal = adopt(exchange(), 'href="/lists/', {
      from: 'text',
      until: '"',
      near: 'Errands',
    })
    assert.equal(literal.value, '43')
    const cases: ReadonlyArray<[RecordedProveExchange, string, string, RegExp]> = [
      [exchange(), 'href="/lists/', 'Nowhere', /near occurs 0 times/],
      [exchange(), 'href="/lists/', ' items</td>', /near occurs 3 times/],
      [exchange({ responseBody: `[id=1]${PLAINTEXT}[id=2]` }), '[id=', HANDLE, /equally near/],
    ]
    for (const [ex, before, near, re] of cases) {
      const err = thrown(() =>
        adopt(ex, before, { from: 'text', until: before === '[id=' ? ']' : '"', near }),
      )
      assert.equal(err.reasonCode, 'adopt_unusable_response', err.message)
      assert.match(err.message, re)
      assert.ok(!err.message.includes(PLAINTEXT))
    }
  })

  it('an adjacent value carrying the mint is still refused; near must be a non-empty string', () => {
    const err = thrown(() =>
      adopt(exchange(), '<a href="/lists/42">', { from: 'text', until: '<', near: HANDLE }),
    )
    assert.match(err.message, /reflects a host-minted value/)
    assert.ok(!err.message.includes(PLAINTEXT))
    const misuse = thrown(() =>
      adopt(exchange(), 'href="/lists/', { from: 'text', until: '"', near: '' }),
    )
    assert.equal(misuse.reasonCode, 'sandbox_api_misuse')
  })
})

describe('an id-less PRG Location is never adoptable by default', () => {
  it('refuses /lists/ toward the readback page; explicit from: location still reads it', () => {
    const listing = redirect('/lists/')
    const err = thrown(() => adopt(listing, '/location/path/0', undefined))
    assert.equal(err.reasonCode, 'adopt_unusable_response')
    assert.match(err.message, /Location names no id-shaped segment/)
    assert.match(err.message, /near: '<minted handle in that row>'/)
    assert.match(err.message, /location=id-less/)
    assert.doesNotMatch(err.message, /location=adoptable/)
    assert.equal(adopt(listing, '/location/path/0', { from: 'location' }).value, 'lists')
    const queryOnly = redirect('/items?id=42')
    assert.match(
      thrown(() => adopt(queryOnly, '/location/query/id', undefined)).message,
      /no id-shaped segment/,
    )
    assert.equal(adopt(queryOnly, '/location/query/id', { from: 'location' }).value, '42')
  })

  it('an id-shaped Location stays adoptable by default', () => {
    for (const [location, value] of [
      ['/lists/42', '42'],
      ['/lists/l-9f2', 'l-9f2'],
    ] as const) {
      assert.equal(adopt(redirect(location), '/location/path/1', undefined).value, value)
      const miss = thrown(() => adopt(redirect(location), '<td>', { from: 'text', until: '</td>' }))
      assert.match(miss.message, /location=adoptable/)
    }
  })
})
