/**
 * Rung-1 guard (<5s): host `adoptRecordedValue` over server-rendered owner readback pages and PRG redirects.
 *   - A refusal preview masks every host-minted value as its handle (never the plaintext) and keeps the surrounding
 *     markup, centred on the minted row.
 *   - Any created PRG `Location` is advertised and defaulted as adoptable: the script's pointer names the segment (the
 *     host never guesses id shape from digits).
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

const HANDLE = '__KOVO_MINT_0123456789abcdef__'
const PLAINTEXT = 'kovo_cnry_7f3a9c51d2'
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
    const err = thrown(() => adopt(exchange(), '/id', undefined))
    assert.ok(err instanceof ProveAdoptUnusableResponseError)
    assert.equal(err.reasonCode, 'adopt_unusable_response')
    assert.ok(!err.message.includes(PLAINTEXT), 'the minted plaintext never leaks')
    assert.ok(err.message.includes(`<a href=\\"/lists/42\\">${HANDLE}</a>`), err.message)
    assert.match(err.message, /response is not JSON/)
    assert.match(
      err.message,
      /\(chars \d+-\d+ of \d+\) \(host-minted values shown as their handles/,
    )
  })

  it('a mint-free body keeps the plain head preview', () => {
    const err = thrown(() =>
      adopt(exchange({ responseBody: listingPage('Chores') }), '/id', undefined),
    )
    assert.match(
      err.message,
      /preview="<html><head><title>Lists<\/title>.*" \(first 160 of \d+ chars\)/,
    )
    assert.doesNotMatch(err.message, /shown as their handles/)
  })
})

describe('a PRG Location is adoptable by default: the host never guesses which segment is an id', () => {
  it('the script pointer names the segment on any created Location (id-shaped or not)', () => {
    const listing = redirect('/lists/')
    assert.equal(adopt(listing, '/location/path/0', undefined).value, 'lists')
    assert.equal(adopt(listing, '/location/path/0', { from: 'location' }).value, 'lists')
    assert.match(
      thrown(() => adopt(listing, '/id', { from: 'body' })).message,
      /location=adoptable/,
    )
    const queryOnly = redirect('/items?id=42')
    assert.equal(adopt(queryOnly, '/location/query/id', undefined).value, '42')
    assert.equal(adopt(queryOnly, '/location/query/id', { from: 'location' }).value, '42')
  })

  it('an id-bearing Location stays adoptable by default', () => {
    for (const [location, value] of [
      ['/lists/42', '42'],
      ['/lists/l-9f2', 'l-9f2'],
    ] as const) {
      assert.equal(adopt(redirect(location), '/location/path/1', undefined).value, value)
      const miss = thrown(() => adopt(redirect(location), '/id', { from: 'body' }))
      assert.match(miss.message, /location=adoptable/)
    }
  })
})
