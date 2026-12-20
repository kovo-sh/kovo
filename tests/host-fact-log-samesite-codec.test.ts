/**
 * QA-8E3EA2A05-N7: `parseSetCookieSameSiteMap` reads `SameSite` through the canonical RFC 6265 `Set-Cookie` codec
 * (`setCookieLines` + `setCookieAttributes`), matching `auth-credential-codec.ts`: the last `SameSite` wins, and
 * `SameSite=None` is attested only alongside `Secure` (browsers reject the cookie otherwise). Unrecognized values
 * fail closed to `Lax` (the CSRF-permissive `omitted` is reserved for a genuinely absent attribute).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { cookieCodec } from '../src/server/boundary/auth/auth-credential-codec.ts'
import {
  setCookieAttributes,
  setCookieDomain,
  setCookieEntries,
  setCookieExpiresAt,
  setCookieLines,
  setCookiePairs,
} from '../src/server/core/http/html-wire-codec.ts'
import {
  HostFactLog,
  extractSameSiteFromHeaders,
  parseSetCookieSameSiteMap,
} from '../src/server/host-fact-log.ts'

const map = (setCookie: string) => parseSetCookieSameSiteMap({ 'set-cookie': setCookie })
const LOGIN_URL = new URL('https://app.example.test/login')

describe('parseSetCookieSameSiteMap: canonical last-wins Set-Cookie codec', () => {
  it('(a) duplicate SameSite=None; SameSite=Strict resolves to Strict (last wins, like the cookie codec)', () => {
    const line = 'sid=s1; Path=/; SameSite=None; Secure; SameSite=Strict'
    assert.deepEqual(map(line), { sid: 'Strict' })
    assert.equal(cookieCodec.parseSetCookieRecord(line, LOGIN_URL)?.issuedSameSite, 'Strict')
    assert.equal(extractSameSiteFromHeaders({ 'set-cookie': line }, 'SID'), 'Strict')
    assert.deepEqual(map('sid=s1; SameSite=Lax; SameSite=None; Secure'), { sid: 'None' })
  })

  it('(b) SameSite=None WITHOUT Secure is never attested as None', () => {
    const line = 'sid=s1; Path=/; HttpOnly; SameSite=None'
    assert.deepEqual(map(line), {})
    assert.equal(extractSameSiteFromHeaders({ 'set-cookie': line }, 'sid'), null)
    assert.equal(cookieCodec.parseSetCookieRecord(line, LOGIN_URL)?.issuedSameSite, undefined)
    // A browser-rejected re-issue never reaches the jar: the earlier line in the same response stays attested.
    assert.deepEqual(map('sid=s1; SameSite=Lax\nsid=s2; SameSite=None'), { sid: 'Lax' })
  })

  it('(c) SameSite=None; Secure attests cleanly (case-insensitive tokens and attribute names)', () => {
    assert.deepEqual(map('sid=s1; Path=/; SameSite=None; Secure'), { sid: 'None' })
    assert.deepEqual(map('SID=s1; secure; samesite=NONE'), { sid: 'None' })
    assert.equal(
      extractSameSiteFromHeaders({ 'Set-Cookie': 'sid=s1; SameSite=none; Secure' }, 'sid'),
      'None',
    )
  })

  it('omitted SameSite stays null (bound, attribute-less) and maps to omitted on lookup', () => {
    assert.deepEqual(map('sid=s1; Path=/; Secure; HttpOnly'), { sid: null })
    assert.equal(extractSameSiteFromHeaders({ 'set-cookie': 'sid=s1; Path=/' }, 'sid'), 'omitted')
  })

  it('unrecognized or prefix-only SameSite values fail closed to Lax (never the CSRF-permissive omitted)', () => {
    assert.deepEqual(map('sid=s1; SameSite=Strictly'), { sid: 'Lax' })
    assert.deepEqual(map('sid=s1; SameSite=Strict; SameSite=bogus'), { sid: 'Lax' })
    assert.deepEqual(map('sid=s1; SameSite='), { sid: 'Lax' })
    // Custody still reads Default enforcement; the host fact log is the stricter of the two (csrfBrowserGate blocks Lax).
    assert.equal(
      cookieCodec.parseSetCookieRecord('sid=s1; SameSite=bogus', LOGIN_URL)?.issuedSameSite,
      'omitted',
    )
    // R3-05: a later unrecognized re-issue overrides an earlier None (never dropped, which would resurrect stale None).
    assert.deepEqual(map('sid=s1; SameSite=None; Secure\nsid=s2; SameSite=bogus'), { sid: 'Lax' })
  })

  it('splits folded entries without breaking Expires= commas and skips prototype keys', () => {
    const folded =
      'a=1; Expires=Wed, 21 Oct 2026 07:28:00 GMT; SameSite=Lax, b=2; SameSite=Strict, __proto__=x; SameSite=Lax'
    assert.deepEqual(map(folded), { a: 'Lax', b: 'Strict' })
    assert.deepEqual(map('=nameless; SameSite=Lax'), {})
    assert.deepEqual(parseSetCookieSameSiteMap(null), {})
  })
})

describe('pmr-30c4639c7028: one shared Set-Cookie grammar for the host fact log, the jar, and the transport readers', () => {
  it('an ambiguous tight comma never drops the folded cookie: every reading folds, the hidden name is unbound', () => {
    const header = 'a=1; Path=/x,b=2; SameSite=Strict'
    assert.deepEqual(setCookieEntries(header), [['a=1; Path=/x', 'b=2; SameSite=Strict']])
    assert.deepEqual(setCookieLines(header), [header])
    // `a` reads omitted (fold) or Strict (Path text): Strict; `b` is absent from the joined reading: Strict.
    assert.deepEqual(map(header), { a: 'Strict', b: 'Strict' })
  })

  it('a cookie value never changes where a header splits or which SameSite it reads', () => {
    const readings = ['v1', 'samesite', 'SameSite', 'x-samesite-strict'].map(value => {
      const header = `sid=${value}; Path=/x,b=2; SameSite=None; Secure`
      return { entries: setCookieEntries(header).map(e => e.length), sid: map(header).sid }
    })
    for (const reading of readings) assert.deepEqual(reading, { entries: [2], sid: null })
  })

  it('the default reading is the joined entries, and an unambiguous header names the same cookies everywhere', () => {
    for (const header of [
      'sid=abc; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/, theme=dark; Secure, csrf=t0k; SameSite=Lax',
      'a=1; Path=/x,b=2; SameSite=Strict\nc=3',
      'sid="a=1, b=2"; Path=/; SameSite=Strict, other=1',
    ]) {
      const entries = setCookieEntries(header)
      assert.deepEqual(
        setCookieLines(header),
        entries.map(e => e.join(',').trim()),
        header,
      )
      const unambiguous = entries
        .filter(e => e.length === 1)
        .map(e => setCookieAttributes(e[0]!)?.name)
      for (const name of unambiguous) assert.ok(name && Object.hasOwn(map(header), name), header)
    }
    assert.deepEqual(
      setCookiePairs('sid=abc; Expires=Wed, 21 Oct 2026 07:28:00 GMT, theme=dark').map(([n]) => n),
      ['sid', 'theme'],
    )
  })

  it('a SameSite=Strict re-issue hidden behind an ambiguous fold never resurfaces a stale SameSite=None issuance', () => {
    const log = new HostFactLog()
    const exchange = (seq: number, id: string, setCookie: string | null) =>
      log.recordExchange({
        seq,
        exchangeId: id,
        method: seq === 3 ? 'POST' : 'GET',
        origin: 'http://127.0.0.1:4100',
        pathAndQuery: '/v1/profile',
        status: 200,
        actor: 'alice',
        requestHeaders: {
          cookie: 'sid=s1',
          ...(seq === 3
            ? {
                origin: 'https://other-origin.example',
                'content-type': 'application/x-www-form-urlencoded',
              }
            : {}),
        },
        ...(setCookie ? { responseHeaders: { 'set-cookie': setCookie } } : {}),
        rawResponseBody: '{"ok":true}',
      })
    exchange(1, 'seed', 'sid=s1; Path=/; HttpOnly; SameSite=None; Secure')
    exchange(2, 'reissue', 'theme=dark; Path=/x,sid=s1; Path=/; HttpOnly; SameSite=Strict')
    exchange(3, 'probe', null)
    assert.equal(log.resolveSameSite('probe'), 'Strict')
  })

  it('the jar shares the codec Domain / prefix / expiry rules with the host fact log', () => {
    const url = new URL('https://x.app.example.test/login')
    for (const line of [
      '__Host-sid=v; Path=/; HttpOnly; SameSite=Strict',
      '__Host-sid=v; Path=/api; Secure',
      '__secure-sid=v; Path=/',
      'sid=v; Domain=..app.example.test; Path=/',
      'sid=v; Domain=.; Path=/',
    ]) {
      assert.equal(cookieCodec.parseSetCookie(line, url), null, line)
      assert.equal(Object.hasOwn(map(line), line.split('=')[0]!.toLowerCase()), false, line)
    }
    assert.equal(
      cookieCodec.parseSetCookie('sid=v; Domain=.app.example.test; Secure', url)?.domain,
      'app.example.test',
    )
    // RFC 6265 §5.2.2: an invalid Max-Age is ignored, never clobbering the earlier valid one.
    const live = 'sid=v; Max-Age=60; Max-Age=bogus; Expires=Thu, 01 Jan 1970 00:00:00 GMT'
    assert.equal(cookieCodec.parseSetCookie(live, url, 0)?.expired, false)
    assert.deepEqual(map(live), { sid: null })
    const cookie = setCookieAttributes(live)!
    assert.equal(setCookieExpiresAt(cookie, 1_000), 61_000)
    assert.deepEqual(setCookieDomain(setCookieAttributes('sid=v; Domain=App.Example; Domain=')!), {
      kind: 'domain',
      domain: 'app.example',
    })
  })

  it('R3-05 review: non-date Expires folds never bleed SameSite=None, and Object.prototype SameSite values fail closed to Lax', () => {
    for (const header of [
      'sid=s1; Path=/; HttpOnly; SameSite=Strict; Expires=never, baretoken; Path=/; SameSite=None; Secure',
      'sid=s1; Path=/; HttpOnly; SameSite=Strict; Expires=Wed, baretoken; Path=/; SameSite=None; Secure',
      'sid=s1; Path=/; HttpOnly; SameSite=Strict; Expires=Wed, 2026; Path=/; SameSite=None; Secure',
      'sid=s1; Path=/; HttpOnly; SameSite=Strict; Expires=Wed, 21 Oct 2035; Path=/; SameSite=None; Secure',
      'sid=s1; Path=/; HttpOnly; SameSite=Strict; Expires=never, 21 Oct 2035 07:28:00 GMT; Path=/; SameSite=None; Secure',
    ]) {
      assert.equal(extractSameSiteFromHeaders({ 'set-cookie': header }, 'sid'), 'Strict', header)
    }
    // Valid RFC 1123 and RFC 850 Expires dates still stay intact inside one entry.
    for (const header of [
      'sid=s1; Path=/; HttpOnly; Expires=Wed, 21 Oct 2035 07:28:00 GMT; SameSite=None; Secure',
      'sid=s1; Path=/; HttpOnly; Expires=Sunday, 06-Nov-35 08:49:37 GMT; SameSite=None; Secure',
    ]) {
      assert.equal(setCookieEntries(header).length, 1, header)
      assert.equal(setCookieEntries(header)[0]!.length, 1, header)
      assert.equal(extractSameSiteFromHeaders({ 'set-cookie': header }, 'sid'), 'None', header)
    }
    // Unclosed quote before a quoted sibling with space splits cleanly instead of matching the sibling's opening quote.
    assert.equal(
      setCookieEntries('sid="unclosed, other=" "; Path=/; SameSite=None; Secure').length,
      2,
    )
    // Prototype-key SameSite values must never resolve to Object.prototype properties.
    for (const raw of ['constructor', '__proto__', 'toString']) {
      const header = `sid=s1; Path=/; HttpOnly; SameSite=${raw}`
      assert.equal(extractSameSiteFromHeaders({ 'set-cookie': header }, 'sid'), 'Lax', header)
      assert.equal(typeof parseSetCookieSameSiteMap({ 'set-cookie': header }).sid, 'string', header)
    }
  })
})
