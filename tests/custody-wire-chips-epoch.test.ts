/**
 * Persona and broker cookie custody keep what a browser keeps: the CHIPS `Partitioned` flag and top-level site through
 * sign-in and disk (so a cross-site probe stages such a cookie in its own partition only), one jar slot per (name, host-only | `Domain` scope, path, partition),
 * comma-folded bracketed names, verbatim trailing-slash paths, epoch-ms expiries up to year 9999, IPv6 loopback hosts,
 * and long tokens / large web storage without a silent cut.
 */
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { cookieCodec, isJwtShaped } from '../src/server/boundary/auth/auth-credential-codec.ts'
import {
  droppedSecureCookieOrigins,
  keepLabSecureCookies,
} from '../src/server/boundary/auth/lab-secure-cookie.ts'
import type { CapturedExchange } from '../src/server/boundary/auth/credential-provenance.ts'
import {
  personaCookieRecords,
  storageByOriginInScope,
} from '../src/server/boundary/auth/persona-auth-cookies.ts'
import { PersonaSessionPool } from '../src/server/boundary/auth/persona-auth-pool.ts'
import { crossSiteSeedCookies } from '../src/server/boundary/browser/cross-site-browser-session.ts'
import {
  pageCookieOf,
  projectClientReadableState,
} from '../src/server/boundary/browser/browser-session-hydration.ts'
import { epochMs } from '../src/server/boundary/custody/persona-session-snapshot.ts'
import {
  custodyCookieOfRecord,
  decodeCapture,
} from '../src/server/boundary/custody/session-snapshot-codec.ts'
import { scopeToPersona } from '../src/server/boundary/custody/session-snapshot-scope.ts'
import { custodySetCookieLines } from '../src/server/boundary/custody/set-cookie-lines.ts'
import { normalizePersonaBundle } from '../src/server/boundary/custody/vault-bundle.ts'
import { selectEligibleJarCookies } from '../src/server/boundary/transport/broker-hop-cookies.ts'
import {
  pageReadableCookiesOf,
  parseSetCookieHeaderEntries,
} from '../src/server/boundary/transport/broker-jar-cookies.ts'
import type { JarCookieEntry } from '../src/server/boundary/transport/broker-jar-types.ts'
import { cookieSlotDomain } from '../src/server/core/http/cookie-scope.ts'
import { asAuthBrowserDriver } from './helpers/auth-browser-driver-fake.ts'
import { refreshBrowserSessionForTest } from './helpers/browser-session-test-factory.ts'

const APP = new URL('https://app.example.test/login')
const ORIGIN = APP.origin
const YEAR_9999_S = 253_402_300_799

const responseHeaders = (...lines: string[]): Headers => {
  const headers = new Headers()
  for (const line of lines) headers.append('set-cookie', line)
  return headers
}

/** The broker jar after `lines` were received from `url`, one response each. */
function jarOf(url: URL, ...lines: string[]): Map<string, JarCookieEntry> {
  const jar = new Map<string, JarCookieEntry>()
  for (const line of lines)
    for (const { action, entry } of parseSetCookieHeaderEntries({ 'set-cookie': [line] }, url))
      if (action === 'delete') jar.delete(entry.key)
      else jar.set(entry.key, entry)
  return jar
}

const sentTo = (jar: Map<string, JarCookieEntry>, href: string): Record<string, string> =>
  Object.fromEntries(
    [
      ...selectEligibleJarCookies({
        cookies: jar.values(),
        url: new URL(href),
        isCrossSiteHop: false,
        activeMethod: 'GET',
      }),
    ].map(([name, entry]) => [name, entry.cookie.value]),
  )

describe('CHIPS Partitioned', () => {
  test('JSON and password sign-in both keep the flag, and Mode 2 seeds the target-site partition', () => {
    const json = cookieCodec.readSetCookie(
      responseHeaders(
        'sid=json-session; Secure; SameSite=None; Path=/; Partitioned',
        'plain=json-plain; Secure; SameSite=None; Path=/',
      ),
      APP,
    )
    const shared = { domain: APP.hostname, path: '/', secure: true, sameSite: 'None' as const }
    const password = personaCookieRecords([
      { ...shared, name: 'sid', value: 'form-session', partitionKey: 'https://example.test' },
      { ...shared, name: 'plain', value: 'form-plain' },
    ])
    for (const records of [json, password]) {
      assert.deepEqual(
        records.map(c => [c.name, c.partitioned]),
        [
          ['sid', true],
          ['plain', undefined],
        ],
      )
      const { seeds, dropped } = crossSiteSeedCookies(records.map(custodyCookieOfRecord), APP)
      assert.deepEqual(dropped, [])
      assert.deepEqual(
        seeds.map(c => [c.name, c.partitionKey]),
        [
          ['sid', 'https://example.test'],
          ['plain', undefined],
        ],
      )
    }
  })

  test('a cookie keyed to an embedding site keeps that site through sign-in and disk, and Mode 2 drops it', () => {
    const site = 'https://embedder.example'
    const embedded = {
      ...{ name: 'sid', value: 'embedded-session-0123456789', domain: APP.hostname, path: '/' },
      ...{ secure: true, httpOnly: true, sameSite: 'None' as const, partitionKey: site },
    }
    const signedIn = personaCookieRecords([embedded])
    const captured = decodeCapture({ cookies: [{ ...embedded, expires: -1 }], origins: [] }, ORIGIN)
    const stored = scopeToPersona(captured, [ORIGIN]).bundle?.cookies ?? []
    const normalized = normalizePersonaBundle({ cookies: signedIn })?.cookies ?? []
    for (const records of [signedIn, stored, normalized]) {
      assert.deepEqual(
        records.map(c => c.partitionKey),
        [site],
      )
      const { seeds, dropped } = crossSiteSeedCookies(records.map(custodyCookieOfRecord), APP)
      assert.deepEqual(seeds, [])
      assert.deepEqual(dropped, [{ name: 'sid', reason: 'partitioned' }])
    }
  })

  test('a refresh seeds an own-site cookie first-party, and leaves an embedded or plain one as it was', async () => {
    const cookie = (name: string, partitionKey?: string) => ({
      ...{
        name,
        value: `${name}-session-0123456789`,
        domain: APP.hostname,
        path: '/',
        expires: -1,
      },
      ...{ httpOnly: true, secure: true, sameSite: 'None' as const },
      ...(partitionKey !== undefined && { partitionKey }),
    })
    let seeded: unknown
    const stop = new Error('seed captured')
    const cookies = [
      cookie('own', 'https://example.test'),
      { ...cookie('shared', 'https://example.test'), domain: `.${APP.hostname}` },
      cookie('embedded', 'https://embedder.example'),
      cookie('plain'),
    ]
    await assert.rejects(
      refreshBrowserSessionForTest({
        ...{ storageState: { cookies, origins: [] }, targetOrigin: ORIGIN, verifyPath: '/me' },
        resolveHost: async () => ['93.184.216.34'],
        launchBrowser: async () =>
          asAuthBrowserDriver({
            newContext: async options => {
              seeded = options?.['storageState']
              throw stop
            },
            close: async () => undefined,
          }),
      }),
      stop,
    )
    const seeds = (seeded as { cookies: Record<string, unknown>[] }).cookies
    assert.deepEqual(
      seeds.map(c => [c['name'], c['partitionKey'], c['_crHasCrossSiteAncestor']]),
      [
        ['own', 'https://example.test', false],
        ['shared', 'https://example.test', false],
        ['embedded', 'https://embedder.example', undefined],
        ['plain', undefined, undefined],
      ],
    )
  })

  test('a plain cookie and its CHIPS twins of the same name, domain and path are all kept', () => {
    const at = {
      name: 'sid',
      domain: APP.hostname,
      path: '/',
      secure: true,
      sameSite: 'None' as const,
    }
    const own = 'https://example.test'
    const jar = [
      { ...at, value: 'plain-session' },
      { ...at, value: 'own-site-session', partitioned: true, partitionKey: own },
      {
        ...at,
        value: 'embedded-session',
        partitioned: true,
        partitionKey: 'https://embedder.example',
      },
    ]
    const values = (cookies: readonly { value: string }[] | undefined) => cookies?.map(c => c.value)
    const all = jar.map(c => c.value)
    const bundle = normalizePersonaBundle({ cookies: [...jar, { ...jar[1]!, value: 'repeat' }] })
    assert.deepEqual(values(bundle?.cookies), all)
    const captured = decodeCapture({ cookies: jar, origins: [] }, ORIGIN)
    assert.deepEqual(values(captured.cookies), all)
    assert.deepEqual(values(cookieCodec.merge(bundle, [])?.cookies), all)
    // A known site replaces its own partition only; a wire line names no site, so it leaves no stale partition behind.
    const rotated = cookieCodec.merge(bundle, [{ ...jar[1]!, value: 'own-site-rotated' }])
    assert.deepEqual(values(rotated?.cookies), [
      'plain-session',
      'own-site-rotated',
      'embedded-session',
    ])
    const line = 'sid=wire-rotated; Secure; SameSite=None; Path=/; Partitioned'
    const wire = cookieCodec.merge(bundle, cookieCodec.readSetCookie(responseHeaders(line), APP))
    assert.deepEqual(values(wire?.cookies), ['plain-session', 'wire-rotated'])
    // A page has one jar without partitions: it opens with the cookie the HTTP replay sends first.
    const seed = projectClientReadableState({
      persona: {
        ...{ originAllowlist: [ORIGIN], headerName: null },
        session: {
          value: '',
          headerType: 'cookie',
          adapterUsed: 'browser_session',
          ...(bundle ? { bundle } : {}),
        },
      },
      jarDeltaOf: () => ({ cleared: [], live: [] }),
      canRead: () => true,
    })
    assert.deepEqual(values(seed.storageState.cookies), ['plain-session'])
  })

  test('a clear without Partitioned keeps the partitioned cookie in both jars; the matching clear removes it', () => {
    const set = 'sid=v1; Secure; Path=/; Partitioned'
    const plainClear = 'sid=; Secure; Path=/; Max-Age=0'
    const clear = `${plainClear}; Partitioned`
    assert.equal(jarOf(APP, set, plainClear).size, 1)
    assert.equal(jarOf(APP, set, clear).size, 0)

    const record = (line: string) => cookieCodec.parseSetCookieRecord(line, APP)!
    const bundle = cookieCodec.merge(undefined, [record(set)])
    assert.equal(cookieCodec.merge(bundle, [record(plainClear)])?.cookies?.length, 1)
    assert.equal(cookieCodec.merge(bundle, [record(clear)])?.cookies, undefined)
  })

  test('the lab transform drops Partitioned with Secure (browsers refuse it alone), and nothing elsewhere', () => {
    const line = 'sid=v; Path=/; Secure; Partitioned; HttpOnly'
    const transform = keepLabSecureCookies(origin => origin === 'http://app:3000')
    const through = (href: string, value: string) =>
      transform(new URL(href), { 'set-cookie': [value] })['set-cookie']
    assert.deepEqual(through('http://app:3000/', line), ['sid=v; Path=/; HttpOnly'])
    assert.deepEqual(through('https://app.example.test/', line), [line])
    assert.deepEqual(through('http://app:3000/', `__Host-${line}`), [`__Host-${line}`])
  })
})

describe('jar slot identity', () => {
  test('host-only and Domain cookies are two slots; IP and single-label Domains share the host slot', () => {
    assert.equal(cookieSlotDomain('App.Example.test.'), 'app.example.test')
    assert.equal(cookieSlotDomain('.App.Example.test'), '.app.example.test')
    assert.equal(cookieSlotDomain('.localhost'), cookieSlotDomain('localhost'))
    assert.equal(cookieSlotDomain('.127.0.0.1'), '127.0.0.1')
    assert.equal(cookieSlotDomain('[::1]'), cookieSlotDomain('::1'))

    const apex = new URL('https://example.test/')
    const records = cookieCodec.readSetCookie(
      responseHeaders('sid=host; Path=/', 'sid=shared; Domain=example.test; Path=/'),
      apex,
    )
    assert.deepEqual(
      cookieCodec.merge(undefined, records)?.cookies?.map(c => [c.domain, c.value]),
      [
        ['example.test', 'host'],
        ['.example.test', 'shared'],
      ],
    )
  })

  test('a rotation of either scope replaces a pair known only from a Cookie header, never beside it', () => {
    const values = (setCookie: string): string[] => {
      const pool = new PersonaSessionPool()
      pool.register('alice', {
        session: { headerType: 'cookie', value: 'sid=imported; theme=dark', adapterUsed: 'import' },
        allowlist: [ORIGIN],
      })
      const clone = pool.clone('alice')!
      clone.applySetCookie(ORIGIN, [setCookie])
      return clone.cookiesFor(ORIGIN).map(c => `${c.name}=${c.value}`)
    }
    for (const attributes of ['Path=/', 'Domain=app.example.test; Path=/'])
      assert.deepEqual(values(`sid=rotated; ${attributes}`).sort(), ['sid=rotated', 'theme=dark'])
    assert.deepEqual(values('sid=; Domain=app.example.test; Path=/; Max-Age=0'), ['theme=dark'])
  })

  test('an IPv6 loopback host keeps its cookies in both jars', () => {
    const loopback = new URL('http://[::1]:3000/')
    const [record] = cookieCodec.readSetCookie(responseHeaders('sid=v6; Path=/; Secure'), loopback)
    assert.equal(record?.value, 'v6')
    assert.deepEqual(sentTo(jarOf(loopback, 'sid=v6; Path=/'), loopback.href), { sid: 'v6' })
  })
})

describe('Set-Cookie wire lines', () => {
  test('a comma fold splits before a bracketed name in both jars, never inside a date or a quoted value', () => {
    const folded = 'a=1; Expires=Wed, 21 Oct 2099 07:28:00 GMT, app[session]=v2; HttpOnly'
    assert.deepEqual(custodySetCookieLines(folded), [
      'a=1; Expires=Wed, 21 Oct 2099 07:28:00 GMT',
      'app[session]=v2; HttpOnly',
    ])
    assert.deepEqual(sentTo(jarOf(APP, folded), `${ORIGIN}/`), { a: '1', 'app[session]': 'v2' })
    assert.deepEqual(
      cookieCodec.readSetCookie(responseHeaders(folded), APP).map(c => c.name),
      ['a', 'app[session]'],
    )
    for (const whole of [
      'a="x, b[c]=1"; Path=/',
      'a=x,b[c]=1; Path=/',
      'a=x, y; Path=/',
      'prefs={"k":1, "x=y":2}',
    ])
      assert.deepEqual(custodySetCookieLines(whole), [whole])
    assert.deepEqual(custodySetCookieLines(['a=1', 'b=2\nc[d]=3']), ['a=1', 'b=2', 'c[d]=3'])
    assert.deepEqual(custodySetCookieLines(undefined), [])
  })

  test('a Secure cookie folded behind another is still named as dropped over plain HTTP', () => {
    const exchange = {
      url: 'http://app.example.test/login',
      responseHeaders: { 'set-cookie': 'theme=dark, app[session]=v; Secure' },
    } as unknown as CapturedExchange
    assert.deepEqual(droppedSecureCookieOrigins([exchange]), ['http://app.example.test'])
  })

  test('Path=/app/ stays verbatim: it reaches /app/x, not /app, and outranks /app', () => {
    const jar = jarOf(APP, 'sid=slash; Path=/app/')
    assert.deepEqual(sentTo(jar, `${ORIGIN}/app/x`), { sid: 'slash' })
    assert.deepEqual(sentTo(jar, `${ORIGIN}/app`), {})
    const both = jarOf(APP, 'sid=slash; Path=/app/', 'sid=bare; Path=/app')
    assert.equal(both.size, 2)
    assert.deepEqual(sentTo(both, `${ORIGIN}/app/x`), { sid: 'slash' })
    assert.deepEqual(sentTo(both, `${ORIGIN}/app`), { sid: 'bare' })
  })
})

describe('epoch-ms expiry', () => {
  test('a year-9999 or unbounded Max-Age cookie reaches the page with an expiry Playwright accepts', () => {
    for (const attribute of [
      'Expires=Fri, 31 Dec 9999 23:59:59 GMT',
      'Max-Age=99999999999999',
      `Max-Age=${'9'.repeat(400)}`,
    ]) {
      const jar = jarOf(APP, `XSRF-TOKEN=token; Path=/; ${attribute}`)
      const [mirrored] = pageReadableCookiesOf(jar.values(), APP)
      assert.deepEqual(mirrored?.lifetime, { kind: 'until', at: YEAR_9999_S * 1000 }, attribute)
      assert.equal(
        pageCookieOf(mirrored!, requireCanonicalOrigin(ORIGIN))?.expires,
        YEAR_9999_S,
        attribute,
      )
    }
  })

  test('a near expiry keeps its second, and an expired cookie is never mirrored', () => {
    const jar = jarOf(APP, 'near=1; Path=/; Max-Age=3600')
    const [near] = pageReadableCookiesOf(jar.values(), APP)
    const [entry] = jar.values()
    assert.deepEqual(near?.lifetime, entry!.cookie.lifetime)
    const { lifetime } = entry!.cookie
    assert.ok(lifetime.kind === 'until')
    assert.equal(
      pageCookieOf(near!, requireCanonicalOrigin(ORIGIN))?.expires,
      Math.floor(lifetime.at / 1000),
    )
    const past = { kind: 'until', at: epochMs(Date.now() - 1)! } as const
    const expired = { ...entry!, cookie: { ...entry!.cookie, lifetime: past } }
    assert.deepEqual(pageReadableCookiesOf([expired], APP), [])
  })
})

describe('no silent size cut', () => {
  test('a JWT over 8 KB is still JWT-shaped; long non-JWT text is not', () => {
    const segment = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')
    const claims = { sub: 'alice', groups: 'g'.repeat(12_000) }
    assert.equal(isJwtShaped(`${segment({ alg: 'RS256' })}.${segment(claims)}.signature`), true)
    assert.equal(isJwtShaped(`eyJ${'a'.repeat(12_000)}`), false)
  })

  test('web storage with more than 128 entries is captured whole', () => {
    const localStorage = Array.from({ length: 160 }, (_, i) => ({
      name: `key_${i}`,
      value: `value_${i}`,
    }))
    const captured = storageByOriginInScope(
      { cookies: [], origins: [{ origin: ORIGIN, localStorage }] },
      [ORIGIN],
    )
    assert.deepEqual(
      captured.get(ORIGIN)?.localStorage,
      Object.fromEntries(localStorage.map(({ name, value }) => [name, value])),
    )
  })
})
