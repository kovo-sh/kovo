/**
 * CORS browser witness seeding from a static cookie-file persona (no minted `session`): the operator `Cookie` credential
 * becomes host-only Chromium seed cookies for an allowlisted target origin instead of `cors_probe_persona_no_browser_cookies`,
 * a cookie with no recorded `SameSite` is seeded as Chromium's `Lax` default (never `None`), recorded `SameSite=None;
 * Secure` attributes survive, and `--dry-run` names an unavailable CORS browser witness. Hermetic: the Chromium launcher
 * is a recording fake (no browser, no target request).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  type CorsPersonaCustody,
  type CorsProbeBrowser,
  createPersonaCorsReader,
  type PersonaCorsReadTarget,
} from '../src/server/boundary/browser/cors-read-probe.ts'
import type { BrowserSeedCookie } from '../src/server/boundary/browser/scoped-browser.ts'
import type { PersonaCookieRecord } from '../src/server/boundary/custody/vault-bundle.ts'
import type { ProveBrowserPort } from '../src/server/verify/coding-prove/prove-browser.ts'
import { corsBrowserWitnessDryRunLines } from '../src/server/verify/coding-prove/prove-dry-run.ts'

const TARGET_ORIGIN = 'http://127.0.0.1:9'
const CANARY = 'https://kovo-cors-5eed0c0ffee2.invalid'
const PERSONA = 'principal_b'

const target = (): PersonaCorsReadTarget => ({
  canaryOrigin: CANARY,
  targetUrl: `${TARGET_ORIGIN}/api/me`,
  method: 'GET',
  signal: AbortSignal.timeout(4_000),
})

/** A recording Chromium fake: captures every `addCookies` batch; the page read is always refused. */
function fakeChromium() {
  const seeded: BrowserSeedCookie[][] = []
  let launches = 0
  const browser: CorsProbeBrowser = {
    newContext: async () => ({
      addCookies: async cookies => void seeded.push(cookies),
      grantPermissions: async () => undefined,
      route: async () => undefined,
      unrouteAll: async () => undefined,
      newPage: async () => ({
        goto: async () => null,
        evaluate: async <T>() =>
          ({ ok: false, detail: 'fake_chromium_read_refused' }) as unknown as T,
      }),
      close: async () => undefined,
    }),
    close: async () => undefined,
  }
  return {
    seeded,
    launches: () => launches,
    launch: async () => (launches++, browser),
  }
}

function staticCookiePersona(secret: string, originAllowlist: string[]): CorsPersonaCustody {
  return new Map([
    [PERSONA, { authKind: 'cookie' as const, secret, originAllowlist, session: null }],
  ])
}

function bundlePersona(cookie: PersonaCookieRecord): CorsPersonaCustody {
  const session = {
    headerType: 'cookie' as const,
    value: `${cookie.name}=${cookie.value}`,
    adapterUsed: 'test',
    bundle: { cookies: [cookie] },
  }
  return new Map([
    [
      PERSONA,
      { authKind: 'login' as const, secret: 'pw', originAllowlist: [TARGET_ORIGIN], session },
    ],
  ])
}

describe('CORS read probe: static cookie-file persona seeding', () => {
  test('static Cookie credential seeds host-only Lax cookies for an allowlisted target origin', async () => {
    const chromium = fakeChromium()
    const read = createPersonaCorsReader(
      staticCookiePersona('sid=sess-b-1; csrftoken=tok-b-2', [TARGET_ORIGIN]),
      { launch: chromium.launch },
    )
    const outcome = await read(PERSONA, target())
    assert.deepEqual(outcome, {
      kind: 'blocked',
      detail: 'fake_chromium_read_refused',
      seededCookies: 2,
    })
    assert.equal(chromium.launches(), 1)
    assert.deepEqual(chromium.seeded, [
      [
        {
          name: 'sid',
          value: 'sess-b-1',
          domain: '127.0.0.1',
          path: '/',
          secure: false,
          sameSite: 'Lax',
        },
        {
          name: 'csrftoken',
          value: 'tok-b-2',
          domain: '127.0.0.1',
          path: '/',
          secure: false,
          sameSite: 'Lax',
        },
      ],
    ])
  })

  test('a target origin outside the static persona originAllowlist seeds nothing and never launches', async () => {
    const chromium = fakeChromium()
    const read = createPersonaCorsReader(
      staticCookiePersona('sid=sess-b-1', ['http://127.0.0.1:10']),
      { launch: chromium.launch },
    )
    assert.deepEqual(await read(PERSONA, target()), {
      kind: 'unavailable',
      reason: 'cors_probe_persona_no_browser_cookies',
    })
    assert.equal(chromium.launches(), 0)
  })

  test('a non-cookie static persona (bearer) has no browser cookie and never launches', async () => {
    const chromium = fakeChromium()
    const custody: CorsPersonaCustody = new Map([
      [
        PERSONA,
        {
          authKind: 'bearer' as const,
          secret: 'tok',
          originAllowlist: [TARGET_ORIGIN],
          session: null,
        },
      ],
    ])
    const read = createPersonaCorsReader(custody, { launch: chromium.launch })
    assert.deepEqual(await read(PERSONA, target()), {
      kind: 'unavailable',
      reason: 'cors_probe_persona_no_browser_cookies',
    })
    assert.equal(chromium.launches(), 0)
  })

  test('an issued cookie with no recorded SameSite is seeded Lax, never None', async () => {
    const chromium = fakeChromium()
    const cookie = {
      name: 'sid',
      value: 'sess-b-3',
      domain: '127.0.0.1',
      path: '/',
      httpOnly: true,
    }
    const read = createPersonaCorsReader(bundlePersona(cookie), { launch: chromium.launch })
    await read(PERSONA, target())
    const seeds = chromium.seeded.flat()
    assert.equal(seeds.length, 1)
    assert.equal(seeds[0]!.sameSite, 'Lax')
    assert.ok(seeds.every(c => c.sameSite !== 'None'))
  })

  test('a recorded SameSite=None; Secure cookie keeps its attributes', async () => {
    const chromium = fakeChromium()
    const cookie: PersonaCookieRecord = {
      name: 'sid',
      value: 'sess-b-4',
      domain: '127.0.0.1',
      path: '/',
      httpOnly: true,
      secure: true,
      sameSite: 'None',
    }
    const read = createPersonaCorsReader(bundlePersona(cookie), { launch: chromium.launch })
    await read(PERSONA, target())
    assert.deepEqual(chromium.seeded, [[{ ...cookie }]])
  })
})

describe('--dry-run CORS browser witness capability', () => {
  const unusedRound = (): ProveBrowserPort => {
    throw new Error('the dry run never opens a browser round')
  }
  const corsCall = { oracle: 'header_contract', mode: 'cors_credentialed_read', script: '' }

  test('an unavailable run browser or cross-origin read port is reported with its host reason', () => {
    const noBrowser = corsBrowserWitnessDryRunLines(
      { kind: 'unavailable', reason: 'seam_browser_absent' },
      corsCall,
    )
    assert.equal(noBrowser.length, 1)
    assert.match(
      noBrowser[0]!,
      /cors_credentialed_read browser witness: unavailable \(seam_browser_absent\)/,
    )
    const noCustody = corsBrowserWitnessDryRunLines(
      {
        kind: 'bound',
        forRound: unusedRound,
        crossOriginRead: { kind: 'unavailable', reason: 'seam_persona_custody_absent' },
      },
      { oracle: 'cors_credentialed_read', script: '' },
    )
    assert.match(noCustody[0] ?? '', /unavailable \(seam_persona_custody_absent\)/)
  })

  test('a bound port names its cookie sources; non-CORS calls carry no capability line', () => {
    const bound = corsBrowserWitnessDryRunLines(
      {
        kind: 'bound',
        forRound: unusedRound,
        crossOriginRead: { kind: 'bound', read: async () => assert.fail('dry run never reads') },
      },
      corsCall,
    )
    assert.match(
      bound[0] ?? '',
      /browser witness: bound; .*static Cookie credential \(no recorded SameSite => Lax\)/,
    )
    const unavailable = { kind: 'unavailable' as const, reason: 'seam_browser_absent' }
    assert.deepEqual(
      corsBrowserWitnessDryRunLines(unavailable, { oracle: 'open_redirect', script: '' }),
      [],
    )
    assert.deepEqual(
      corsBrowserWitnessDryRunLines(unavailable, {
        oracle: 'header_contract',
        mode: 'open_redirect',
        script: '',
      }),
      [],
    )
    assert.deepEqual(corsBrowserWitnessDryRunLines(unavailable, { oracle: 'bola', script: '' }), [])
  })
})
