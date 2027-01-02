/**
 * `openCrossSiteLiveOrigin(...).newPage(persona)` fails closed on a known custody gap (post-merge P0 pmr-cf06da4ea6a5):
 * a persona the grant does not custody, or one whose cookies strict seeding dropped entirely, never opens a
 * cookie-less page that downstream labels authenticated. Hermetic: loopback origin server, stub Chromium.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'

import { openCrossSiteLiveOrigin } from '../src/server/boundary/browser/cross-site-browser-session.ts'
import type { PlaywrightBrowser } from '../src/server/boundary/browser/launch.ts'
import type { PersonaCookieRecord } from '../src/server/boundary/custody/vault-bundle.ts'
import { type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import { realGrant } from './helpers/real-grant.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const TARGET = 'http://127.0.0.1:9'
const CUSTODY_GAP =
  /cross_site_(no_seedable_cookies|persona_not_in_grant|cookie_samesite_unattested)/

/** The grant of a run whose one account, if any, signed in and was left with `cookie`. */
const grantWith = (
  t: TestContext,
  cookie?: Pick<PersonaCookieRecord, 'name' | 'sameSite' | 'issuedSameSite'>,
): Grant => {
  const signedIn = cookie && {
    cookies: [{ value: 'v', domain: '127.0.0.1', path: '/', ...cookie }],
  }
  const personas = signedIn ? [{ handle: 'owner', authKind: 'login', signedIn } as const] : []
  return realGrant(t, { origins: [TARGET], personas }).grant
}

async function withOrigin(
  grant: Grant,
  run: (newPage: (persona: string | null) => Promise<unknown>) => Promise<void>,
): Promise<void> {
  const controller = new AbortController()
  const browser = { close: async () => undefined } as unknown as PlaywrightBrowser
  const opened = await openCrossSiteLiveOrigin(
    {
      targetOrigin: TARGET,
      universe: CANONICAL_LOGIN,
      cookieSource: { kind: 'persona_baseline' },
      upstreams: new Map(),
      custody: { kind: 'read_only' },
      signal: controller.signal,
    },
    grant,
    new RequestBroker(),
    async () => browser,
  )
  assert.equal(opened.kind, 'open')
  if (opened.kind !== 'open') return
  try {
    await run(persona => opened.newPage(persona, controller.signal, { kind: 'unarmed' }))
  } finally {
    await opened.close()
  }
}

describe('openCrossSiteLiveOrigin newPage persona custody', () => {
  test('a persona missing from grant.personas is refused, never a cookie-less authenticated page', async t => {
    await withOrigin(grantWith(t), async newPage => {
      await assert.rejects(newPage('ghost'), /cross_site_persona_not_in_grant: "ghost"/)
    })
  })

  test('a persona whose every cookie strict seeding dropped is refused with the dropped list', async t => {
    const grant = grantWith(t, { name: 'sid', sameSite: 'None' })
    await withOrigin(grant, async newPage => {
      await assert.rejects(
        newPage('owner'),
        /cross_site_no_seedable_cookies: sid\(samesite_none_without_secure\)/,
      )
    })
  })

  test('a persona whose every cookie the host never saw issued is refused by cookie name', async t => {
    await withOrigin(grantWith(t, { name: 'sid', sameSite: 'Lax' }), async newPage => {
      await assert.rejects(
        newPage('owner'),
        /cross_site_cookie_samesite_unattested: .*\bsid of "owner"/,
      )
    })
  })

  test('control: a seedable persona and the anonymous page pass the custody guard', async t => {
    const grant = grantWith(t, { name: 'sid', sameSite: 'Lax', issuedSameSite: 'Lax' })
    await withOrigin(grant, async newPage => {
      // The stub browser cannot open a context: any failure past the guard is not a custody refusal.
      for (const persona of ['owner', null]) {
        await assert.rejects(newPage(persona), (err: unknown) => {
          assert.ok(err instanceof Error)
          assert.doesNotMatch(err.message, CUSTODY_GAP)
          return true
        })
      }
    })
  })
})
