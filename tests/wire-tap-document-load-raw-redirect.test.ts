/**
 * pmr-cdfac226e205: every document hop joins RAW-to-RAW. The broker redacts both the exchange's `pathAndQuery` and its
 * `respHeaders.location` (`?code=…` → `?code=[redacted]`), while Chromium follows the RAW `Location` the WireTap
 * fulfilled it with. A 3xx to a credential-shaped target (OAuth callback code, reset token) must still chain to the
 * next brokered navigation, which the WireTap bound at its raw request target.
 *
 * H1-1: the hop Chromium follows is itself brokered (`wire-tap-native-hops.ts`), so it carries the persona's `HttpOnly`
 * cookies and the ones the redirecting answer set. A page that refuses the persona stays refused (0 FP).
 */
import assert from 'node:assert/strict'
import type { ServerResponse } from 'node:http'
import { describe, test } from 'node:test'
import {
  bindDocumentNavigation,
  documentLoadOf,
} from '../src/server/boundary/browser/browser-session-hydration.ts'
import type { BrokerExchangeResult } from '../src/server/boundary/transport/broker.ts'
import { loopbackLivePages, VAULT_COOKIE, type AppHit } from './helpers/loopback-live-pages.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const APP = 'http://127.0.0.1:4100'

/** A brokered document exchange as the broker projects it (redacted views) bound at its raw WireTap facts. */
function documentNav(
  projected: { pathAndQuery: string; status: number; location?: string },
  raw: { target: string; redirect: string | null },
): BrokerExchangeResult {
  const e = {
    ...{ method: 'GET', origin: APP, finalOrigin: APP, redirectOrigins: [APP] },
    ...{ pathAndQuery: projected.pathAndQuery, status: projected.status, reqHeaders: {} },
    respHeaders: projected.location === undefined ? {} : { location: projected.location },
  } as unknown as BrokerExchangeResult
  const target = new URL(raw.target, APP)
  bindDocumentNavigation(
    e,
    { kind: 'top_level_document', method: 'GET' },
    target,
    raw.redirect === null ? null : new URL(raw.redirect, target),
  )
  return e
}

describe('documentLoad raw redirect custody', () => {
  test('a 3xx to a credential-shaped Location chains to the raw-bound next hop', () => {
    const exchanges = [
      documentNav(
        { pathAndQuery: '/login', status: 302, location: '/cb?code=[redacted]&state=s1' },
        { target: '/login', redirect: '/cb?code=abcdef123456&state=s1' },
      ),
      documentNav(
        { pathAndQuery: '/cb?code=[redacted]&state=s1', status: 302, location: '/home' },
        { target: '/cb?code=abcdef123456&state=s1', redirect: '/home' },
      ),
      documentNav({ pathAndQuery: '/home', status: 200 }, { target: '/home', redirect: null }),
    ]
    const r = documentLoadOf(exchanges, { method: 'GET', url: new URL(`${APP}/login`) }, s => s)
    assert.equal(r?.status, 200)
    assert.equal(r?.finalUrl, `${APP}/home`)
    assert.deepEqual(
      r?.hops.map(h => h.status),
      [302, 302, 200],
    )
  })

  test('a 3xx the WireTap refused to pass on (no raw redirect bound) ends the walk at the 3xx', () => {
    const exchanges = [
      documentNav(
        { pathAndQuery: '/go', status: 302, location: '/home' },
        { target: '/go', redirect: null },
      ),
      documentNav({ pathAndQuery: '/home', status: 200 }, { target: '/home', redirect: null }),
    ]
    const r = documentLoadOf(exchanges, { method: 'GET', url: new URL(`${APP}/go`) }, s => s)
    assert.equal(r?.status, 302)
    assert.equal(r?.hops.length, 1)
  })
})

const FLASH = 'flash=noteCreatedFlash77'
const carriesSession = (hit: AppHit): boolean =>
  hit.cookie.includes(VAULT_COOKIE) && hit.cookie.includes(FLASH)

/** `POST /notes` sets an `HttpOnly` cookie and answers `status` to `/notes/7`; `admits` decides who may read that note. */
const notesApp =
  (status: number, admits: (hit: AppHit) => boolean) =>
  (hit: AppHit, res: ServerResponse): void => {
    const page = (code: number, body: string): void =>
      void res.writeHead(code, { 'content-type': 'text/html' }).end(`<!doctype html>${body}`)
    if (hit.path === '/notes') {
      const setCookie = `${FLASH}; Path=/; HttpOnly`
      return void res.writeHead(status, { location: '/notes/7', 'set-cookie': setCookie }).end()
    }
    if (hit.path === '/notes/7')
      return admits(hit) ? page(200, '<h1>Note 7</h1>') : page(403, '<h1>Forbidden</h1>')
    const fields = '<input name=title value=hello><button id=save>Save</button>'
    page(200, `<form method=post action=/notes>${fields}</form>`)
  }

describe('a followed document redirect is brokered (real Chromium, loopback app)', () => {
  const submit = async (
    app: NonNullable<Awaited<ReturnType<typeof loopbackLivePages>>>,
  ): Promise<{ heading: string; hops: (string | number)[][] }> => {
    const live = await app.open()
    try {
      await live.goto(`${app.origin}/new`)
      await live.locator('#save').click()
      await live.waitForURL('**/notes/7')
      const heading = (await live.locator('h1').textContent()) ?? ''
      const witness = live.navCustody.execWitness()
      if (witness.kind !== 'armed') return assert.fail('lease must be armed')
      const load = (await witness.seal()).windows[0]?.documents.at(-1)
      const hops = load?.wire.hops.map(h => [h.url.replace(app.origin, ''), h.status]) ?? []
      return { heading, hops }
    } finally {
      await live.close()
    }
  }

  test('TP: POST /notes -> 303 /notes/7 keeps the vault cookie and the cookie the 303 set', async t => {
    const app = await loopbackLivePages(t, notesApp(303, carriesSession))
    if (app === null) return
    const { heading, hops } = await submit(app)
    assert.equal(heading, 'Note 7')
    assert.deepEqual(hops, [
      ['/notes', 303],
      ['/notes/7', 200],
    ])
    assert.deepEqual(
      app.hits.map(h => [h.method, h.path, h.body]),
      [
        ['GET', '/new', ''],
        ['POST', '/notes', 'title=hello'],
        ['GET', '/notes/7', ''],
      ],
      'every hop reaches the app exactly once',
    )
  })

  test('a bearer token rides no hop of a followed document redirect', async t => {
    const token = 'loopbackBearerOnlyToken42'
    const bearer = { authKind: 'bearer', headerName: null, secret: token } as const
    const app = await loopbackLivePages(
      t,
      notesApp(303, hit => hit.headers.authorization !== undefined),
      bearer,
    )
    if (app === null) return
    const { heading, hops } = await submit(app)
    assert.equal(heading, 'Forbidden')
    assert.deepEqual(hops.at(-1), ['/notes/7', 403])
    assert.deepEqual(
      app.hits.map(h => [h.method, h.path, h.headers.authorization]),
      [
        ['GET', '/new', undefined],
        ['POST', '/notes', undefined],
        ['GET', '/notes/7', undefined],
      ],
    )
  })

  test('a 307 repeats the write with its exact body, and stays authenticated', async t => {
    const app = await loopbackLivePages(t, notesApp(307, carriesSession))
    if (app === null) return
    assert.equal((await submit(app)).heading, 'Note 7')
    const last = app.hits.at(-1)
    assert.deepEqual([last?.method, last?.path, last?.body], ['POST', '/notes/7', 'title=hello'])
  })

  test('contexts of one Chromium following the same URL at once each get their own hop', async t => {
    const app = await loopbackLivePages(t, notesApp(303, carriesSession))
    if (app === null) return
    const runs = await Promise.all([submit(app), submit(app), submit(app)])
    assert.deepEqual(
      runs.map(r => r.hops.length),
      [2, 2, 2],
    )
    assert.equal(app.hits.filter(h => h.path === '/notes/7' && carriesSession(h)).length, 3)
  })

  test('clean twin: app-b refuses the note with a 403, and the chain ends on that 403 (0 FP)', async t => {
    const appB = await loopbackLivePages(
      t,
      notesApp(303, () => false),
    )
    if (appB === null) return
    const { heading, hops } = await submit(appB)
    assert.equal(heading, 'Forbidden')
    assert.deepEqual(hops.at(-1), ['/notes/7', 403])
    assert.ok(
      carriesSession(appB.hits.at(-1)!),
      'refused as the persona, never as an anonymous hop',
    )
  })
})
