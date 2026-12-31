/**
 * Which cookies ride a request another site's page makes, on the broker's side (`BrokerHttpRequest.hostCrossSite`), and
 * the host's marker cookies that say so (`browser-credentials-mode.ts`). Real broker and loopback app, no Chromium: the
 * comparison with Chromium itself is in `ui/scan-browser-cors-credentials-mode.test.ts`.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import {
  attachedCookiesOf,
  CredentialMarkers,
  markerCookiesOf,
  withoutMarkers,
} from '../src/server/boundary/browser/browser-credentials-mode.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const VALUE = 'crossSiteCookie42'
const TOKEN = 'Bearer crossSiteToken42'
const LEVELS = ['Strict', 'Lax', 'None', 'omitted'] as const
const HELD = [
  ...LEVELS.map(level => ({
    ...{ name: `held_${level}`, issuedSameSite: level },
    ...(level === 'omitted' ? {} : { sameSite: level }),
    ...(level === 'None' ? { secure: true } : {}),
  })),
  { name: 'held_unrecorded' },
].map(cookie => ({ ...cookie, value: VALUE, domain: '127.0.0.1', path: '/' }))

/** A signed-in persona with a cookie of every `SameSite` level; the app hands out one of each on `/enter`. */
async function signedIn(t: TestContext) {
  const arrivals: { cookies: string[]; authorization: string }[] = []
  const { origin } = await listenDisposable(t, (req, res) => {
    const cookies = (req.headers.cookie ?? '').split('; ').map(pair => pair.split('=', 1)[0]!)
    const { authorization = '' } = req.headers
    arrivals.push({ cookies: cookies.filter(name => name !== '').sort(), authorization })
    const levels = LEVELS.map(level => {
      const attribute = level === 'omitted' ? '' : `; SameSite=${level}`
      return `set_${level}=${VALUE}; Path=/${attribute}${level === 'None' ? '; Secure' : ''}`
    })
    res.writeHead(200, req.url === '/enter' ? { 'set-cookie': levels } : {}).end('ok')
  })
  const viewer = {
    ...{ id: 'p_viewer', handle: 'viewer', roleLabel: 'viewer', tenantRef: 'org-a' },
    ...{ privilege: 'member', originAllowlist: [origin], canaryMarkers: [] },
    ...{ authKind: 'login', headerName: null, secret: '' },
    session: {
      ...{ headerType: 'cookie', adapterUsed: 'browser_session' },
      value: HELD.map(({ name }) => `${name}=${VALUE}`).join('; '),
      bundle: { cookies: HELD, headers: { Authorization: TOKEN } },
    },
  } as unknown as ResolvedPersona
  const grant = makeLabGrant(origin, { tier: 3, personas: new Map([['viewer', viewer]]) }) as Grant
  const broker = new SealedRunBroker({ rejectUnauthorized: false })
  t.after(() => broker.closeTransport())
  const send = async (pathAndQuery: string, hostCrossSite?: BrokerHttpRequest['hostCrossSite']) => {
    await broker.executeHttp(
      {
        ...{ origin, method: 'GET', pathAndQuery, persona: 'viewer', runId: 'run-cross-site' },
        ...{ hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null } },
        ...(hostCrossSite === undefined ? {} : { hostCrossSite }),
      },
      grant,
      AbortSignal.timeout(4_000),
    )
    return arrivals.at(-1)!
  }
  return { send }
}

const held = (...levels: string[]) => levels.map(level => `held_${level}`).sort()

describe('cookies on a request from another site', () => {
  test('a subresource carries `None` cookies only, a followed link `Lax` ones too; the token always', async t => {
    const { send } = await signedIn(t)
    const got = {
      own: await send('/items'),
      subresource: await send('/items', 'subresource'),
      navigation: await send('/items', 'navigation'),
    }
    const authorization = TOKEN
    assert.deepEqual(got, {
      own: { cookies: held(...LEVELS, 'unrecorded'), authorization },
      subresource: { cookies: held('None'), authorization },
      navigation: { cookies: held('None', 'Lax', 'omitted'), authorization },
    })
  })

  test('the answer to a subresource stores `None` cookies only; to a followed link, every one', async t => {
    const setOf = (cookies: string[]) => cookies.filter(name => name.startsWith('set_'))
    const framed = await signedIn(t)
    await framed.send('/enter', 'subresource')
    assert.deepEqual(setOf((await framed.send('/items')).cookies), ['set_None'])
    const linked = await signedIn(t)
    await linked.send('/enter', 'navigation')
    assert.equal(setOf((await linked.send('/items')).cookies).length, LEVELS.length)
    assert.deepEqual(setOf((await linked.send('/items', 'subresource')).cookies), ['set_None'])
  })
})

describe("the host's marker cookies", () => {
  const HOST = 'app-b.test'
  const headerOf = (...levels: string[]) =>
    markerCookiesOf(HOST)
      .filter(({ sameSite }) => levels.includes(sameSite))
      .map(({ name, value }) => `${name}=${value}`)
      .join('; ')
  const request = (headers: Record<string, string>, resourceType = 'xhr') => ({
    ...{ url: () => `https://${HOST}/items`, method: () => 'GET', headers: () => headers },
    ...{ resourceType: () => resourceType, isNavigationRequest: () => false },
    frame: () => ({ url: () => 'https://app-a.test/' }),
    redirectedFrom: () => null,
  })
  const origin = 'https://app-a.test'
  const attached = (cookie: string, type?: string, headers: Record<string, string> = { origin }) =>
    attachedCookiesOf(
      request({ ...headers, ...(cookie === '' ? {} : { cookie }) }, type) as never,
      new URL(`https://${HOST}/items`),
      origin,
    )

  test('say how far the request is from its site, and leave every header read', () => {
    assert.equal(attached(headerOf('Strict', 'Lax', 'None')), 'every')
    assert.equal(attached(headerOf('Lax', 'None')), 'cross_site_navigation')
    assert.equal(attached(headerOf('None')), 'cross_site')
    assert.equal(attached(''), 'none')
    assert.equal(attached('m1s=1; theme=dark'), 'none', 'a cookie of the app is no marker')
    // A `fetch` that names no origin reads in `no-cors` mode, where Chromium shows cookies it may leave out.
    assert.equal(attached(headerOf('Strict', 'Lax', 'None'), 'fetch', {}), 'none')
    assert.equal(attached(headerOf('Strict', 'Lax', 'None'), 'fetch'), 'every')
    const cookie = `theme=dark; ${headerOf('Strict', 'None')}`
    assert.deepEqual(withoutMarkers({ accept: '*/*', cookie }), {
      accept: '*/*',
      cookie: 'theme=dark',
    })
    assert.deepEqual(withoutMarkers({ Cookie: headerOf('None') }), {})
  })

  async function marked() {
    const jar = new Set<string>()
    const markers = new CredentialMarkers()
    await markers.mark(
      {
        addCookies: async cookies => cookies.forEach(({ name }) => jar.add(name)),
        clearCookies: async filter => void jar.delete(filter?.name ?? ''),
      },
      {
        canRead: (o: string) => o !== 'https://app-c.test',
        scopePolicy: { targetOrigins: [`https://${HOST}`, 'https://app-c.test'] },
      } as unknown as Grant,
    )
    return { jar, markers }
  }
  const socket = new URL(`https://${HOST}/socket`)
  const forward = (kind: string, url = socket) => ({ kind, url }) as never

  test('are away while a socket dials, one socket of a host at a time, and back once the proxy saw it', async () => {
    const { jar, markers } = await marked()
    assert.equal(jar.size, 3)
    await markers.putAway(socket)
    assert.equal(jar.size, 0)
    const second = markers.putAway(socket)
    markers.admitForward(forward('tunnel'))
    const release = await second
    assert.equal(jar.size, 0, 'the second socket dials without them too')
    // A request paused meanwhile is asked again, once every dial is over.
    const again = markers.mustAskAgain(request({ origin }) as never)
    release()
    assert.equal(await again, true)
    assert.equal(jar.size, 3)
    assert.equal(
      await markers.mustAskAgain(request({ cookie: headerOf('Strict') }) as never),
      false,
    )
    assert.equal(await markers.mustAskAgain(request({}, 'document') as never), false)
  })

  test('never pass the proxy: it admits the dial of a relayed socket and nothing else to a marked host', async () => {
    const { markers } = await marked()
    assert.throws(() => markers.admitForward(forward('tunnel')), /unrelayed_hop_refused/)
    await markers.putAway(socket)
    assert.throws(() => markers.admitForward(forward('request')), /unrelayed_hop_refused/)
    const otherPort = new URL(`https://${HOST}:8443/`)
    assert.throws(() => markers.admitForward(forward('tunnel', otherPort)), /unrelayed_hop_refused/)
    markers.admitForward(forward('tunnel'))
    assert.throws(() => markers.admitForward(forward('tunnel')), /unrelayed_hop_refused/)
    markers.admitForward(forward('tunnel', new URL('https://app-c.test/')))
  })
})
