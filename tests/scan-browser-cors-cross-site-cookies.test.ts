/**
 * Which cookies ride a request another site's page makes, on the broker's side (`BrokerHttpRequest.hostCrossSite`), and
 * the host's marker cookies that say so (`browser-credentials-mode.ts`). Real broker and loopback app, no Chromium: the
 * comparison with Chromium itself is in `ui/scan-browser-cors-credentials-mode.test.ts`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import {
  attachedCookiesOf,
  CredentialMarkers,
  markerCookiesOf,
  withoutMarkers,
} from '../src/server/boundary/browser/browser-credentials-mode.ts'
import { CookiesUnknown } from '../src/server/boundary/browser/cors-fulfill-parity.ts'
import { custodyHeaderMap } from '../src/server/boundary/custody/vault-bundle.ts'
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
    if (req.url === '/refused') return void res.writeHead(403).end('no')
    if (req.url === '/fresh') {
      const lines = [`fresh=${FRESH}; Path=/; SameSite=Lax`]
      return void res.writeHead(200, { 'set-cookie': lines }).end(`started ${FRESH} for you`)
    }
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
  const exchange = (pathAndQuery: string, hostCrossSite?: BrokerHttpRequest['hostCrossSite']) =>
    broker.executeHttp(
      {
        ...{ origin, method: 'GET', pathAndQuery, persona: 'viewer', runId: 'run-cross-site' },
        ...{
          session: 'jar-cross-site',
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null },
        },
        ...(hostCrossSite === undefined ? {} : { hostCrossSite }),
      },
      grant,
      AbortSignal.timeout(4_000),
    )
  const send = async (...hop: Parameters<typeof exchange>) => {
    await exchange(...hop)
    return arrivals.at(-1)!
  }
  return { send, exchange }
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

  test('one that left a cookie out proves nothing about the session, nor what its jar sends', async t => {
    const { exchange } = await signedIn(t)
    const facts = async (hostCrossSite?: BrokerHttpRequest['hostCrossSite']) => {
      const refused = await exchange('/refused', hostCrossSite)
      const read = await exchange('/items', hostCrossSite)
      assert.deepEqual([refused.status, read.status, read.sessionDoubt], [403, 200, undefined])
      return [refused.sessionDoubt, read.jarLineage?.kind, read.jarSnapshot !== undefined]
    }
    assert.deepEqual(await facts(), [undefined, 'attested', true])
    // The token rode, so a refusal is the persona's; what the jar sent is still not all of it.
    assert.deepEqual(await facts('subresource'), [undefined, 'unattested', false])
  })

  test('the value of a cookie it may not store is masked in its answer like that of a stored one', async t => {
    for (const reach of ['navigation', 'subresource'] as const) {
      const { exchange } = await signedIn(t)
      const { body } = await exchange('/fresh', reach)
      assert.match(body, /^started .* for you$/)
      assert.ok(!body.includes(FRESH), `${reach}: ${body}`)
    }
  })
})

const FRESH = 'crossSiteFresh7Kq'

/** One hop to an app where only the renewed login (`…2`) is signed in, for a persona with `cookies` and maybe a token. */
async function expired(
  t: TestContext,
  login: {
    readonly cookies: readonly { name: string; sameSite: string }[]
    readonly token: boolean
  },
  hostCrossSite: BrokerHttpRequest['hostCrossSite'],
) {
  const arrivals: string[] = []
  const { origin } = await listenDisposable(t, (req, res) => {
    const { cookie = '', authorization = '' } = req.headers
    arrivals.push([authorization, cookie].filter(part => part !== '').join(' + '))
    const known = login.token ? authorization === 'Bearer renewed2' : cookie.includes('renewed2')
    res.writeHead(known ? 200 : 401).end('answer')
  })
  const sessionOf = (value: string) => ({
    ...{ headerType: 'cookie', adapterUsed: 'browser_session' },
    value: login.cookies.map(({ name }) => `${name}=${value}`).join('; '),
    bundle: {
      cookies: login.cookies.map(({ name, sameSite }) => ({
        ...{ name, value, sameSite, issuedSameSite: sameSite, secure: sameSite === 'None' },
        ...{ domain: '127.0.0.1', path: '/' },
      })),
      headers: login.token ? { Authorization: `Bearer ${value}` } : {},
    },
  })
  const dir = mkdtempSync(join(tmpdir(), 'kccs-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const sessionPath = join(dir, 'session.json')
  const viewer = {
    ...{ id: 'p_viewer', handle: 'viewer', roleLabel: 'viewer', tenantRef: 'org-a' },
    ...{ privilege: 'member', originAllowlist: [origin], canaryMarkers: [], sessionPath },
    ...{ authKind: 'login', headerName: null, secret: '', session: sessionOf('expired1') },
  } as unknown as ResolvedPersona
  const grant = makeLabGrant(origin, { tier: 3, personas: new Map([['viewer', viewer]]) }) as Grant
  const broker = new SealedRunBroker({ rejectUnauthorized: false })
  t.after(() => broker.closeTransport())
  let renewals = 0
  broker.setReauth(async () => {
    renewals += 1
    writeFileSync(sessionPath, JSON.stringify(sessionOf('renewed2')), { mode: 0o600 })
    return { kind: 'refreshed' }
  })
  const { status, sessionDoubt } = await broker.executeHttp(
    {
      ...{ origin, method: 'GET', pathAndQuery: '/items', persona: 'viewer', runId: 'run-expired' },
      ...{ hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null } },
      ...{ hostCrossSite },
    },
    grant,
    AbortSignal.timeout(4_000),
  )
  return { status, renewals, arrivals, sessionDoubt }
}

describe('an expired login on a request from another site', () => {
  const sid = { name: 'sid', sameSite: 'None' }
  const strict = { name: 'own', sameSite: 'Strict' }

  test('is renewed when its token or every cookie rode', async t => {
    assert.deepEqual(await expired(t, { cookies: [strict], token: true }, 'subresource'), {
      ...{
        status: 200,
        sessionDoubt: undefined,
        renewals: 1,
        arrivals: ['Bearer expired1', 'Bearer renewed2'],
      },
    })
    assert.deepEqual(await expired(t, { cookies: [sid], token: false }, 'subresource'), {
      ...{
        status: 200,
        sessionDoubt: undefined,
        renewals: 1,
        arrivals: ['sid=expired1', 'sid=renewed2'],
      },
    })
  })

  test('is left alone when a cookie stayed out: that one may be the session', async t => {
    assert.deepEqual(await expired(t, { cookies: [sid, strict], token: false }, 'subresource'), {
      ...{ status: 401, sessionDoubt: true, renewals: 0, arrivals: ['sid=expired1'] },
    })
  })
})

describe('a session cookie the app renews in its answer to a window from another site', () => {
  /**
   * What the app gets from `viewer`, and whose the host says it is, on the callback and the last own request, after
   * `reach` was answered with a renewed `sid` (`undefined`: an ordinary own request). `/again` renews it once more.
   */
  async function visitedBy(
    t: TestContext,
    reach: 'navigation' | 'post_navigation' | undefined,
    login: {
      readonly sameSite: 'Strict' | 'Lax'
      readonly token: boolean
      /** Where the cookie belongs, and the headers that name the persona's tenant on every request. */
      readonly path?: string
      readonly routingHeaders?: Readonly<Record<string, string>>
    },
    after: readonly string[] = ['/items'],
  ) {
    const { sameSite, path = '/', routingHeaders = {} } = login
    const arrivals: string[] = []
    const { origin } = await listenDisposable(t, (req, res) => {
      const { cookie = '', authorization = '' } = req.headers
      arrivals.push([authorization, cookie].filter(part => part !== '').join(' + '))
      const value = { '/callback': 'renewed2', '/again': 'renewed3' }[req.url ?? '']
      const line = `sid=${value}; Path=${path}; HttpOnly; SameSite=${sameSite}`
      res.writeHead(200, value === undefined ? {} : { 'set-cookie': [line] }).end('ok')
    })
    const sid = { name: 'sid', value: 'first1', sameSite, issuedSameSite: sameSite }
    const viewer = {
      ...{ id: 'p_viewer', handle: 'viewer', roleLabel: 'viewer', tenantRef: 'org-a' },
      ...{ privilege: 'member', originAllowlist: [origin], canaryMarkers: [] },
      ...{ authKind: 'login', headerName: null, secret: '' },
      routingHeaders: custodyHeaderMap(routingHeaders),
      session: {
        ...{ headerType: 'cookie', adapterUsed: 'browser_session', value: 'sid=first1' },
        bundle: {
          cookies: [{ ...sid, domain: '127.0.0.1', path }],
          headers: login.token ? { Authorization: TOKEN } : {},
        },
      },
    } as unknown as ResolvedPersona
    const personas = new Map([['viewer', viewer]])
    const grant = makeLabGrant(origin, { tier: 3, personas }) as Grant
    const broker = new SealedRunBroker({ rejectUnauthorized: false })
    t.after(() => broker.closeTransport())
    const send = (pathAndQuery: string, extra: Partial<BrokerHttpRequest> = {}) =>
      broker.executeHttp(
        {
          ...{ origin, method: 'GET', pathAndQuery, persona: 'viewer', runId: 'run-renewed' },
          ...{ hopCustody: 'host_choreography', session: 'jar-renewed' },
          egress: { plane: 'script_http', roundId: null },
          ...extra,
        } as BrokerHttpRequest,
        grant,
        AbortSignal.timeout(4_000),
      )
    await send('/callback', reach === undefined ? {} : { hostCrossSite: reach })
    const answered = arrivals.at(-1)
    let last = await send(after[0]!)
    for (const path of after.slice(1)) last = await send(path)
    return { arrivals: [answered, arrivals.at(-1)], identity: last.armIdentity }
  }

  const renewedBy = async (...args: Parameters<typeof visitedBy>) =>
    (await visitedBy(...args)).arrivals

  /** Whose the host says the `sid` of the last request is. */
  const holderOf = ({ identity }: Awaited<ReturnType<typeof visitedBy>>) => {
    if (identity?.kind !== 'attested') return 'nobody'
    const sid = identity.atoms.find(atom => atom.name === 'sid')
    const { principal } = identity
    const isNamed =
      principal.kind === 'persona' && principal.vaultAtomHmacs.includes(sid!.valueHmac)
    return isNamed || sid?.source.kind === 'persona_vault' ? 'viewer' : 'nobody'
  }

  for (const [reach, sameSite] of [
    ['post_navigation', 'Lax'],
    ['post_navigation', 'Strict'],
    ['navigation', 'Strict'],
    ['navigation', 'Lax'],
  ] as const)
    for (const token of [true, false])
      test(`replaces the old one: ${reach}, ${sameSite}, ${token ? 'with' : 'without'} a token`, async t => {
        const auth = token ? [TOKEN] : []
        const rode = reach === 'navigation' && sameSite === 'Lax' ? ['sid=first1'] : []
        assert.deepEqual(await renewedBy(t, reach, { sameSite, token }), [
          [...auth, ...rode].join(' + '),
          [...auth, 'sid=renewed2'].join(' + '),
        ])
      })

  for (const after of [['/items'], ['/again', '/items'], ['/items', '/again', '/items']])
    for (const token of [true, false]) {
      const how = `${after.join(' ')}, ${token ? 'with' : 'without'} a token`
      for (const [reach, sameSite] of [
        ['post_navigation', 'Lax'],
        ['post_navigation', 'Strict'],
        ['navigation', 'Strict'],
      ] as const)
        test(`is nobody's when the request left the old one out: ${reach}, ${sameSite}, ${how}`, async t => {
          assert.equal(holderOf(await visitedBy(t, reach, { sameSite, token }, after)), 'nobody')
        })
      for (const reach of ['navigation', undefined] as const)
        test(`is the viewer's when the request carried the old one: ${reach ?? 'own page'}, ${how}`, async t => {
          assert.equal(
            holderOf(await visitedBy(t, reach, { sameSite: 'Lax', token }, after)),
            'viewer',
          )
        })
    }

  for (const token of [true, false])
    test(`${token ? "is the viewer's" : "is nobody's"} when only ${token ? 'a token' : 'the name of the tenant'} rode, outside the cookie's path`, async t => {
      const login = { token, path: '/app', routingHeaders: { 'x-tenant': 'org-a' } }
      const { arrivals, ...visit } = await visitedBy(t, undefined, { ...login, sameSite: 'Lax' }, [
        '/app/items',
      ])
      const auth = token ? [TOKEN] : []
      assert.deepEqual(arrivals, [auth.join(), [...auth, 'sid=renewed2'].join(' + ')])
      assert.equal(holderOf({ arrivals, ...visit }), token ? 'viewer' : 'nobody')
    })
})

describe('a form another site posts to a window', () => {
  const setOf = (cookies: string[]) => cookies.filter(name => name.startsWith('set_'))

  test('carries `None` cookies, and its answer stores every one', async t => {
    const { send } = await signedIn(t)
    const posted = await send('/enter', 'post_navigation')
    assert.deepEqual(posted, { cookies: held('None'), authorization: TOKEN })
    assert.equal(setOf((await send('/items')).cookies).length, LEVELS.length)
  })

  test('carries a cookie without `SameSite` for its first two minutes, however often the app repeats it', async t => {
    const { send } = await signedIn(t)
    const clock = { now: Date.now() }
    t.mock.method(Date, 'now', () => clock.now)
    const carried = async () => setOf((await send('/items', 'post_navigation')).cookies)
    await send('/enter')
    assert.deepEqual(await carried(), ['set_None', 'set_omitted'])
    clock.now += 119_000
    await send('/enter')
    assert.deepEqual(await carried(), ['set_None', 'set_omitted'])
    clock.now += 2_000
    assert.deepEqual(await carried(), ['set_None'], 'the same value again made it no younger')
    assert.deepEqual(setOf((await send('/items', 'subresource')).cookies), ['set_None'])
  })
})

/** An app that renews its one session cookie on `/callback`, and a persona whose vault holds the first value of it. */
async function renewing(
  t: TestContext,
  { sameSite, token }: { readonly sameSite: 'Strict' | 'Lax'; readonly token: boolean },
) {
  const arrivals: string[] = []
  const other = await listenDisposable(t, (_req, res) => {
    res.writeHead(302, { location: `${origin}/visitor` }).end()
  })
  const { origin } = await listenDisposable(t, (req, res) => {
    arrivals.push(req.headers.cookie ?? '')
    const set = (value: string) => ({
      'set-cookie': `sid=${value}; Path=/; HttpOnly; SameSite=${sameSite}`,
    })
    if (req.url === '/callback') return void res.writeHead(200, set('renewedSession2')).end('ok')
    if (req.url === '/renew') return void res.writeHead(200, set('renewedAgain4')).end('ok')
    if (req.url === '/visitor') return void res.writeHead(200, set('visitorSession3')).end('ok')
    if (req.url === '/away') return void res.writeHead(302, { location: other.origin }).end()
    res.writeHead(200).end('ok')
  })
  const value = 'vaultSession1'
  const viewer = {
    ...{ id: 'p_viewer', handle: 'viewer', roleLabel: 'viewer', tenantRef: 'org-a' },
    ...{ privilege: 'member', originAllowlist: [origin], canaryMarkers: [] },
    ...{ authKind: 'login', headerName: null, secret: '' },
    session: {
      ...{ headerType: 'cookie', adapterUsed: 'browser_session', value: `sid=${value}` },
      bundle: {
        cookies: [
          {
            name: 'sid',
            value,
            domain: '127.0.0.1',
            path: '/',
            sameSite,
            issuedSameSite: sameSite,
          },
        ],
        headers: token ? { Authorization: TOKEN } : {},
      },
    },
  } as unknown as ResolvedPersona
  const lab = makeLabGrant(origin, {
    ...{ tier: 3, personas: new Map([['viewer', viewer]]) },
    canRead: (asked: string) => asked === origin || asked === other.origin,
  }) as Grant
  const broker = new SealedRunBroker({ rejectUnauthorized: false })
  t.after(() => broker.closeTransport())
  type Hop = Partial<
    Pick<BrokerHttpRequest, 'hostCrossSite' | 'method' | 'followRedirects' | 'session'>
  >
  const exchange = (pathAndQuery: string, hop: Hop = {}) =>
    broker.executeHttp(
      {
        ...{ origin, method: 'GET', pathAndQuery, persona: 'viewer', runId: 'run-renewing' },
        ...{ session: 'jar-renewing', hopCustody: 'host_choreography' },
        egress: { plane: 'script_http', roundId: null },
        ...hop,
      },
      lab,
      AbortSignal.timeout(4_000),
    )
  const send = async (...hop: Parameters<typeof exchange>) => {
    await exchange(...hop)
    return arrivals.at(-1)!
  }
  return { send, exchange, arrivals }
}

describe('a session cookie the app renews on a request from another site that left it out', () => {
  for (const token of [false, true])
    for (const [hostCrossSite, sameSite] of [
      ['post_navigation', 'Lax'],
      ['post_navigation', 'Strict'],
      ['navigation', 'Strict'],
    ] as const)
      test(`rides the next own request: ${hostCrossSite}, ${sameSite}, ${token ? 'with' : 'no'} token`, async t => {
        const { send } = await renewing(t, { sameSite, token })
        const method = hostCrossSite === 'navigation' ? 'GET' : 'POST'
        assert.equal(await send('/callback', { hostCrossSite, method }), '')
        assert.equal(await send('/items'), 'sid=renewedSession2')
      })

  test('stays the vault one after an answer whose cookie Chromium refuses', async t => {
    const { send } = await renewing(t, { sameSite: 'Lax', token: true })
    assert.equal(await send('/callback', { hostCrossSite: 'subresource' }), '')
    assert.equal(await send('/items'), 'sid=vaultSession1')
  })

  test('stays the vault one after a redirect through another origin, where the broker sent no login', async t => {
    for (const hostCrossSite of [undefined, 'navigation'] as const) {
      const { send, arrivals } = await renewing(t, { sameSite: 'Lax', token: false })
      const hop = hostCrossSite === undefined ? {} : { hostCrossSite }
      assert.equal(await send('/away', { ...hop, followRedirects: true }), '')
      assert.equal(arrivals.length, 2, 'the chain came back to the app')
      assert.equal(await send('/items'), 'sid=vaultSession1')
    }
  })

  test('no longer vouches for its first `SameSite` in another round of the run', async t => {
    const { exchange } = await renewing(t, { sameSite: 'Lax', token: false })
    const attested = async () =>
      (await exchange('/items', { session: 'jar-other' })).wireCredentialProvenance
        ?.vaultCookieSameSite
    assert.deepEqual(await attested(), { sid: 'Lax' })
    await exchange('/callback', { hostCrossSite: 'post_navigation', method: 'POST' })
    assert.equal(await attested(), undefined)
  })
})

describe('whose session a renewed cookie is', () => {
  const sent = async (app: Awaited<ReturnType<typeof renewing>>, path = '/items') => {
    const { armIdentity: id } = await app.exchange(path)
    const kind = id?.kind === 'attested' ? id.principal.kind : id?.kind
    return [app.arrivals.at(-1), kind]
  }

  for (const token of [false, true])
    for (const [hostCrossSite, sameSite] of [
      ['post_navigation', 'Lax'],
      ['navigation', 'Strict'],
    ] as const)
      test(`stays open when the request left the login cookie out: ${hostCrossSite}, ${token ? 'with' : 'no'} token`, async t => {
        const app = await renewing(t, { sameSite, token })
        assert.deepEqual(await sent(app), ['sid=vaultSession1', 'persona'])
        // The app sees no session on this request and opens a visitor's; Chromium holds that one from here on.
        const method = hostCrossSite === 'navigation' ? 'GET' : 'POST'
        await app.exchange('/visitor', { hostCrossSite, method })
        assert.deepEqual(await sent(app), ['sid=visitorSession3', 'unattested'])
        // Neither the same value again nor one the app renews it into says more.
        assert.deepEqual(await sent(app, '/visitor'), ['sid=visitorSession3', 'unattested'])
        assert.deepEqual(await sent(app, '/renew'), ['sid=visitorSession3', 'unattested'])
        assert.deepEqual(await sent(app), ['sid=renewedAgain4', 'unattested'])
      })

  test('is the persona when the request carried the login cookie, from another site too', async t => {
    for (const hostCrossSite of [undefined, 'navigation'] as const) {
      const app = await renewing(t, { sameSite: 'Lax', token: false })
      await app.exchange('/callback', hostCrossSite === undefined ? {} : { hostCrossSite })
      assert.deepEqual(await sent(app, '/renew'), ['sid=renewedSession2', 'persona'])
      assert.deepEqual(await sent(app), ['sid=renewedAgain4', 'persona'])
    }
  })

  test('stays the persona when a request without the login cookie repeats its renewed value', async t => {
    const app = await renewing(t, { sameSite: 'Lax', token: false })
    await app.exchange('/callback')
    await app.exchange('/callback', { hostCrossSite: 'post_navigation', method: 'POST' })
    assert.deepEqual(await sent(app), ['sid=renewedSession2', 'persona'])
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
    redirectedFrom: (): object | null => null,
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

  test('a request paused while they are away is unknown, never cookie-less', async () => {
    const { markers } = await marked()
    const url = new URL(`https://${HOST}/items`)
    const cookiesOf = (paused: ReturnType<typeof request>) =>
      attachedCookiesOf(paused as never, url, origin)
    const before = request({ origin })
    markers.read(before, before.headers())
    assert.equal(cookiesOf(before), 'none')
    const release = await markers.putAway(socket)
    for (const type of ['document', 'xhr']) {
      const paused = request({ origin }, type)
      markers.read(paused, paused.headers())
      assert.throws(() => cookiesOf(paused), CookiesUnknown, type)
      // Asked again by a redirect to its own URL, which any CORS mode follows and which keeps its method and body.
      const back = markers.sendBack(paused)
      release()
      assert.deepEqual(await back, {
        status: 307,
        headers: {
          ...{ location: url.href, 'access-control-allow-origin': origin },
          'access-control-allow-credentials': 'true',
        },
      })
      const followed = { ...request({ origin }, type), redirectedFrom: () => paused }
      markers.read(followed, followed.headers())
      assert.equal(cookiesOf(followed), 'none', 'the markers were in, so no marker says none')
      assert.equal(await markers.sendBack(followed), null)
      // A socket that dialed in between leaves it open again.
      ;(await markers.putAway(socket))()
      markers.read(followed, followed.headers())
      assert.throws(() => cookiesOf(followed), CookiesUnknown)
    }
  })

  test('markers Chromium does not take back leave every later reading unknown', async t => {
    t.mock.method(console, 'warn', () => undefined)
    const markers = new CredentialMarkers()
    let closed = false
    const grant = { canRead: () => true, scopePolicy: { targetOrigins: [`https://${HOST}`] } }
    await markers.mark(
      {
        addCookies: async () => {
          if (closed) throw new Error('refused')
        },
        clearCookies: async () => undefined,
      },
      grant as unknown as Grant,
    )
    const release = await markers.putAway(socket)
    closed = true
    release()
    const paused = request({ origin })
    assert.equal(await markers.mustAskAgain(paused), false)
    assert.equal(await markers.sendBack(paused), null)
    assert.throws(
      () => attachedCookiesOf(paused as never, new URL(paused.url()), origin),
      CookiesUnknown,
    )
  })

  test("a window's navigation is told from a frame's", () => {
    const at = (frame: () => object) =>
      attachedCookiesOf(
        {
          ...request({ origin, cookie: headerOf('None') }, 'document'),
          ...{ isNavigationRequest: () => true, frame },
        } as never,
        new URL(`https://${HOST}/items`),
        origin,
      )
    assert.equal(
      at(() => ({ parentFrame: () => null })),
      'cross_site_post_navigation',
    )
    assert.equal(
      at(() => ({ parentFrame: () => ({}) })),
      'cross_site',
    )
    const popup = () => {
      throw new Error('no frame yet')
    }
    assert.equal(at(popup), 'cross_site_post_navigation')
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
