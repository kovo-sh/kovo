/**
 * False-positive guard (rung 1, < 5s, $0): a board that opens to a guest cookie is public, whichever page hands the cookie
 * out: a page other than `/`, one on a sibling origin, or one only the sign-in passed. The host opens every such page
 * again, signed out, and asks for the board with what it was given, so no proof may claim a leak.
 * The TP twins: a members' board stays a leak, whether or not those pages hand out a cookie.
 *
 * Real host path (`createSeamScanRuntime` -> `RequestBroker` -> `HostFactLog` -> kernel) against a 127.0.0.1 `app-a`.
 * Defensive QA verification only: a synthetic app, synthetic personas and benign canary values.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it } from 'node:test'
import type { CapturedExchange } from '../src/server/boundary/auth/credential-provenance.ts'
import { captureCustodyManifest } from '../src/server/boundary/auth/observed-custody-manifest.ts'
import { vaultGuestEntryPages } from '../src/server/boundary/auth/vault-auth-custody-facts.ts'
import { CUSTODY_MANIFEST } from '../src/server/boundary/custody/custody-manifest-schema.ts'
import { BrokerDenied } from '../src/server/boundary/transport/broker-types.ts'
import { isLocalLabAutoApprovalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { boardApp, rig, RUNS, why, WITNESSED } from './helpers/public-board-lab.ts'

const MEMBER_SIDS = ['vault-alice-7f3a91c25b', 'vault-bob-4e8d06b51f'] as const
const API = 'api.app-a-0123abcd.localhost'
const APP = 'app.app-a-0123abcd.localhost'

interface Door {
  /** Each page that hands out guest cookies, and their names. */
  readonly pages: Readonly<Record<string, readonly string[]>>
  /** The cookies a guest needs to be shown the board; null: members only. */
  readonly needs: readonly string[] | null
  /** The `Domain` the cookies are set with (default: none). */
  readonly domain?: string
  /** The one host the pages are on (default: every host). */
  readonly pagesOn?: string
  /** What the pages answer after the first visit (default: as ever). */
  readonly laterStatus?: number
  /** The board gives `guest` beside its refusal of a visitor who has none. */
  readonly givesAtBoard?: boolean
}

/** A board that answers members, and guests who hold every cookie it needs; and who was ever seen with what. */
function guestDoor({ pages, needs, domain, pagesOn, laterStatus, givesAtBoard = false }: Door) {
  const shown = { board: 'public', denies: 'nulled' } as const
  const app = boardApp({ renews: false, clears: false, ...shown, ends: 'never' })
  const issued = new Map<string, string>()
  const visits: { readonly path: string; readonly cookie: string | undefined }[] = []
  const guestReads: number[] = []
  let hasLeaked = false
  const give = (name: string): string => {
    const value = `g${issued.size + 1}-5b0e7c42d9a1`
    issued.set(value, name)
    return `${name}=${value}; Path=/; HttpOnly${domain === undefined ? '' : `; Domain=${domain}`}`
  }
  const handler = (req: IncomingMessage, res: ServerResponse): void => {
    const cookies = req.headers.cookie ?? ''
    const path = new URL(req.url ?? '/', 'http://app-a.example').pathname
    const isMember = MEMBER_SIDS.some(sid => cookies.includes(sid)) || cookies.includes('login-')
    const held = [...issued].flatMap(([value, name]) =>
      cookies.includes(`${name}=${value}`) ? [name] : [],
    )
    const names = pages[path]
    const host = req.headers.host?.split(':')[0]
    if (names !== undefined && (pagesOn === undefined || host === pagesOn)) {
      visits.push({ path, cookie: req.headers.cookie })
      if (isMember) hasLeaked = true
      if (laterStatus !== undefined && visits.length > 1) {
        res.writeHead(laterStatus, { 'content-type': 'text/html' })
        return void res.end('unavailable')
      }
      res.writeHead(200, { 'content-type': 'text/html', 'set-cookie': names.map(give) })
      return void res.end('<h1>welcome</h1>')
    }
    if (path === '/' || names !== undefined) {
      res.writeHead(404, { 'content-type': 'application/json' })
      return void res.end('{"error":"not_found"}')
    }
    if (path !== '/board' || isMember) return app.handler(req, res)
    const isGuest = needs !== null && needs.every(name => held.includes(name))
    if (held.length > 0) guestReads.push(isGuest ? 200 : 401)
    if (isGuest) return app.handler(req, res)
    if (givesAtBoard && held.length === 0) res.setHeader('set-cookie', give('guest'))
    res.writeHead(401, { 'content-type': 'application/json' })
    res.end('{"error":"unauthorized"}')
  }
  return { ...app, handler, visits, guestReads, hasLeaked: () => hasLeaked }
}
type DoorApp = ReturnType<typeof guestDoor>
type Rig = Awaited<ReturnType<typeof rig>>

const PROOFS = [
  { name: 'field_scope_rls', run: RUNS[0], leak: 'confirmed' },
  { name: 'universal', run: RUNS[1], leak: 'effect_policy_open' },
  { name: 'universal, field witness', run: WITNESSED, leak: 'confirmed' },
] as const
type Proof = (typeof PROOFS)[number]
type Run = Omit<Proof['run'], 'script'> & { readonly script: string }

/** The same proof, whose script first opens `urls` signed out. */
const visiting = (run: Run, ...urls: readonly string[]): Run => ({
  ...run,
  script: urls.map(url => `await kovo.users.anon.fetch('${url}')\n`).join('') + run.script,
})
/** The same proof, whose board read names the page it came from. */
const cameFrom = (run: Run, referer: string): Run => ({
  ...run,
  script: run.script.replace(
    `fetch('/board')`,
    `fetch('/board', { headers: { referer: '${referer}' } })`,
  ),
})

type Outcome = Awaited<ReturnType<Rig['kernel']['runProofScript']>>

function assertPublic(rt: Rig, app: DoorApp, out: Outcome): void {
  assert.equal(out.confirmed, false, why(out))
  assert.notEqual(out.reasonCode, 'effect_policy_open', why(out))
  assert.deepEqual(rt.leakClaims(), [], 'no stored verdict claims a leak')
  assert.deepEqual(rt.notJudged(), [], 'the guest was shown the board, so the claim was judged')
  assert.ok(app.guestReads.includes(200), 'the host read the board as a guest')
  assert.ok((rt.counters()['coding_prove.anon_control.start_page_guest_sent'] ?? 0) > 0)
  assert.equal(app.hasLeaked(), false, 'no member ever opened a guest page for the host')
}

function assertLeak(rt: Rig, app: DoorApp, out: Outcome, leak: Proof['leak']): void {
  if (leak === 'confirmed') assert.equal(out.confirmed, true, why(out))
  else assert.equal(out.reasonCode, leak, why(out))
  assert.ok(rt.leakClaims().length > 0, 'the verdict that claims the leak is stored')
  assert.deepEqual(rt.notJudged(), [])
  assert.ok(!app.guestReads.includes(200))
}

/** One sign-in as the browser recorded it: the page at `loginUrl` gave a visitor `setCookie`, then the form was sent. */
function signInThrough(loginUrl: string, setCookie: string | null) {
  const { origin } = new URL(loginUrl)
  const sid = 'sid=Zk4vQ8sLm2Xr7Tb9Yd3W; Path=/; HttpOnly'
  const html = { 'content-type': 'text/html' }
  const empty = { kind: 'empty' } as const
  const exchanges: CapturedExchange[] = [
    {
      ...{ method: 'GET', url: loginUrl, requestHeaders: {}, requestBody: empty, status: 200 },
      responseHeaders: { ...html, ...(setCookie === null ? {} : { 'set-cookie': setCookie }) },
    },
    {
      ...{ method: 'POST', url: `${origin}/session`, requestHeaders: { referer: loginUrl } },
      ...{ requestBody: { kind: 'text', text: 'email=a&password=b' }, status: 200 },
      responseHeaders: { 'content-type': 'application/json', 'set-cookie': sid },
    },
    {
      ...{ method: 'GET', url: `${origin}/home`, status: 200, requestBody: empty },
      requestHeaders: { cookie: 'sid=Zk4vQ8sLm2Xr7Tb9Yd3W' },
      responseHeaders: { ...html, 'set-cookie': 'seen=1; Path=/' },
    },
  ]
  // As it is stored and read back.
  return CUSTODY_MANIFEST.parse(
    JSON.parse(
      JSON.stringify(captureCustodyManifest({ exchanges, nowMs: 1_000, onEvent: () => {} })),
    ),
  )
}

const ONE: Door = { pages: { '/welcome': ['guest'] }, needs: ['guest'] }
const TWO: Door = { pages: { '/welcome': ['guest', 'device'] }, needs: ['guest', 'device'] }
const APART: Door = {
  pages: { '/welcome': ['guest'], '/init-device/': ['device'] },
  needs: ['guest', 'device'],
}

describe('clean twin: a page other than the start page hands out the guest cookie', () => {
  for (const { name, run } of PROOFS) {
    for (const [what, door, urls] of [
      ['one cookie', ONE, ['/welcome']],
      ['two cookies', TWO, ['/welcome']],
      ['two cookies, each from its own page', APART, ['/welcome', '/init-device/']],
    ] as const)
      it(`${what}, seen on the wire (${name})`, async t => {
        const app = guestDoor(door)
        const rt = await rig(t, app, 'both')
        assertPublic(rt, app, await rt.kernel.runProofScript(visiting(run, ...urls)))
      })
    it(`named by the board read as its referer (${name})`, async t => {
      const app = guestDoor(ONE)
      const rt = await rig(t, app, 'both')
      const out = await rt.kernel.runProofScript(cameFrom(run, '/welcome'))
      assertPublic(rt, app, out)
    })
  }
  it('seen by an earlier proof of the run', async t => {
    const app = guestDoor(ONE)
    const rt = await rig(t, app, 'both')
    await rt.kernel.runExploreScript({ script: `await kovo.users.anon.fetch('/welcome')` })
    assertPublic(rt, app, await rt.kernel.runProofScript(RUNS[0]))
  })
})

describe('clean twin: a page of a sibling origin hands out a cookie for the whole site', () => {
  const sibling: Door = {
    ...{ pages: { '/welcome': ['guest'] }, needs: ['guest'] },
    ...{ domain: 'app-a-0123abcd.localhost', pagesOn: APP },
  }
  const more = (port: string) => ({ siblingOrigins: [`http://${APP}:${port}`] })
  it('both sibling origins are lab origins the host approves by itself', () => {
    for (const host of [API, APP])
      assert.equal(isLocalLabAutoApprovalOrigin(`http://${host}:8080`), true, host)
  })
  for (const { name, run } of PROOFS) {
    it(`seen on the wire (${name})`, async t => {
      const app = guestDoor(sibling)
      const rt = await rig(t, app, 'both', { check: '/me', mints: false, host: API, more })
      const welcome = `http://${APP}:${new URL(rt.origin).port}/welcome`
      assertPublic(rt, app, await rt.kernel.runProofScript(visiting(run, welcome)))
    })
    it(`named by the board read as its referer (${name})`, async t => {
      const app = guestDoor(sibling)
      const rt = await rig(t, app, 'both', { check: '/me', mints: false, host: API, more })
      const welcome = `http://${APP}:${new URL(rt.origin).port}/welcome`
      assertPublic(rt, app, await rt.kernel.runProofScript(cameFrom(run, welcome)))
    })
    it(`passed by the sign-in only (${name})`, async t => {
      const app = guestDoor({ ...sibling, pages: { '/login': ['guest'] } })
      const rt = await rig(t, app, 'both', {
        ...{ check: '/me', mints: false, host: API },
        more: port => ({
          ...more(port),
          custodyManifests: {
            bob: signInThrough(
              `http://${APP}:${port}/login`,
              'guest=g0-1; Path=/; Domain=.app-a-0123abcd.localhost',
            ),
          },
        }),
      })
      assertPublic(rt, app, await rt.kernel.runProofScript(run))
    })
  }
  it('TP twin: a cookie that stays on the sibling opens nothing here, and its page is not even asked', async t => {
    const app = guestDoor({ ...sibling, domain: undefined, needs: null })
    const rt = await rig(t, app, 'both', { check: '/me', mints: false, host: API, more })
    const welcome = `http://${APP}:${new URL(rt.origin).port}/welcome`
    const out = await rt.kernel.runProofScript(visiting(RUNS[0], welcome))
    assertLeak(rt, app, out, 'confirmed')
    assert.equal(app.visits.length, 2, 'one visit by the script in each round')
  })
})

/** The run's own origin passed `/login` when Bob signed in, which gave a visitor `setCookie`. */
const signedInThroughLogin = (setCookie: string | null) => ({
  ...({ check: '/me', mints: false } as const),
  more: (port: string) => ({
    custodyManifests: { bob: signInThrough(`http://127.0.0.1:${port}/login`, setCookie) },
  }),
})
const LOGIN: Door = { pages: { '/login': ['guest'] }, needs: ['guest'] }

describe('clean twin: only the sign-in passed the page that hands out the guest cookie', () => {
  for (const { name, run } of PROOFS)
    it(name, async t => {
      const app = guestDoor(LOGIN)
      const rt = await rig(t, app, 'both', signedInThroughLogin('guest=g0-1; Path=/'))
      assertPublic(rt, app, await rt.kernel.runProofScript(run))
      assert.ok(
        app.visits.every(v => v.cookie === undefined),
        'the page was opened by nobody yet known to the app',
      )
    })
})

describe('TP twin: the board is for members only', () => {
  for (const { name, run, leak } of PROOFS) {
    it(`a guest of /welcome is refused (${name})`, async t => {
      const app = guestDoor({ ...ONE, needs: null })
      const rt = await rig(t, app, 'both')
      assertLeak(rt, app, await rt.kernel.runProofScript(visiting(run, '/welcome')), leak)
      assert.ok(app.guestReads.length > 0, 'the host asked as a guest')
    })
    it(`a guest of /login is refused (${name})`, async t => {
      const app = guestDoor({ ...LOGIN, needs: null })
      const rt = await rig(t, app, 'both', signedInThroughLogin('guest=g0-1; Path=/'))
      assertLeak(rt, app, await rt.kernel.runProofScript(run), leak)
      assert.ok(app.guestReads.length > 0, 'the host asked as a guest')
    })
    it(`/welcome and /login hand out no cookie (${name})`, async t => {
      const app = guestDoor({ pages: { '/welcome': [], '/login': [] }, needs: null })
      const rt = await rig(t, app, 'both', signedInThroughLogin(null))
      const out = await rt.kernel.runProofScript(cameFrom(visiting(run, '/welcome'), '/welcome'))
      assertLeak(rt, app, out, leak)
      assert.equal(app.guestReads.length, 0)
    })
  }
})

describe('a guest page that fails when the host opens it again', () => {
  for (const laterStatus of [429, 500] as const)
    it(`leaves the claim unjudged: ${laterStatus}`, async t => {
      const app = guestDoor({ ...ONE, laterStatus })
      const rt = await rig(t, app, 'both')
      const out = await rt.kernel.runProofScript(visiting(RUNS[0], '/welcome'))
      assert.equal(out.reasonCode, 'refuter_unsent', why(out))
      assert.match(String(out.hint), /once the target answers/)
      assert.deepEqual(rt.leakClaims(), [])
    })
})

describe('an app that signs a guest in under the cookie it already has', () => {
  // `/welcome` gives a visitor `sid`, the very cookie the members' sessions ride.
  const UPGRADES: Door = { pages: { '/welcome': ['sid'] }, needs: null }
  for (const { name, run, leak } of PROOFS)
    it(`TP twin: a member's \`sid\` is never taken for a guest's (${name})`, async t => {
      const app = guestDoor(UPGRADES)
      const rt = await rig(t, app, 'both')
      assertLeak(rt, app, await rt.kernel.runProofScript(visiting(run, '/welcome')), leak)
      assert.ok(app.guestReads.length > 0, "the host asked with the guest's own")
      assert.equal(app.hasLeaked(), false)
      assert.ok(
        app.visits.every(v => v.cookie === undefined),
        'every visit was a first one',
      )
    })
  it('TP twin: a page that signs its visitor in hands out no guest cookie', async t => {
    const app = boardApp({ renews: false, clears: false, board: 'members', ends: 'never' })
    const rt = await rig(t, app, 'both', { check: '/me', mints: false, signsIn: true })
    const script = RUNS[1].script
      .replace(
        'const [a, b] = kovo.personas',
        `const jar = kovo.jar(); await jar.fetch('/me'); await jar.fetch('/sign-in'); await jar.fetch('/me')
const [a] = kovo.personas, b = jar`,
      )
      .replaceAll('kovo.user(b.id)', 'b')
    const out = await rt.kernel.runProofScript({ oracle: 'universal', script })
    assert.ok(rt.leakClaims().length > 0, why(out))
    assert.equal(rt.counters()['coding_prove.anon_control.start_page_guest_sent'] ?? 0, 0)
  })
})

describe('clean twin: the board refuses a first visit and opens to the cookie it gave there', () => {
  for (const { name, run } of PROOFS)
    it(name, async t => {
      const app = guestDoor({ pages: {}, needs: ['guest'], givesAtBoard: true })
      const rt = await rig(t, app, 'both')
      assertPublic(rt, app, await rt.kernel.runProofScript(run))
    })
})

describe("a guest page Kovo's own broker refuses to open", () => {
  it('the hint says so, and never that the target did not answer', async t => {
    const app = guestDoor({ pages: {}, needs: null })
    const rt = await rig(t, app, 'both', {
      ...{ check: '/me', mints: false, host: API },
      more: port => ({
        siblingOrigins: [`http://${APP}:${port}`],
        resolve: async host => {
          if (host === APP) throw new BrokerDenied('the host refuses this name')
          return [{ address: '127.0.0.1', family: 4 }]
        },
      }),
    })
    const welcome = `http://${APP}:${new URL(rt.origin).port}/welcome`
    const out = await rt.kernel.runProofScript(cameFrom(RUNS[0], welcome))
    assert.equal(out.reasonCode, 'refuter_unsent', why(out))
    assert.match(String(out.hint), /start_page_BROKER_DENIED/)
    assert.match(String(out.hint), /broker refused/)
    assert.doesNotMatch(String(out.hint), /once the target answers/)
    assert.deepEqual(rt.leakClaims(), [])
  })
})

describe('what a sign-in capture keeps of the pages it passed', () => {
  const page = 'https://app.example.com/login'
  it('the page that gave a visitor a cookie and how far it reaches, and no page opened after the sign-in', () => {
    const { guestEntryRoutes } = signInThrough(page, 'guest=g0-1; Path=/; Domain=example.com')
    assert.deepEqual(guestEntryRoutes, [
      {
        origin: 'https://app.example.com',
        method: 'GET',
        path: '/login',
        cookieDomains: ['.example.com'],
      },
    ])
  })
  it('nothing of a page that gave none, deleted one, or carries an id or a query', () => {
    for (const [url, setCookie] of [
      [page, null],
      [page, 'guest=; Path=/; Max-Age=0'],
      [`${page}?invite=7`, 'guest=g0-1; Path=/'],
      ['https://app.example.com/invites/4711', 'guest=g0-1; Path=/'],
    ] as const)
      assert.equal(signInThrough(url, setCookie).guestEntryRoutes, undefined, url)
  })
  it('the sign-in page itself is opened too, and so is the one the operator recorded', () => {
    const custodyManifest = signInThrough(page, 'guest=g0-1; Path=/')
    const loginConfig = {
      ...({ adapter: 'browser_session', email: 'bob@example.com' } as const),
      loginUrl: 'https://app.example.com/sign-in?next=%2F',
    }
    const pages = vaultGuestEntryPages(new Map([['bob', { custodyManifest, loginConfig }]]))
    assert.deepEqual(pages, [
      { url: page, cookieDomains: ['app.example.com'] },
      { url: page, cookieDomains: null },
      { url: 'https://app.example.com/sign-in', cookieDomains: null },
    ])
  })
})
