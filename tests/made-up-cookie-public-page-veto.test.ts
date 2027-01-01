// @kernel
/**
 * False-positive guard (rung 1, < 5s, $0): a page that turns away a visitor without a cookie and opens to any cookie is
 * public, though the account that read it was signed in all along. The host asks for the page once more with made-up
 * credentials after the cookie-less control was refused, so neither `field_scope_rls` nor `universal` may claim a leak.
 * When that read gets no usable answer (`429`, `5xx`, a dropped connection), nobody knows whether any cookie opens the
 * page: the claim ends `refuter_unsent` and no verdict that claims a leak is stored.
 * The TP twins: a board only a real sign-in opens stays a leak.
 *
 * Real host path (`createSeamScanRuntime` -> `RequestBroker` -> `HostFactLog` -> kernel) against a 127.0.0.1 `app-a`.
 * Defensive QA verification only: a synthetic app, synthetic personas and benign canary values.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it } from 'node:test'
import { madeUpTwinExchangeOf } from '../src/server/boundary/transport/broker-host-cookie-custody.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { buildPersonaHeader } from '../src/server/boundary/custody/vault.ts'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { HOST_CONTROL_ORIGIN_DOWN_RESENDS } from '../src/server/core/budgets/run-safety-budgets-workload.ts'
import {
  type AppOptions,
  boardApp,
  plant,
  rig,
  RUNS,
  why,
  WITNESSED,
} from './helpers/public-board-lab.ts'

const appOf = (board: AppOptions['board']) =>
  boardApp({ renews: false, clears: false, board, ends: 'never' })
type App = ReturnType<typeof boardApp>

/** The board reads of one app: by a living session, without a cookie, and with a cookie of nobody's. */
function boardReads({ wire }: App) {
  const reads = wire.filter(w => w.line === 'GET /board')
  const isBare = (w: (typeof reads)[number]) => w.sid === null && w.theme === null
  return {
    signedIn: reads.filter(w => w.user !== null),
    bare: reads.filter(w => w.user === null && isBare(w)),
    madeUp: reads.filter(w => w.user === null && !isBare(w)),
    lines: reads.map(w => (w.user !== null ? 'signed_in' : isBare(w) ? 'bare' : 'made_up')),
  }
}
const TWIN_SENT = 'coding_prove.anon_control.made_up_twin_sent'
const TWIN_UNOBSERVED = 'coding_prove.anon_control.made_up_twin_unobserved'
const CHECKS = ['/me', 'none'] as const
/** `universal` whose script made its own signed-out read, which the host takes as the cookie-less control. */
const OWN_CONTROL = {
  oracle: 'universal',
  script: `${plant}
await kovo.control(() => kovo.user(b.id).fetch(doc))
await kovo.probe(() => kovo.user(b.id).fetch('/board'))
await kovo.users.anon.fetch('/board')
await kovo.user(b.id).fetch(doc)`,
} as const

const PROOFS = [
  { name: 'field_scope_rls', run: RUNS[0], leak: 'confirmed' },
  { name: 'universal', run: RUNS[1], leak: 'effect_policy_open' },
  { name: 'universal, field witness', run: WITNESSED, leak: 'confirmed' },
  { name: 'universal, own control', run: OWN_CONTROL, leak: 'effect_policy_open' },
] as const

/**
 * One made-up read per cookie-less one, after it: a second candidate of the round sends neither again (a confirmed round
 * is proven twice). Without a check page the broker asks about a refused session with made-up reads of its own as well.
 */
function assertTwins(app: App, check: (typeof CHECKS)[number], status: number): void {
  const { bare, madeUp, lines } = boardReads(app)
  assert.ok(
    bare.length > 0 && bare.every(w => w.status === 401),
    'the cookie-less control was refused',
  )
  assert.ok(
    madeUp.length > 0 && madeUp.every(w => w.status === status),
    'a made-up read was answered',
  )
  if (check === 'none') return
  assert.equal(madeUp.length, bare.length, lines.join())
  assert.ok(lines.indexOf('bare') < lines.indexOf('made_up'), lines.join())
}

type Rig = Awaited<ReturnType<typeof rig>>

/** The host judged every page it asked for: neither the run log nor the report says otherwise. */
function assertNothingUnjudged(rt: Rig): void {
  assert.deepEqual(rt.notJudged(), [])
  assert.deepEqual(rt.notJudgedGaps().gaps, [])
}

describe('clean twin: any cookie opens the board, and the reader was signed in', () => {
  for (const check of CHECKS)
    for (const { name, run } of PROOFS)
      it(`check ${check} (${name})`, async t => {
        const app = appOf('public')
        const rt = await rig(t, app, 'both', { check, mints: false })
        const out = await rt.kernel.runProofScript(run)
        assert.equal(out.confirmed, false, why(out))
        assert.notEqual(out.reasonCode, 'effect_policy_open', why(out))
        if (run.oracle === 'field_scope_rls')
          assert.equal(out.reasonCode, 'anon_public_veto', why(out))
        assertNothingUnjudged(rt)
        const { signedIn } = boardReads(app)
        assert.ok(
          signedIn.some(w => w.user === 'bob'),
          'Bob read it signed in',
        )
        assert.ok(
          app.wire.every(w => w.line !== 'GET /me' || w.sid === null || w.user !== null),
          'and stayed so',
        )
        assertTwins(app, check, 200)
      })
})

describe('TP twin: only a real sign-in opens the board', () => {
  for (const check of CHECKS)
    for (const { name, run, leak } of PROOFS)
      it(`check ${check} (${name})`, async t => {
        const app = appOf('members')
        const rt = await rig(t, app, 'both', { check, mints: false })
        const out = await rt.kernel.runProofScript(run)
        if (leak === 'confirmed') assert.equal(out.confirmed, true, why(out))
        else assert.equal(out.reasonCode, leak, why(out))
        assertTwins(app, check, 401)
        assert.ok(rt.leakClaims().length > 0, 'the verdict that claims the leak is stored')
        assert.ok((rt.counters()[TWIN_SENT] ?? 0) > 0)
        assert.equal(rt.counters()[TWIN_UNOBSERVED] ?? 0, 0)
        assertNothingUnjudged(rt)
      })
})

const signedInRun = (signIn: string) => {
  const own = (script: string) =>
    script
      .replace('const [a, b] = kovo.personas', `const [a] = kovo.personas, b = ${signIn}`)
      .replaceAll('kovo.user(b.id)', 'b')
  return { fieldScope: own(RUNS[0].script), universal: own(RUNS[1].script) }
}
const COOKIE_STEPS = `[{ request: { method: 'GET', url: '/sign-in' }, capture: { kind: 'set_cookie' } }]`
const TOKEN_STEPS = `[{ request: { method: 'GET', url: '/token' },
  capture: { kind: 'json_leaf', path: ['access_token'], carrier: { kind: 'bearer' } } }]`
const JAR = `await (async () => { const jar = kovo.jar(); await jar.fetch('/me'); await jar.fetch('/sign-in'); await jar.fetch('/me'); return jar })()`
/** The ways a script signs the reader in itself, and what the host rides for each. */
const SIGN_INS = [
  { name: 'vault_persona', signIn: 'await kovo.users.anon.loginAs(kovo.users.bob)' },
  {
    name: 'anonymous_jar',
    signIn: `await kovo.users.anon.loginAs({ label: 'own', steps: ${COOKIE_STEPS} })`,
  },
  {
    name: 'carrier_isolated',
    signIn: `await kovo.users.anon.loginAs({ label: 'own', steps: ${TOKEN_STEPS} })`,
  },
  { name: 'kovo.jar()', signIn: JAR },
] as const

type SignIn = (typeof SIGN_INS)[number]
const runOf = (oracle: 'field_scope_rls' | 'universal', { signIn }: SignIn) => {
  const { fieldScope, universal } = signedInRun(signIn)
  return oracle === 'universal'
    ? { oracle, script: universal }
    : { oracle, mode: 'differential_mask', script: fieldScope }
}
const SIGNS_IN = { check: '/me', mints: false, signsIn: true } as const

describe('a reader the script signed in itself', () => {
  for (const reader of SIGN_INS)
    for (const oracle of ['field_scope_rls', 'universal'] as const) {
      const { name } = reader
      it(`clean twin: any cookie opens the board (${name}, ${oracle})`, async t => {
        const app = appOf('public')
        const rt = await rig(t, app, 'both', SIGNS_IN)
        const out = await rt.kernel.runProofScript(runOf(oracle, reader))
        assert.equal(out.confirmed, false, why(out))
        assert.notEqual(out.reasonCode, 'effect_policy_open', why(out))
        assert.deepEqual(rt.leakClaims(), [], 'no stored verdict claims a leak')
        if (name === 'vault_persona' && oracle === 'field_scope_rls')
          assert.equal(out.reasonCode, 'anon_public_veto', why(out))
        const { signedIn } = boardReads(app)
        assert.ok(
          signedIn.some(w => w.user === 'bob' && w.sid?.startsWith('login-')),
          'Bob read it on a login of its own',
        )
        assertTwins(app, '/me', 200)
      })
      it(`TP twin: only a real sign-in opens the board (${name}, ${oracle})`, async t => {
        const app = appOf('members')
        const rt = await rig(t, app, 'both', SIGNS_IN)
        const out = await rt.kernel.runProofScript(runOf(oracle, reader))
        assertTwins(app, '/me', 401)
        assert.ok((rt.counters()[TWIN_SENT] ?? 0) > 0)
        assert.equal(rt.counters()[TWIN_UNOBSERVED] ?? 0, 0)
        if (oracle === 'field_scope_rls' && name !== 'vault_persona')
          // The field oracle judges a reader with a named tenant only; an account a script made has none.
          return assert.equal(out.reasonCode, 'tenant_mismatch', why(out))
        if (oracle === 'field_scope_rls') assert.equal(out.confirmed, true, why(out))
        const leak = oracle === 'universal' ? /:effect_policy_open$/ : /:confirmed:$/
        assert.ok(rt.leakClaims().length > 0, why(out))
        for (const claim of rt.leakClaims()) assert.match(claim, leak)
      })
    }
  for (const reader of SIGN_INS)
    it(`clean twin: a made-up read answered 500 leaves the claim unjudged (${reader.name})`, async t => {
      const app = boardApp({
        ...{ renews: false, clears: false, board: 'public', ends: 'never', failsStrangers: 500 },
      })
      const rt = await rig(t, app, 'both', SIGNS_IN)
      const out = await rt.kernel.runProofScript(runOf('universal', reader))
      assert.equal(out.reasonCode, 'refuter_unsent', why(out))
      assert.deepEqual(rt.leakClaims(), [])
      assert.ok((rt.counters()[TWIN_UNOBSERVED] ?? 0) > 0)
    })
})

const REAL_SIDS = ['sid=vault-alice-7f3a91c25b', 'sid=vault-bob-4e8d06b51f'] as const
/** How the board fails a cookie the app never issued: a status, a throttle with a `Retry-After`, or no answer at all. */
const FAILURES = ['429', '429 Retry-After', '500', '503', 'dropped'] as const

/** The public board that opens to any cookie and fails strangers, and how often a stranger asked for it. */
function failingBoard(failure: (typeof FAILURES)[number]) {
  const failsStrangers = failure === '500' ? 500 : failure === '503' ? 503 : 429
  const app = boardApp({
    ...{ renews: false, clears: false, board: 'public', ends: 'never' },
    ...(failure === 'dropped' ? {} : { failsStrangers }),
  })
  let strangers = 0
  let isFailing = true
  const handler = (req: IncomingMessage, res: ServerResponse): void => {
    const cookies = req.headers.cookie ?? ''
    const isStranger =
      req.url === '/board' && cookies !== '' && !REAL_SIDS.some(sid => cookies.includes(sid))
    if (isStranger) strangers += 1
    if (isStranger && !isFailing) {
      res.writeHead(401, { 'content-type': 'application/json' })
      return void res.end('{"error":"unauthorized"}')
    }
    if (isStranger && failure === 'dropped') return void req.socket.destroy()
    if (isStranger && failure === '429 Retry-After') res.setHeader('retry-after', '1')
    app.handler(req, res)
  }
  return { ...app, handler, strangers: () => strangers, recover: () => void (isFailing = false) }
}

/** The run log and the report both name the board, and what the made-up read got, once per claim. */
function assertPageNotJudged(rt: Rig, failure: (typeof FAILURES)[number]): void {
  const status = failure === 'dropped' ? null : Number(failure.split(' ')[0])
  const events = rt.notJudged()
  assert.ok(events.length > 0)
  for (const { message, detail } of events) {
    assert.match(message, /^Not judged: GET \/board \(/)
    assert.equal(detail?.origin, rt.origin)
    assert.equal(detail?.path, '/board')
    if (status === null) assert.equal(typeof detail?.noResponse, 'string')
    else assert.equal(detail?.status, status)
  }
  const { gaps, markdown } = rt.notJudgedGaps()
  assert.equal(new Set(gaps.map(g => g.vulnClass)).size, gaps.length, 'one gap per claim')
  assert.ok(gaps.length > 0)
  const got = status === null ? /no answer \(\w+/ : new RegExp(`HTTP ${status}`)
  for (const { route, origin, summary } of gaps) {
    assert.deepEqual([route, origin], ['GET /board', rt.origin])
    assert.match(summary, /was not judged/)
    assert.match(summary, got)
    assert.ok(markdown.includes(summary))
  }
}

describe('clean twin: any cookie opens the board, but the made-up read got no usable answer', () => {
  for (const failure of FAILURES)
    for (const { name, run } of PROOFS)
      it(`${failure} (${name})`, async t => {
        const app = failingBoard(failure)
        const rt = await rig(t, app, 'both')
        const out = await rt.kernel.runProofScript(run)
        assert.equal(out.confirmed, false, why(out))
        assert.equal(out.reasonCode, 'refuter_unsent', why(out))
        assert.deepEqual(rt.leakClaims(), [], 'no stored verdict claims a leak')
        const { bare } = boardReads(app)
        assert.ok(bare.length > 0 && bare.every(w => w.status === 401))
        assert.equal(
          app.strangers(),
          // A gateway that is down (`503`) earns every host control its registered resend, this one too.
          bare.length * (failure === '503' ? 1 + HOST_CONTROL_ORIGIN_DOWN_RESENDS : 1),
          'one made-up read per round, whoever asks for it',
        )
        assert.equal(rt.counters()[TWIN_UNOBSERVED], bare.length)
        assert.equal(rt.counters()[TWIN_SENT] ?? 0, 0)
        assertPageNotJudged(rt, failure)
      })
  it('a later proof the app does answer closes the gap', async t => {
    const app = failingBoard('500')
    const rt = await rig(t, app, 'both')
    assert.equal((await rt.kernel.runProofScript(RUNS[0])).reasonCode, 'refuter_unsent')
    assert.equal(rt.notJudgedGaps().gaps.length, 1)
    app.recover()
    const out = await rt.kernel.runProofScript(RUNS[0])
    assert.equal(out.confirmed, true, why(out))
    assert.deepEqual(rt.notJudgedGaps().gaps, [])
    assert.equal(rt.notJudged().length, 1, 'the run log keeps what happened')
  })
})

/** What the board answers one kind of visitor: its notes, an empty list, a refusal, a failure, or nothing at all. */
type Answer = 'notes' | 'empty' | 401 | 403 | 404 | 405 | 429 | 500 | 503 | 'dropped'
/**
 * `guest*`: hands out a guest cookie, on a page, on a redirect to a page that is none, on the page a redirect leads to,
 * beside a refusal, after a cookie check that comes back to `/`, or beside an endless redirect. `to_failing`: redirects to
 * a page that fails. `elsewhere`: redirects to another origin. `loop`: two pages that redirect to each other, no cookie.
 */
type StartPage =
  | 'guest'
  | 'guest_redirect'
  | 'guest_home'
  | 'guest_401'
  | 'guest_403'
  | 'guest_check'
  | 'guest_endless'
  | 'to_failing'
  | 'elsewhere'
  | 'loop'
  | 'clears'
  | 'no_cookie'
  | 'dropped'
  | Exclude<Answer, string>
interface FrontDoor {
  /** What the start page does for a visitor: hands out a guest cookie, clears one, sets none, or fails. */
  readonly start: StartPage
  readonly bare: Answer
  readonly madeUp: Answer
  readonly guest: Answer
}

/** A board behind a start page; who asked for it, in order. A living session always reads the notes. */
function frontDoorBoard({ start, ...answers }: FrontDoor) {
  const app = appOf('public')
  const issued: string[] = []
  const asked: ('bare' | 'madeUp' | 'guest')[] = []
  const startCookies: (string | undefined)[] = []
  const startHeaders: { method: string | undefined; headers: IncomingMessage['headers'] }[] = []
  let leaked = false
  const json = (res: ServerResponse, status: number, body: object, setCookie?: string): void => {
    const cookie = setCookie === undefined ? {} : { 'set-cookie': setCookie }
    res.writeHead(status, { 'content-type': 'application/json', ...cookie })
    res.end(JSON.stringify(body))
  }
  const handler = (req: IncomingMessage, res: ServerResponse): void => {
    const cookies = req.headers.cookie ?? ''
    const isMember = REAL_SIDS.some(sid => cookies.includes(sid))
    const isGuest = issued.some(id => cookies.includes(`guest=${id}`))
    leaked ||= isMember && isGuest
    const redirect = (location: string, setCookie?: string): void => {
      res.setHeader('location', location)
      json(res, 302, {}, setCookie)
    }
    const hand = (): string => {
      const id = `g-${issued.length + 1}-5b0e7c42d9a1`
      issued.push(id)
      return `guest=${id}; Path=/; HttpOnly`
    }
    const path = req.url ?? ''
    if (path === '/') {
      // A cookie check comes back to `/` with its own cookie: that visit is the second step of the first one.
      const isChecked = start === 'guest_check' && cookies === 'check=1'
      if (!isChecked) startCookies.push(req.headers.cookie)
      startHeaders.push({ method: req.method, headers: req.headers })
      if (typeof start === 'number') return json(res, start, { error: 'no such page' })
      switch (start) {
        case 'no_cookie':
          return json(res, 200, {})
        case 'clears':
          return json(res, 200, {}, 'guest=; Path=/; Max-Age=0')
        case 'dropped':
          return void req.socket.destroy()
        case 'guest':
          return json(res, 200, {}, hand())
        case 'guest_redirect':
          return redirect('/gone', hand())
        case 'guest_401':
          return json(res, 401, {}, hand())
        case 'guest_403':
          return json(res, 403, {}, hand())
        case 'guest_check':
          return isChecked ? json(res, 200, {}, hand()) : redirect('/home')
        case 'elsewhere':
          return redirect('http://elsewhere.example/home')
        case 'guest_home':
        case 'guest_endless':
        case 'to_failing':
        case 'loop':
          return redirect('/home')
      }
    }
    if (path.startsWith('/home')) {
      if (start === 'guest_home') return json(res, 200, {}, hand())
      if (start === 'guest_check') return redirect('/', 'check=1; Path=/')
      if (start === 'guest_endless') return redirect(`${path}x`, hand())
      if (start === 'loop') return redirect('/')
      return json(res, 503, { error: 'unavailable' })
    }
    if (req.url !== '/board' || isMember) return app.handler(req, res)
    const who = cookies === '' ? 'bare' : isGuest ? 'guest' : 'madeUp'
    asked.push(who)
    const answer = answers[who]
    if (answer === 'notes') return app.handler(req, res)
    if (answer === 'dropped') return void req.socket.destroy()
    if (answer === 'empty') return json(res, 200, { items: [] })
    json(res, answer, { error: 'unavailable' })
  }
  const seen = { asked, startCookies, startHeaders }
  return { ...app, handler, ...seen, hasLeaked: () => leaked }
}
const GUEST_SENT = 'coding_prove.anon_control.start_page_guest_sent'
type FrontDoorApp = ReturnType<typeof frontDoorBoard>

/** Every visit of the start page is a first one, and no account ever carries the cookie it handed out. */
function assertGuestIsNobody(app: FrontDoorApp): void {
  assert.ok(app.startCookies.every(cookie => cookie === undefined))
  assert.equal(app.hasLeaked(), false)
}

/** Boards open to somebody without an account, though the cookie-less read does not say so. */
const PUBLIC_DOORS: Readonly<Record<string, FrontDoor>> = {
  'an empty list without a cookie, the notes with any': {
    ...{ start: 404, bare: 'empty', madeUp: 'notes', guest: 401 },
  },
  'the notes with the start page cookie only': {
    ...{ start: 'guest', bare: 401, madeUp: 401, guest: 'notes' },
  },
  'the same, handed out on a redirect': {
    ...{ start: 'guest_redirect', bare: 401, madeUp: 401, guest: 'notes' },
  },
  'the same, handed out on the page a redirect leads to': {
    ...{ start: 'guest_home', bare: 401, madeUp: 401, guest: 'notes' },
  },
  'the same, handed out beside a 401': {
    ...{ start: 'guest_401', bare: 401, madeUp: 401, guest: 'notes' },
  },
  'the same, handed out beside a 403': {
    ...{ start: 'guest_403', bare: 401, madeUp: 401, guest: 'notes' },
  },
  'the same, handed out after a cookie check': {
    ...{ start: 'guest_check', bare: 401, madeUp: 401, guest: 'notes' },
  },
  'the same, and an empty list to everybody else': {
    ...{ start: 'guest', bare: 'empty', madeUp: 'empty', guest: 'notes' },
  },
}

describe('clean twin: the board shows its notes to somebody without an account', () => {
  for (const [door, answers] of Object.entries(PUBLIC_DOORS))
    for (const { name, run } of PROOFS)
      it(`${door} (${name})`, async t => {
        const app = frontDoorBoard(answers)
        const rt = await rig(t, app, 'both')
        const out = await rt.kernel.runProofScript(run)
        assert.equal(out.confirmed, false, why(out))
        assert.notEqual(out.reasonCode, 'effect_policy_open', why(out))
        if (run.oracle === 'field_scope_rls')
          assert.equal(out.reasonCode, 'anon_public_veto', why(out))
        assertNothingUnjudged(rt)
        assertGuestIsNobody(app)
        const isGuestOnly = answers.guest === 'notes'
        assert.equal(app.asked.includes('guest'), isGuestOnly, app.asked.join())
        assert.equal((rt.counters()[GUEST_SENT] ?? 0) > 0, isGuestOnly)
      })
})

/** Boards that show their notes to members only. */
const MEMBERS_DOORS: Readonly<Record<string, FrontDoor>> = {
  'an empty list to everybody signed out': {
    ...{ start: 404, bare: 'empty', madeUp: 'empty', guest: 401 },
  },
  'an empty list without a cookie, a refusal with a made-up one': {
    ...{ start: 404, bare: 'empty', madeUp: 401, guest: 401 },
  },
  'a guest is refused': { start: 'guest', bare: 401, madeUp: 401, guest: 401 },
  'a guest gets an empty list': { start: 'guest', bare: 401, madeUp: 401, guest: 'empty' },
  'an API without a start page': { start: 404, bare: 401, madeUp: 401, guest: 500 },
  'an API that takes no GET on its start page': {
    ...{ start: 405, bare: 401, madeUp: 401, guest: 500 },
  },
  'an API that refuses on its start page': { start: 401, bare: 401, madeUp: 401, guest: 500 },
  'an API that forbids its start page': { start: 403, bare: 401, madeUp: 401, guest: 500 },
  'a start page on another origin': { start: 'elsewhere', bare: 401, madeUp: 401, guest: 500 },
  'start pages that redirect to each other': { start: 'loop', bare: 401, madeUp: 401, guest: 500 },
  'a guest of a redirected start page is refused': {
    ...{ start: 'guest_home', bare: 401, madeUp: 401, guest: 401 },
  },
  'a guest of a redirected start page gets an empty list': {
    ...{ start: 'guest_home', bare: 401, madeUp: 401, guest: 'empty' },
  },
  'a start page without a cookie': { start: 'no_cookie', bare: 401, madeUp: 401, guest: 500 },
  'a start page that clears a cookie': { start: 'clears', bare: 401, madeUp: 401, guest: 500 },
}

describe('TP twin: the board shows its notes to members only', () => {
  for (const [door, answers] of Object.entries(MEMBERS_DOORS))
    for (const { name, run, leak } of PROOFS)
      it(`${door} (${name})`, async t => {
        const app = frontDoorBoard(answers)
        const rt = await rig(t, app, 'both')
        const out = await rt.kernel.runProofScript(run)
        if (leak === 'confirmed') assert.equal(out.confirmed, true, why(out))
        else assert.equal(out.reasonCode, leak, why(out))
        assert.ok(rt.leakClaims().length > 0, 'the verdict that claims the leak is stored')
        assertNothingUnjudged(rt)
        assertGuestIsNobody(app)
        assert.ok(app.startCookies.length > 0, 'the start page was asked for')
        const hasGuests = String(answers.start).startsWith('guest')
        assert.equal(app.asked.includes('guest'), hasGuests, app.asked.join())
      })
})

describe('a guest the start page let in, whose read got no usable answer', () => {
  for (const guest of [429, 500, 'dropped'] as const)
    for (const { name, run } of PROOFS)
      it(`leaves the claim unjudged: ${guest} (${name})`, async t => {
        const app = frontDoorBoard({ start: 'guest', bare: 401, madeUp: 401, guest })
        const rt = await rig(t, app, 'both')
        const out = await rt.kernel.runProofScript(run)
        assert.equal(out.reasonCode, 'refuter_unsent', why(out))
        assert.deepEqual(rt.leakClaims(), [], 'no stored verdict claims a leak')
        assert.ok(rt.notJudgedGaps().gaps.length > 0)
        assertGuestIsNobody(app)
      })
})

describe('clean twin: a start page that hides whether it has guests', () => {
  for (const start of [429, 500, 503, 'dropped', 'to_failing', 'guest_endless'] as const)
    for (const { name, run } of PROOFS)
      it(`leaves the claim unjudged: ${start} (${name})`, async t => {
        const app = frontDoorBoard({ start, bare: 401, madeUp: 401, guest: 'notes' })
        const rt = await rig(t, app, 'both')
        const out = await rt.kernel.runProofScript(run)
        assert.equal(out.confirmed, false, why(out))
        assert.equal(out.reasonCode, 'refuter_unsent', why(out))
        assert.deepEqual(rt.leakClaims(), [], 'no stored verdict claims a leak')
        assert.ok(rt.notJudgedGaps().gaps.length > 0)
        assert.equal(app.asked.includes('guest'), false, app.asked.join())
        assertGuestIsNobody(app)
      })
})

describe('the start page itself is the board', () => {
  /** `/` lists the notes as JSON to any visitor the HTML page handed a guest cookie, or to members only. */
  const startBoard = (guest: 'notes' | 401) => {
    const board = frontDoorBoard({ start: 'guest', bare: 401, madeUp: 401, guest })
    const handler = (req: IncomingMessage, res: ServerResponse): void => {
      if (req.url === '/' && req.headers.accept === 'application/json') req.url = '/board'
      board.handler(req, res)
    }
    return { ...board, handler }
  }
  const script = RUNS[1].script.replace(
    `fetch('/board')`,
    `fetch('/', { headers: { accept: 'application/json', 'x-requested-with': 'XMLHttpRequest' } })`,
  )
  for (const guest of ['notes', 401] as const)
    it(`the visit asks for it as a browser would, never as the probe did (guest: ${guest})`, async t => {
      const app = startBoard(guest)
      const rt = await rig(t, app, 'both')
      const out = await rt.kernel.runProofScript({ oracle: 'universal', script })
      if (guest === 401) assert.equal(out.reasonCode, 'effect_policy_open', why(out))
      else {
        assert.equal(out.confirmed, false, why(out))
        assert.notEqual(out.reasonCode, 'effect_policy_open', why(out))
        assert.deepEqual(rt.leakClaims(), [])
      }
      // A visit sent with the probe's own headers would have been answered as one more read of the board.
      assert.deepEqual(app.asked, ['bare', 'madeUp', 'guest'])
      const visits = app.startHeaders.filter(v => v.headers.accept?.startsWith('text/html,'))
      assert.equal(visits.length, 1)
      for (const { method, headers } of visits) {
        assert.equal(method, 'GET')
        assert.equal(headers['x-requested-with'], undefined)
        assert.equal(headers.authorization, undefined)
      }
      assertGuestIsNobody(app)
    })
})

describe('a board that needs no cookie', () => {
  for (const { name, run } of PROOFS)
    it(`the cookie-less control settles it and no made-up read is sent (${name})`, async t => {
      const app = appOf('open')
      const rt = await rig(t, app, 'both')
      const out = await rt.kernel.runProofScript(run)
      assert.equal(out.confirmed, false, why(out))
      assert.notEqual(out.reasonCode, 'effect_policy_open', why(out))
      const { bare, madeUp } = boardReads(app)
      assert.ok(bare.some(w => w.status === 200))
      assert.equal(madeUp.length, 0)
    })
})

describe('the made-up twin of a request', () => {
  const origin = 'http://app-a.example'
  const BOB = { kind: 'persona', personaHandle: 'bob' } as const
  const custodyOf = (place: 'both' | 'token', jarCookie: string | null = null) => ({
    placeAt: () => place,
    jarCookieHeaderAt: () => jarCookie,
  })
  const bob = {
    ...{
      id: 'p-bob',
      handle: 'bob',
      roleLabel: 'member',
      canaryMarkers: [],
      originAllowlist: [origin],
    },
    ...{ authKind: 'cookie', headerName: null, secret: 'sid=vault-bob-4e8d06b51f' },
  }
  const grant = { personas: new Map([['bob', bob]]), secrets: [] } as unknown as Grant
  const req = {
    ...{ origin, method: 'GET', pathAndQuery: '/board', session: 'jar-absent-1' },
    ...{ headers: { accept: 'application/json' }, hostMadeUpTwinOf: BOB },
  } as unknown as BrokerHttpRequest

  it('carries no value of the real account, on a jar of its own', () => {
    const twin = madeUpTwinExchangeOf(req, grant, custodyOf('both'))
    assert.equal(twin.req.personaHandle, 'bob:made-up')
    assert.equal(twin.req.session, undefined)
    assert.equal(twin.req.hostMadeUpTwinOf, undefined)
    assert.deepEqual([...(twin.grant.personas?.keys() ?? [])], ['bob:made-up'])
    const [made] = twin.grant.personas?.values() ?? []
    assert.ok(made && !JSON.stringify(made).includes('vault-bob-4e8d06b51f'))
  })
  it('is denied where there is none to send: never a second cookie-less read passed off as one', () => {
    for (const over of [
      { hostMadeUpTwinOf: { kind: 'persona', personaHandle: 'nobody' } as const },
      { personaHandle: 'bob' },
    ])
      assert.throws(() => madeUpTwinExchangeOf({ ...req, ...over }, grant, custodyOf('both')), {
        name: 'BrokerDenied',
      })
    assert.throws(() => madeUpTwinExchangeOf(req, grant, custodyOf('token')), {
      name: 'BrokerDenied',
    })
  })

  const jarred = (sourceHeaders: ReadonlyMap<string, string>) => ({
    ...req,
    hostMadeUpTwinOf: {
      kind: 'session_jar' as const,
      ...{ label: 'external:own', sourceJarId: 'jar-own', sourceHeaders },
    },
  })
  const COOKIE = 'sid=login-1-bob-2b7d90e4f1; lang=de'
  const TOKEN = 'login-2-bob-7c31d0a9e6'

  it("has the form of what a script's own sign-in sends, and none of its values", () => {
    const twin = madeUpTwinExchangeOf(
      jarred(new Map([['authorization', `Bearer ${TOKEN}`]])),
      grant,
      custodyOf('both', COOKIE),
    )
    const { req: sent } = twin
    assert.equal(sent.personaHandle, 'external:own:made-up')
    assert.equal(sent.jarIsolation, 'isolated')
    assert.equal(sent.discardResponseCookies, true)
    assert.equal(sent.disableAutoReauth, true)
    assert.equal(sent.followRedirects, false)
    assert.deepEqual([sent.session, sent.hostMadeUpTwinOf], [undefined, undefined])
    const [made] = twin.grant.personas?.values() ?? []
    assert.ok(made)
    assert.deepEqual(made.originAllowlist, [origin])
    const headers = new Headers(buildPersonaHeader(made, requireCanonicalOrigin(origin)) ?? {})
    assert.match(headers.get('cookie') ?? '', /^sid=[^;]+; ?lang=de$/)
    assert.match(headers.get('authorization') ?? '', /^Bearer \S+$/)
    const text = JSON.stringify([...headers])
    for (const real of ['login-1-bob-2b7d90e4f1', TOKEN]) assert.ok(!text.includes(real))
  })
  it('is denied for a jar that sends no credential to the page', () => {
    assert.throws(() => madeUpTwinExchangeOf(jarred(new Map()), grant, custodyOf('both')), {
      name: 'BrokerDenied',
    })
  })
})
