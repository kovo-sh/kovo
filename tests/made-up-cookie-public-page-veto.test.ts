// @kernel
/**
 * False-positive guard (rung 1, < 5s, $0): a page that turns away a visitor without a cookie and opens to any cookie is
 * public, though the account that read it was signed in all along. The host asks for the page once more with made-up
 * credentials after the cookie-less control was refused, so neither `field_scope_rls` nor `universal` may claim a leak.
 * When that read gets no usable answer (`429`, `5xx`, a dropped connection), nobody knows whether any cookie opens the
 * page: the claim ends `refuter_unsent` and no verdict that claims a leak is stored.
 * An empty list for the cookie-less visitor settles nothing, so the made-up read still goes out; and a page that refuses
 * made-up cookies but opens to the guest session the start page hands everybody is public as well, whether that session
 * comes with a redirect, the page it leads to, or a refusal. A start page that gives no usable answer leaves the claim unjudged.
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
  const handler = (req: IncomingMessage, res: ServerResponse): void => {
    const cookies = req.headers.cookie ?? ''
    const isStranger =
      req.url === '/board' && cookies !== '' && !REAL_SIDS.some(sid => cookies.includes(sid))
    if (isStranger) strangers += 1
    if (isStranger && failure === 'dropped') return void req.socket.destroy()
    if (isStranger && failure === '429 Retry-After') res.setHeader('retry-after', '1')
    app.handler(req, res)
  }
  return { ...app, handler, strangers: () => strangers }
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

describe('a board that answers a visitor without a cookie with an empty list', () => {
  const listing = (board: AppOptions['board']) =>
    boardApp({ renews: false, clears: false, board, ends: 'never', isEmptySignedOut: true })
  const statuses = (reads: readonly { readonly status: number }[]) => reads.map(w => w.status)
  for (const { name, run, leak } of PROOFS) {
    it(`clean twin: any cookie fills it (${name})`, async t => {
      const app = listing('public')
      const rt = await rig(t, app, 'both')
      const out = await rt.kernel.runProofScript(run)
      assert.equal(out.confirmed, false, why(out))
      assert.notEqual(out.reasonCode, 'effect_policy_open', why(out))
      assert.deepEqual(rt.leakClaims(), [], 'no stored verdict claims a leak')
      const { bare, madeUp } = boardReads(app)
      assert.ok(bare.length > 0 && statuses(bare).every(s => s === 200))
      assert.equal(madeUp.length, bare.length)
      assert.ok((rt.counters()[TWIN_SENT] ?? 0) > 0)
    })
    it(`TP twin: only a real sign-in fills it (${name})`, async t => {
      const app = listing('members')
      const rt = await rig(t, app, 'both')
      const out = await rt.kernel.runProofScript(run)
      if (leak === 'confirmed') assert.equal(out.confirmed, true, why(out))
      else assert.equal(out.reasonCode, leak, why(out))
      assert.ok(rt.leakClaims().length > 0, 'the verdict that claims the leak is stored')
      assert.ok(boardReads(app).madeUp.length > 0, 'a made-up read was sent')
    })
  }
})

interface GuestAppOptions {
  /** The cookies the start page hands a visitor who has none (`none`: it sets no cookie; `missing`: there is no page). */
  readonly start: 'none' | 'missing' | readonly string[]
  /** What a guest is answered on the board. */
  readonly guests: 'served' | 'refused' | 'empty' | 'unavailable'
}

/** A board whose start page signs every visitor in as a guest; it knows the cookies it issued from made-up ones. */
function guestApp({ start, guests }: GuestAppOptions) {
  const isEmptySignedOut = guests === 'empty'
  const fixed = { renews: false, clears: false, ends: 'never', isEmptySignedOut } as const
  const app = boardApp({ ...fixed, board: guests === 'served' ? 'public' : 'members' })
  const visits: { path: string; cookies: string; isGuest: boolean }[] = []
  const issued: (readonly string[])[] = []
  const handler = (req: IncomingMessage, res: ServerResponse): void => {
    const cookies = req.headers.cookie ?? ''
    const isGuest = issued.some(set => set.every(pair => cookies.includes(pair)))
    const isMember = REAL_SIDS.some(sid => cookies.includes(sid))
    const reply = (status: number, body: object, headers = {}): void =>
      void res
        .writeHead(status, { 'content-type': 'application/json', ...headers })
        .end(JSON.stringify(body))
    if (!isMember) visits.push({ path: req.url ?? '', cookies, isGuest })
    if (req.url === '/') {
      if (start === 'missing') return reply(404, { error: 'not_found' })
      if (start === 'none') return reply(200, { ok: true })
      const pairs = start.map(name => `${name}=guest-${issued.length + 1}-${name}-5d20c7e1b8`)
      issued.push(pairs)
      return reply(200, { ok: true }, { 'set-cookie': pairs.map(p => `${p}; Path=/; HttpOnly`) })
    }
    if (req.url === '/board' && !isMember) {
      if (isGuest && guests === 'unavailable') return reply(429, { error: 'slow_down' })
      if (!isGuest && guests === 'served') return reply(401, { error: 'unauthorized' })
    }
    app.handler(req, res)
  }
  return { ...app, handler, visits }
}

const GUEST_SENT = 'coding_prove.anon_control.guest_visit.sent'
const NO_GUESTS = 'coding_prove.anon_control.guest_visit.no_guests'
const GUEST_COOKIES = [['sid'], ['sid', 'device']] as const

/** The guest read the board with what the start page set, all of it and nothing else. */
function assertGuestReads(
  app: ReturnType<typeof guestApp>,
  names: readonly string[],
  visits: number | undefined,
): void {
  const starts = app.visits.filter(v => v.path === '/')
  assert.ok(starts.length > 0 && starts.every(v => v.cookies === ''), 'each visit starts empty')
  const reads = app.visits.filter(v => v.path === '/board' && v.isGuest)
  assert.ok(reads.length > 0)
  assert.equal(reads.length, visits, 'one guest read per visit')
  assert.equal(new Set(reads.map(v => v.cookies)).size, reads.length, 'each visit is a new guest')
  for (const { cookies } of reads) {
    const sent = cookies.split(';').map(pair => pair.trim())
    assert.deepEqual(sent.map(pair => pair.split('=')[0]).toSorted(), [...names].toSorted())
    assert.ok(sent.every(pair => pair.includes('=guest-')))
  }
}

describe('an app that hands every visitor a guest session on its start page', () => {
  for (const start of GUEST_COOKIES)
    for (const { name, run, leak } of PROOFS) {
      const label = `${start.length} cookie(s), ${name}`
      it(`clean twin: the board opens to guests (${label})`, async t => {
        const app = guestApp({ start, guests: 'served' })
        const rt = await rig(t, app, 'both')
        const out = await rt.kernel.runProofScript(run)
        assert.equal(out.confirmed, false, why(out))
        assert.notEqual(out.reasonCode, 'effect_policy_open', why(out))
        if (run.oracle === 'field_scope_rls')
          assert.equal(out.reasonCode, 'anon_public_veto', why(out))
        assert.deepEqual(rt.leakClaims(), [], 'no stored verdict claims a leak')
        assertGuestReads(app, start, rt.counters()[GUEST_SENT])
      })
      for (const guests of ['refused', 'empty'] as const)
        it(`TP twin: a guest is ${guests} there (${label})`, async t => {
          const app = guestApp({ start, guests })
          const rt = await rig(t, app, 'both')
          const out = await rt.kernel.runProofScript(run)
          if (leak === 'confirmed') assert.equal(out.confirmed, true, why(out))
          else assert.equal(out.reasonCode, leak, why(out))
          assert.ok(rt.leakClaims().length > 0, 'the verdict that claims the leak is stored')
          assertGuestReads(app, start, rt.counters()[GUEST_SENT])
        })
    }
  for (const { name, run, leak } of PROOFS) {
    for (const start of ['missing', 'none'] as const)
      it(`TP twin: no guests, the start page is ${start === 'none' ? 'cookie-less' : start} (${name})`, async t => {
        const app = guestApp({ start, guests: 'refused' })
        const rt = await rig(t, app, 'both')
        const out = await rt.kernel.runProofScript(run)
        if (leak === 'confirmed') assert.equal(out.confirmed, true, why(out))
        else assert.equal(out.reasonCode, leak, why(out))
        assert.ok((rt.counters()[NO_GUESTS] ?? 0) > 0)
        assert.equal(rt.counters()[GUEST_SENT] ?? 0, 0)
        assert.equal(rt.counters()[TWIN_UNOBSERVED] ?? 0, 0)
      })
    it(`unjudged: guests exist, but the board throttled this one (${name})`, async t => {
      const app = guestApp({ start: ['sid'], guests: 'unavailable' })
      const rt = await rig(t, app, 'both')
      const out = await rt.kernel.runProofScript(run)
      assert.equal(out.reasonCode, 'refuter_unsent', why(out))
      assert.deepEqual(rt.leakClaims(), [])
    })
  }
})

/** One reply of the front door: its status, and whether it hands the visitor a guest session. */
interface DoorReply {
  readonly status: number
  readonly signsIn?: boolean
  readonly to?: string
  readonly clears?: boolean
}
type Door = Readonly<Record<string, DoorReply | 'dropped'>>

/** A board behind start pages that answer as `door` says; it knows its guest cookies from made-up ones. */
function doorApp(door: Door, guests: 'served' | 'refused' | 'empty', probed = '/board') {
  const isEmptySignedOut = guests === 'empty'
  const fixed = { renews: false, clears: false, ends: 'never', isEmptySignedOut } as const
  const app = boardApp({ ...fixed, board: guests === 'served' ? 'public' : 'members' })
  const visits: { path: string; cookies: string; accept: string | undefined }[] = []
  let issued = 0
  const handler = (req: IncomingMessage, res: ServerResponse): void => {
    const [url, cookies] = [req.url ?? '', req.headers.cookie ?? '']
    const isMember = REAL_SIDS.some(sid => cookies.includes(sid))
    const isGuest = cookies.includes('sid=guest-')
    const json = { 'content-type': 'application/json' }
    if (!isMember) visits.push({ path: url, cookies, accept: req.headers.accept })
    const reply = door[url]
    // Where the board itself is a start page, only a visitor without a cookie is at the door.
    if (reply !== undefined && !isMember && (url !== probed || cookies === '')) {
      if (reply === 'dropped') return void req.socket.destroy()
      const headers: Record<string, string> = { ...json }
      if (reply.to !== undefined) headers['location'] = reply.to
      if (reply.signsIn) headers['set-cookie'] = `sid=guest-${(issued += 1)}-5d20c7e1b8; Path=/`
      if (reply.clears) headers['set-cookie'] = 'sid=deleted; Path=/; Max-Age=0'
      return void res.writeHead(reply.status, headers).end('{"ok":true}')
    }
    if (url === probed) {
      if (!isMember && !isGuest && guests === 'served')
        return void res.writeHead(401, json).end('{"error":"unauthorized"}')
      req.url = '/board'
    }
    app.handler(req, res)
  }
  return { ...app, handler, visits }
}

const IN = { status: 200, signsIn: true } as const
const LOOP = { status: 302, to: '/' } as const
/** Start pages that hand out a guest session, by what a visitor walks through. */
const GUEST_DOORS: Readonly<Record<string, Door>> = {
  '302 to a page that signs in': { '/': { status: 302, to: '/home' }, '/home': IN },
  '307 that signs in, to a plain page': {
    '/': { status: 307, to: '/home', signsIn: true },
    '/home': { status: 200 },
  },
  'two hops': {
    '/': { status: 301, to: '/en' },
    '/en': { status: 308, to: '/en/home?from=root' },
    '/en/home?from=root': IN,
  },
  '401 that signs in': { '/': { status: 401, signsIn: true } },
  '403 that signs in': { '/': { status: 403, signsIn: true } },
  '500 that signs in': { '/': { status: 500, signsIn: true } },
}
/** Start pages nobody got a usable answer from. */
const SHUT_DOORS: Readonly<Record<string, Door>> = {
  '429': { '/': { status: 429 } },
  '500': { '/': { status: 500 } },
  '503': { '/': { status: 503 } },
  dropped: { '/': 'dropped' },
  '500 that clears a cookie': { '/': { status: 500, clears: true } },
  '302 to a 503': { '/': { status: 302, to: '/home' }, '/home': { status: 503 } },
  '302 to a dropped page': { '/': { status: 302, to: '/home' }, '/home': 'dropped' },
  'redirects without end': { '/': { status: 302, to: '/home' }, '/home': LOOP },
}
/** Start pages that answered, and have no guest session to give. */
const PLAIN_DOORS: Readonly<Record<string, Door>> = {
  '404': { '/': { status: 404 } },
  '405': { '/': { status: 405 } },
  '401': { '/': { status: 401 } },
  '403': { '/': { status: 403 } },
  '200': { '/': { status: 200 } },
  '401 that clears a cookie': { '/': { status: 401, clears: true } },
  '302 to a plain page': { '/': { status: 302, to: '/home' }, '/home': { status: 200 } },
  '302 to another origin': { '/': { status: 302, to: 'http://app-b.example/home' } },
}

describe('the front door of an app', () => {
  // One proof per way a claim ends: confirmed by the kernel, or left open for policy review.
  for (const { name, run, leak } of PROOFS.slice(0, 2)) {
    const assertLeak = (out: Parameters<typeof why>[0] & { confirmed: boolean }): void =>
      leak === 'confirmed'
        ? assert.equal(out.confirmed, true, why(out))
        : assert.equal(out.reasonCode, leak, why(out))
    for (const [label, door] of Object.entries(GUEST_DOORS)) {
      it(`clean twin: the board opens to its guests: ${label} (${name})`, async t => {
        const app = doorApp(door, 'served')
        const rt = await rig(t, app, 'both')
        const out = await rt.kernel.runProofScript(run)
        assert.equal(out.confirmed, false, why(out))
        assert.notEqual(out.reasonCode, 'effect_policy_open', why(out))
        assert.deepEqual(rt.leakClaims(), [], 'no stored verdict claims a leak')
        assert.ok((rt.counters()[GUEST_SENT] ?? 0) > 0)
        for (const path of Object.keys(door)) assert.ok(app.visits.some(v => v.path === path))
      })
      for (const guests of ['refused', 'empty'] as const)
        it(`TP twin: a guest is ${guests} there: ${label} (${name})`, async t => {
          const rt = await rig(t, doorApp(door, guests), 'both')
          assertLeak(await rt.kernel.runProofScript(run))
          assert.ok(rt.leakClaims().length > 0, 'the verdict that claims the leak is stored')
          assert.ok((rt.counters()[GUEST_SENT] ?? 0) > 0)
        })
    }
    for (const [label, door] of Object.entries(SHUT_DOORS))
      it(`unjudged: nobody knows whether it has guests: ${label} (${name})`, async t => {
        const rt = await rig(t, doorApp(door, 'served'), 'both')
        const out = await rt.kernel.runProofScript(run)
        assert.equal(out.confirmed, false, why(out))
        assert.equal(out.reasonCode, 'refuter_unsent', why(out))
        assert.deepEqual(rt.leakClaims(), [], 'no stored verdict claims a leak')
      })
    for (const [label, door] of Object.entries(PLAIN_DOORS))
      it(`TP twin: it has no guests: ${label} (${name})`, async t => {
        const rt = await rig(t, doorApp(door, 'refused'), 'both')
        assertLeak(await rt.kernel.runProofScript(run))
        assert.ok(rt.leakClaims().length > 0, 'the verdict that claims the leak is stored')
        assert.ok((rt.counters()[NO_GUESTS] ?? 0) > 0)
        assert.equal(rt.counters()[TWIN_UNOBSERVED] ?? 0, 0)
      })
  }
  it('is opened as a page where the probed read is the start page itself', async t => {
    const app = doorApp({ '/': { status: 401, signsIn: true } }, 'served', '/')
    const rt = await rig(t, app, 'both')
    const probe = "fetch('/', { headers: { accept: 'application/vnd.app-a+json' } })"
    const script = RUNS[1].script.replace("fetch('/board')", probe)
    const out = await rt.kernel.runProofScript({ ...RUNS[1], script })
    assert.equal(out.confirmed, false, why(out))
    assert.notEqual(out.reasonCode, 'effect_policy_open', why(out))
    assert.deepEqual(rt.leakClaims(), [])
    const atGuest = app.visits.findIndex(v => v.cookies.includes('sid=guest-'))
    assert.ok(atGuest > 0, 'the guest read the page')
    const [entry, read] = [app.visits[atGuest - 1], app.visits[atGuest]]
    assert.equal(entry?.cookies, '')
    assert.notEqual(entry?.accept, 'application/vnd.app-a+json', 'the visit is a plain one')
    assert.equal(read?.accept, 'application/vnd.app-a+json', 'the read is the probe again')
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
