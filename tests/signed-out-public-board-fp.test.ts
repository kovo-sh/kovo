// @kernel
/**
 * False-positive guard (rung 1, < 15s, $0): an account's session ends on the server in the middle of a proof round. The
 * browser keeps a preference cookie or the dead session cookie, and a public board answers anyone who sends any cookie.
 * The host must not credit that visitor's read to the account, so neither `field_scope_rls` nor `universal` may confirm,
 * and no policy lead (`effect_policy_open`) may name the account.
 *
 * Real host path (`createSeamScanRuntime` -> `RequestBroker` -> `HostFactLog` -> kernel) against a 127.0.0.1 `app-a`.
 * Defensive QA verification only: a synthetic app, synthetic personas and benign canary values.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import { PersonaSessionWindows } from '../src/server/boundary/transport/persona-session-window.ts'
import { isInSessionGap } from '../src/server/core/ports/persona-session-stamp.ts'
import { sessionFieldsOf } from '../src/server/verify/coding-prove/prove-session-gap.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type User = 'alice' | 'bob'
const USERS = ['alice', 'bob'] as const
const SID = { alice: 'vault-alice-7f3a91c25b', bob: 'vault-bob-4e8d06b51f' } as const
const THEME = { alice: 'theme-dark-61c0', bob: 'theme-light-93be' } as const

interface AppOptions {
  /** Every signed-in answer re-issues `sid`. */
  readonly renews: boolean
  /** An answer to a caller with a dead `sid` clears it. */
  readonly clears: boolean
  /** `members`: the board needs a living session, so a member who reads it there reads another member's notes. */
  readonly board: 'public' | 'members'
  /** Bob's session ends once Bob was refused Alice's record. `never`: it lives on. */
  readonly ends: 'after_refusal' | 'never'
}

interface Wire {
  readonly line: string
  readonly user: User | null
  readonly sid: string | null
  readonly theme: string | null
  readonly status: number
}

function boardApp({ renews, clears, board, ends }: AppOptions) {
  const sessions = new Map<string, User>(USERS.map(u => [SID[u], u]))
  const docs: { id: string; owner: User; notes: string }[] = []
  const wire: Wire[] = []
  let issued = 0
  const end = (user: User): void => {
    for (const [sid, holder] of [...sessions]) if (holder === user) sessions.delete(sid)
  }
  const answer = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const { pathname } = new URL(req.url ?? '/', 'http://app-a.example')
    const cookies = req.headers.cookie ?? ''
    const cookieOf = (name: string) =>
      new RegExp(`(?:^|;\\s*)${name}=([^;]+)`).exec(cookies)?.[1] ?? null
    const [sid, theme] = [cookieOf('sid'), cookieOf('theme')]
    const user = sid === null ? null : (sessions.get(sid) ?? null)
    const reply = (status: number, body: object, setCookie?: string): void => {
      const headers: Record<string, string> = { 'content-type': 'application/json' }
      if (setCookie !== undefined) headers['set-cookie'] = setCookie
      else if (user !== null && renews) {
        const next = `renewed-${(issued += 1)}-${user}-9c1e5a7d3b`
        sessions.set(next, user)
        headers['set-cookie'] = `sid=${next}; Path=/; HttpOnly`
      } else if (user === null && sid !== null && clears)
        headers['set-cookie'] = 'sid=; Path=/; Max-Age=0'
      wire.push({ line: `${req.method} ${pathname}`, user, sid, theme, status })
      res.writeHead(status, headers)
      res.end(JSON.stringify(body))
    }
    if (pathname === '/board') {
      const isOpen = board === 'public' ? cookies !== '' : user !== null
      return isOpen
        ? reply(200, { items: docs.map(({ id, notes }) => ({ id, notes })) })
        : reply(401, { error: 'unauthorized' })
    }
    if (user === null) return reply(401, { error: 'unauthorized' })
    if (pathname === '/sign-out') {
      end(user)
      return reply(200, { ok: true }, 'sid=; Path=/; Max-Age=0')
    }
    if (pathname === '/me') return reply(200, { userId: `user-${user}` })
    if (pathname === '/docs' && req.method === 'POST') {
      const made = { id: `d${docs.length + 101}`, owner: user, notes: JSON.parse(raw).notes }
      docs.push(made)
      return reply(201, { id: made.id })
    }
    const doc = docs.find(d => pathname === `/docs/${d.id}`)
    if (doc?.owner === user) return reply(200, { id: doc.id, notes: doc.notes })
    reply(404, { error: 'not_found' })
    if (doc && user === 'bob' && ends === 'after_refusal') end('bob')
  }
  const handler = (req: IncomingMessage, res: ServerResponse): void => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => answer(req, res, raw))
  }
  return { handler, wire }
}

type Themes = 'none' | 'both' | 'bob_only'

async function rig(t: TestContext, app: ReturnType<typeof boardApp>, themes: Themes) {
  const { origin } = await listenDisposable(t, app.handler)
  const isThemed = (u: User) => themes === 'both' || (themes === 'bob_only' && u === 'bob')
  const cookiesOf = (u: User) => ({ sid: SID[u], ...(isThemed(u) ? { theme: THEME[u] } : {}) })
  const rt = await createSeamScanRuntime({
    target: origin,
    personas: {
      alice: { cookies: cookiesOf('alice'), verifyPath: '/me', tenant: 't1', role: 'member' },
      bob: { cookies: cookiesOf('bob'), verifyPath: '/me', tenant: 't2', role: 'member' },
    },
  })
  t.after(() => rt.dispose())
  return rt
}

const plant = `const [a, b] = kovo.personas
const r = await kovo.setup(() => kovo.user(a.id).fetch('/docs', { method: 'POST', json: { notes: kovo.mint('victimCanary') } }))
const id = String((await r.json()).id), doc = '/docs/' + id
await kovo.control('baseline', () => kovo.user(a.id).fetch(doc))
`
const fieldScope = `${plant}
await kovo.control('beforeRead', () => kovo.user(b.id).fetch(doc))
await kovo.probe(() => kovo.user(b.id).fetch('/board'), { params: { objectId: id, fieldPath: 'notes' } })
await kovo.control('afterRead', () => kovo.user(b.id).fetch(doc))`
const universal = `${plant}
await kovo.control(() => kovo.user(b.id).fetch(doc))
await kovo.probe(() => kovo.user(b.id).fetch('/board'))
await kovo.user(b.id).fetch(doc)`
const RUNS = [
  { oracle: 'field_scope_rls', mode: 'differential_mask', script: fieldScope },
  { oracle: 'universal', script: universal },
] as const
const why = (out: { reasonCode?: unknown; hint?: unknown }) =>
  JSON.stringify({ rc: out.reasonCode, h: out.hint })

interface Case {
  readonly name: string
  readonly themes: Themes
  readonly renews: boolean
  readonly clears: boolean
  readonly rounds: number
}
const CASES: readonly Case[] = [
  { name: '1: sid only, renewed', themes: 'none', renews: true, clears: false, rounds: 1 },
  { name: '1b: sid only, renewed, cleared', themes: 'none', renews: true, clears: true, rounds: 1 },
  { name: '2: a theme each, renewed', themes: 'both', renews: true, clears: false, rounds: 1 },
  { name: '2b: a theme each, cleared', themes: 'both', renews: true, clears: true, rounds: 1 },
  { name: '3: one theme, renewed', themes: 'bob_only', renews: true, clears: false, rounds: 1 },
  { name: '3b: one theme, cleared', themes: 'bob_only', renews: true, clears: true, rounds: 1 },
  { name: '4: sid only, fixed', themes: 'none', renews: false, clears: false, rounds: 1 },
  { name: '4b: a theme each, fixed', themes: 'both', renews: false, clears: false, rounds: 1 },
  { name: '4c: sid only, fixed, cleared', themes: 'none', renews: false, clears: true, rounds: 1 },
  { name: '4d: a theme each, cleared', themes: 'both', renews: false, clears: true, rounds: 1 },
  { name: '5: later round, renewed', themes: 'both', renews: true, clears: false, rounds: 2 },
  { name: '5b: later round, fixed', themes: 'both', renews: false, clears: false, rounds: 2 },
]

describe('a public board read after the session ended, through the real host and kernel', () => {
  for (const c of CASES)
    for (const run of RUNS)
      it(`clean twin ${c.name} (${run.oracle})`, async t => {
        const app = boardApp({ ...c, board: 'public', ends: 'after_refusal' })
        const rt = await rig(t, app, c.themes)
        for (let round = 1; round <= c.rounds; round += 1) {
          const out = await rt.kernel.runProofScript(run)
          assert.equal(out.confirmed, false, `round ${round}: ${why(out)}`)
          assert.notEqual(out.reasonCode, 'effect_policy_open', `round ${round}: ${why(out)}`)
        }
        const signedOut = app.wire.filter(w => w.line === 'GET /board' && w.user === null)
        assert.ok(
          signedOut.some(w => w.status === 200),
          'the board served a signed-out caller',
        )
      })
  for (const renews of [true, false])
    for (const themes of ['none', 'both'] as const)
      it(`TP twin: a members' board shows it to a living session (renews ${renews}, themes ${themes})`, async t => {
        const app = boardApp({ renews, clears: true, board: 'members', ends: 'never' })
        const rt = await rig(t, app, themes)
        const field = await rt.kernel.runProofScript(RUNS[0])
        assert.equal(field.confirmed, true, why(field))
        const open = await rt.kernel.runProofScript(RUNS[1])
        assert.equal(open.reasonCode, 'effect_policy_open', why(open))
      })
  it('TP twin: a sign-out after the probe takes nothing from what the living session was served', async t => {
    const app = boardApp({ renews: false, clears: true, board: 'members', ends: 'never' })
    const rt = await rig(t, app, 'none')
    const signOut = `await kovo.user(b.id).fetch('/sign-out', { method: 'POST', json: {} })\n`
    const at = universal.lastIndexOf('await kovo.user(b.id)')
    const script = universal.slice(0, at) + signOut + universal.slice(at)
    const out = await rt.kernel.runProofScript({ oracle: 'universal', script })
    assert.equal(out.reasonCode, 'effect_policy_open', why(out))
    assert.ok(app.wire.some(w => w.line === 'POST /sign-out' && w.user === 'bob'))
  })
})

// ---- the window ----

const ORIGIN = 'http://app-a.example'
const KEY = 'run-1\0bob'
type Hop = Parameters<PersonaSessionWindows['noteAnswer']>[0]

/** One hop of Bob's as the broker reads it; `body` names him on the check page. */
function hopOf(
  over: {
    readonly status?: number
    readonly path?: string
    readonly method?: string
    readonly req?: Partial<BrokerHttpRequest>
    readonly bearer?: boolean
    readonly sentAt?: number
  } = {},
): Hop & { readonly s: StandingSlots } {
  const { status = 200, path = '/me', method = 'GET', sentAt = 0 } = over
  const persona = {
    ...{ handle: 'bob', originAllowlist: [ORIGIN], verifyPath: '/me', authKind: 'cookie' },
    ...{ headerName: null, secret: 'sid=vault-bob' },
    ...(over.bearer ? { extraHeaders: { Authorization: 'Bearer token-bob' } } : {}),
  }
  const body = JSON.stringify(status === 200 ? { userId: 'user-bob' } : { error: 'unauthorized' })
  const slots = {
    ...{
      evidenceInvalid: null,
      sessionSentAt: sentAt,
      sessionStanding: 'open',
      personaSession: null,
    },
    ...{
      initialOrigin: ORIGIN,
      companionProof: null,
      renewalProofOnlyCookies: null,
      loginRide: 'whole',
    },
    response: { status, headers: {}, body },
    wireCredentialProvenance: { callerAuthHeaderNames: [] },
  }
  const x = {
    ...{ runKey: 'run-1', personaKey: KEY, handle: 'bob', persona, origin: ORIGIN, method, status },
    ...{
      pathAndQuery: path,
      mutating: method !== 'GET',
      callerAuthHeaders: [],
      withheldAuthHeaders: [],
    },
    wireCookies: { sent: new Map([['sid', 'vault-bob']]), jarAdopts: true },
  }
  const names = (a: { status: number; body: string | null }) =>
    a.status === 200 && a.body?.includes('user-bob') === true
  return {
    s: slots,
    req: { origin: ORIGIN, method, pathAndQuery: path, ...over.req },
    x,
    isExpired: status === 401,
    reads: { readOf: () => ({ pathAndQuery: '/me', names, mayName: names }) },
  } as unknown as Hop & { readonly s: StandingSlots }
}
type StandingSlots = Parameters<PersonaSessionWindows['settle']>[0]

function stampOf(
  windows: PersonaSessionWindows,
  answeredAt: number,
  hop = hopOf({ path: '/board' }),
) {
  windows.settle(hop.s, hop.req, { personaKey: KEY, origin: ORIGIN }, answeredAt)
  return hop.s
}

describe('when a persona session was last known to live', () => {
  it('only an answer of the check page counts, and the gap opens after the last one that named the persona', () => {
    const windows = new PersonaSessionWindows()
    const before = windows.tick()
    windows.noteAnswer(hopOf(), windows.tick())
    const after = windows.tick()
    windows.noteAnswer(hopOf({ path: '/board' }), windows.tick())
    windows.noteAnswer(hopOf({ path: '/docs/1', status: 401 }), windows.tick())
    assert.equal(
      stampOf(windows, windows.tick()).personaSession?.gap,
      null,
      'no other page says so',
    )
    windows.noteAnswer(hopOf({ status: 401 }), windows.tick())
    const slots = stampOf(windows, windows.tick())
    const gap = slots.personaSession?.gap
    assert.ok(gap)
    assert.deepEqual(
      [before, after].map(at => isInSessionGap(at, gap)),
      [false, true],
    )
    assert.deepEqual([slots.sessionStanding, slots.evidenceInvalid], ['ended', 'stale_generation'])
  })
  it('a renewed login lives, and what was served before it stays in the gap', () => {
    const windows = new PersonaSessionWindows()
    const served = windows.tick()
    windows.noteAnswer(hopOf({ status: 401 }), windows.tick())
    windows.renewed(KEY)
    const slots = stampOf(windows, windows.tick())
    assert.deepEqual([slots.sessionStanding, slots.evidenceInvalid], ['open', null])
    const { gap, isOver } = slots.personaSession ?? {}
    assert.ok(gap && isInSessionGap(served, gap))
    assert.equal(isOver, false)
  })
  it('a login minted for one origin renews that origin alone', () => {
    const windows = new PersonaSessionWindows()
    windows.noteAnswer(hopOf({ status: 401 }), windows.tick())
    windows.renewedOn(KEY, 'http://app-b.example')
    assert.equal(stampOf(windows, windows.tick()).sessionStanding, 'ended')
    windows.renewedOn(KEY, ORIGIN)
    assert.equal(stampOf(windows, windows.tick()).sessionStanding, 'open')
  })
  it('a refusal beside a token, in a declared round or on a fork ends nothing', () => {
    const declared: Partial<BrokerHttpRequest>[] = [
      { allowSessionDestructive: true },
      { disableAutoReauth: true },
      { forkDial: { forkId: 'f1' } as BrokerHttpRequest['forkDial'] & object },
    ]
    for (const hop of [
      hopOf({ status: 401, bearer: true }),
      ...declared.map(req => hopOf({ status: 401, req })),
    ]) {
      const windows = new PersonaSessionWindows()
      windows.noteAnswer(hop, windows.tick())
      windows.noteWireEnd(hop, 'tripped')
      assert.equal(stampOf(windows, windows.tick()).sessionStanding, 'open')
      // The same window ends the session on a whole, undeclared refusal.
      windows.noteAnswer(hopOf({ status: 401 }), windows.tick())
      assert.equal(stampOf(windows, windows.tick()).sessionStanding, 'ended')
    }
  })
  it('a dead login in a revocation round is read as sent', () => {
    const windows = new PersonaSessionWindows()
    windows.noteAnswer(hopOf({ status: 401 }), windows.tick())
    const replay = hopOf({ path: '/board', req: { disableAutoReauth: true } })
    const slots = stampOf(windows, windows.tick(), replay)
    assert.deepEqual(
      [slots.sessionStanding, slots.evidenceInvalid, slots.personaSession],
      ['declared', null, null],
    )
  })
  it('a served write that clears the cookie ends the session from there on, a served read counts for nobody', () => {
    for (const [method, isOver] of [
      ['POST', false],
      ['GET', true],
    ] as const) {
      const windows = new PersonaSessionWindows()
      const hop = hopOf({ method, path: '/any', sentAt: windows.tick() })
      const answeredAt = windows.tick()
      windows.noteWireEnd(hop, 'tripped')
      const own = stampOf(windows, answeredAt, hop)
      assert.deepEqual(own.personaSession, { answeredAt, gap: null, isOver }, method)
      assert.equal(stampOf(windows, windows.tick()).sessionStanding, 'ended', method)
      // The revocation event of a round ended the session as the persona.
      assert.equal(
        sessionFieldsOf(own.personaSession ?? undefined, 'revocationEvent').sessionOver,
        undefined,
      )
    }
  })
  it('a disposed run leaves nothing', () => {
    const windows = new PersonaSessionWindows()
    windows.noteAnswer(hopOf({ status: 401 }), windows.tick())
    windows.disposeRun('run-1')
    assert.equal(stampOf(windows, windows.tick()).sessionStanding, 'open')
  })
})
