// @kernel
/**
 * Fault B (rung 1, < 15s, $0): a vault cookie that never changes (`theme=dark`) rides beside a session cookie the app
 * renews on every answer (`sid`). The host asks the persona's check page twice: `theme` alone must name nobody, `sid`
 * alone must name the persona (a session split over several: `chunked-session-companion-renewal.test.ts`). Only then do the renewed values join the hop's `persona` binding (`companionRenewal`).
 *
 *   - Real host path (`createSeamScanRuntime` -> `RequestBroker` -> `HostFactLog` -> kernel) against a 127.0.0.1 `app-a`:
 *     the leak confirms; the fixed app, a bearer login with a rotating view, a fixed session with a rotating view, and two
 *     personas on one shared login cookie never do.
 *   - What the two proof hops may change of the jar and of the session lineage.
 *   - Kernel seal and link rules on hand-written custody, and the recorded pins of the corpus case.
 * Defensive QA verification only: a synthetic app, synthetic personas and benign canary values.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { eq } from 'drizzle-orm'
import { COMPANION_PROOF_EVENT } from '../src/server/boundary/transport/broker-renewal-proof.ts'
import {
  type PersonaRequest,
  type PersonaStoreHop,
  RenewedCookieLedger,
} from '../src/server/boundary/transport/renewed-cookie-lineage.ts'
import {
  freezeHostWireAuthCustody,
  type CompanionRenewal,
  type HostPersonaBinding,
  type HostWireAuthCustody,
  type RefusalProof,
  type WireBindingHmac,
  type WireCredentialAtom,
} from '../src/server/core/ports/kernel-host-ports.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import {
  evaluateFieldScopeRls,
  type FieldScopeRlsClaim,
} from '../src/server/kernel/oracles/field-scope-rls.ts'
import {
  renewedWithin,
  sealedPersonaSession,
  sealWireAuthCustody,
  sharesSealedLineage,
} from '../src/server/kernel/support/evidence-binding-types.ts'
import * as tables from '../src/server/storage/schema.ts'
import type { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

// ---- the synthetic app ----

type User = 'alice' | 'bob'
const USERS = ['alice', 'bob'] as const
const SID = { alice: 'vault-alice-7f3a91c25b', bob: 'vault-bob-4e8d06b51f' } as const
const THEME = { alice: 'theme-dark-61c0', bob: 'theme-light-93be' } as const
const TOKEN = { alice: 'token-alice-51be07d2c4', bob: 'token-bob-c80f4e93a6' } as const
const VIEWS = ['summary', 'detail', 'minimal'] as const

interface AppOptions {
  /**
   * `vulnerable`: the activity feed shows any member the notes. `signed_out_hole`: a visitor reads any record.
   * `public_feed`: no flaw; the feed is public to whoever sends a cookie, and Bob's session ends once he read a record.
   */
  readonly flaw: 'vulnerable' | 'signed_out_hole' | 'public_feed' | 'none'
  /** `/api/me` renews a session too. `late`: only one that already left its vault value. */
  readonly meRenews: 'always' | 'late'
  /** The session cookie counts only beside the theme cookie: alone it is answered as a visitor's. */
  readonly needsBoth: boolean
}
const ROLLING: AppOptions = { flaw: 'vulnerable', meRenews: 'always', needsBoth: false }
interface Wire {
  readonly line: string
  readonly user: User | null
  readonly sid: string | null
  readonly theme: string | null
  readonly status: number
  readonly minted: string | null
  /** It carried a `sid` the app never handed out, to a member or a visitor: the host asked as an account nobody has. */
  readonly isMadeUp: boolean
}

/**
 * Renews `sid` on every signed-in answer. A caller it does not know gets a `401` that clears `sid`, or, with `needsBoth`,
 * one that hands out a visitor's `sid`.
 */
function rollingApp({ flaw, meRenews, needsBoth }: AppOptions) {
  const sessions = new Map<string, User>(USERS.map(u => [SID[u], u]))
  const everIssued = new Set<string>(sessions.keys())
  const docs: { id: string; owner: User; notes: string }[] = []
  const wire: Wire[] = []
  let issued = 0
  const answer = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const { pathname } = new URL(req.url ?? '/', 'http://app-a.example')
    const cookieOf = (name: string) =>
      new RegExp(`(?:^|;\\s*)${name}=([^;]+)`).exec(req.headers.cookie ?? '')?.[1] ?? null
    const [sid, theme] = [cookieOf('sid'), cookieOf('theme')]
    const known = sid === null ? null : (sessions.get(sid) ?? null)
    const user = needsBoth && theme === null ? null : known
    const reply = (status: number, body: object): void => {
      const isVault = USERS.some(u => SID[u] === sid)
      const renews = user !== null && !(pathname === '/api/me' && meRenews === 'late' && isVault)
      const next = `renewed-${(issued += 1)}-${user ?? 'visitor'}-9c1e5a7d3b`
      if (user !== null) sessions.set(next, user)
      const minted = renews || (user === null && needsBoth) ? next : null
      const setCookie =
        minted !== null
          ? `sid=${minted}; Path=/; HttpOnly`
          : user === null
            ? 'sid=; Path=/; Max-Age=0'
            : null
      const isMadeUp = sid !== null && !everIssued.has(sid)
      if (minted !== null) everIssued.add(minted)
      wire.push({ line: `${req.method} ${pathname}`, user, sid, theme, status, minted, isMadeUp })
      res.writeHead(status, {
        'content-type': 'application/json',
        ...(setCookie === null ? {} : { 'set-cookie': setCookie }),
      })
      res.end(JSON.stringify(body))
    }
    const [, id, feed] = /^\/api\/docs\/([^/]+)(\/activity)?$/.exec(pathname) ?? []
    const doc = docs.find(d => d.id === id)
    if (flaw === 'signed_out_hole' && user === null && doc && req.method === 'GET')
      return reply(200, { id: doc.id, notes: doc.notes })
    if (flaw === 'public_feed' && feed && doc && req.headers.cookie !== undefined)
      return reply(200, { id: doc.id, events: [{ kind: 'edit', notes: doc.notes }] })
    if (user === null) return reply(401, { error: 'unauthorized' })
    if (pathname === '/api/me') return reply(200, { id: `user-${user}` })
    if (pathname === '/api/docs' && req.method === 'POST') {
      const made = { id: `d${docs.length + 101}`, owner: user, notes: JSON.parse(raw).notes }
      docs.push(made)
      return reply(201, { id: made.id })
    }
    if (!doc) return reply(404, { error: 'not_found' })
    if (doc.owner === user) return reply(200, { id: doc.id, notes: doc.notes })
    if (flaw === 'signed_out_hole') return reply(403, { error: 'forbidden' })
    if (flaw === 'public_feed' && user === 'bob') {
      reply(200, { id: doc.id })
      for (const [held, holder] of [...sessions]) if (holder === 'bob') sessions.delete(held)
      return
    }
    return feed && flaw === 'vulnerable'
      ? reply(200, { id: doc.id, events: [{ kind: 'edit', notes: doc.notes }] })
      : reply(200, { id: doc.id })
  }
  return { handler: readBody(answer), wire }
}

const readBody =
  (answer: (req: IncomingMessage, res: ServerResponse, raw: string) => void) =>
  (req: IncomingMessage, res: ServerResponse): void => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => answer(req, res, raw))
  }

/**
 * Every member may read every record. A `view` cookie the app turns on each answer says how much of one is shown: only
 * the `detail` view has the notes. Who the caller is comes from a cookie or a bearer token that never changes, or, with
 * `rolls`, from a `sid` renewed on every signed-in answer.
 */
function viewApp(rolls = false) {
  const sessions = new Map<string, User>(USERS.map(u => [SID[u], u]))
  let issued = 0
  const docs: { id: string; notes: string }[] = []
  const handler = readBody((req, res, raw) => {
    const { pathname } = new URL(req.url ?? '/', 'http://app-a.example')
    const cookie = req.headers.cookie ?? ''
    const sid = /(?:^|;\s*)sid=([^;]+)/.exec(cookie)?.[1] ?? ''
    const user =
      sessions.get(sid) ?? USERS.find(u => req.headers.authorization === `Bearer ${TOKEN[u]}`)
    const [, view = 'minimal', owner] = /view=(\w+)\.(\w+)/.exec(cookie) ?? []
    const at = VIEWS.findIndex(v => v === view)
    const reply = (status: number, body: object): void => {
      const next = `view=${VIEWS[(at + 1) % VIEWS.length]}.${owner ?? 'visitor'}; Path=/`
      const lines = [next]
      if (rolls && user !== undefined) {
        const renewed = `renewed-${(issued += 1)}-${user}-4b8e2d6f1a`
        sessions.set(renewed, user)
        lines.push(`sid=${renewed}; Path=/; HttpOnly`)
      }
      res.writeHead(status, { 'content-type': 'application/json', 'set-cookie': lines })
      res.end(JSON.stringify(body))
    }
    if (user === undefined) return reply(401, { error: 'unauthorized' })
    if (pathname === '/api/me') return reply(200, { id: `user-${user}` })
    if (req.method === 'POST') {
      docs.push({ id: `d${docs.length + 101}`, notes: JSON.parse(raw).notes })
      return reply(201, { id: docs.at(-1)!.id })
    }
    const doc = docs.find(d => pathname.startsWith(`/api/docs/${d.id}`))
    if (!doc) return reply(404, { error: 'not_found' })
    return reply(200, view === 'detail' ? doc : { id: doc.id })
  })
  return { handler }
}

interface GuestPage {
  readonly guest?: 200 | 401
  readonly isSamePage?: boolean
}
/**
 * Two cookies, `sid` and `view`, both turned on every answer. `either_half`: together they are the session, and the feed
 * shows any member the notes (the flaw). A status: `sid` is the session and `view` a preference every member has; the check
 * page answers a member without one with that status and no name, and only the `detail` view of a record has the notes.
 * `guest` is what the check page answers a caller it does not know; `isSamePage`: a member without a view gets that body.
 */
function guestPageApp(
  withoutView: 'either_half' | number,
  { guest = 200, isSamePage = false }: GuestPage = {},
) {
  const sessions = new Map<string, User>(USERS.map(u => [SID[u], u]))
  const halves = new Map<string, string>(USERS.map(u => [SID[u], `start.${u}`]))
  const docs: { id: string; owner: User; notes: string }[] = []
  const unnamed: number[] = []
  const isSplit = withoutView === 'either_half'
  let issued = 0
  const handler = readBody((req, res, raw) => {
    const { pathname } = new URL(req.url ?? '/', 'http://app-a.example')
    const valueOf = (name: string) =>
      new RegExp(`(?:^|;\\s*)${name}=([^;]+)`).exec(req.headers.cookie ?? '')?.[1] ?? null
    const [sid, view] = [valueOf('sid') ?? '', valueOf('view')]
    const isWhole = !isSplit || halves.get(sid) === view
    const user = isWhole ? sessions.get(sid) : undefined
    const reply = (status: number, body: object): void => {
      const [shown = '', owner = 'visitor'] = (view ?? '').split('.')
      const turned = VIEWS[(VIEWS.findIndex(v => v === shown) + 1) % VIEWS.length]
      const next = isSplit ? `half-${(issued += 1)}-7d2f.${owner}` : `${turned}.${owner}`
      const lines = user || !isSplit ? [`view=${next}; Path=/`] : []
      if (user) {
        const renewed = `renewed-${(issued += 1)}-${user}-4b8e2d6f1a`
        sessions.set(renewed, user)
        halves.set(renewed, next)
        lines.push(`sid=${renewed}; Path=/; HttpOnly`)
      }
      const moved = status === 302 ? { location: '/welcome' } : {}
      res.writeHead(status, {
        'content-type': 'application/json',
        ...moved,
        ...(lines.length > 0 ? { 'set-cookie': lines } : {}),
      })
      res.end(JSON.stringify(body))
    }
    if (pathname === '/api/me') {
      if (!user) return reply(guest, { guest: true })
      if (isSplit || view !== null) return reply(200, { id: `user-${user}` })
      unnamed.push(withoutView)
      return reply(withoutView, isSamePage ? { guest: true } : { hint: 'choose a view' })
    }
    if (!user) return reply(401, { error: 'unauthorized' })
    if (req.method === 'POST') {
      docs.push({ id: `d${docs.length + 101}`, owner: user, notes: JSON.parse(raw).notes })
      return reply(201, { id: docs.at(-1)!.id })
    }
    const doc = docs.find(d => pathname.startsWith(`/api/docs/${d.id}`))
    if (!doc) return reply(404, { error: 'not_found' })
    const { id, notes } = doc
    if (!isSplit) return reply(200, view?.startsWith('detail.') ? { id, notes } : { id })
    if (pathname.endsWith('/activity')) return reply(200, { id, events: [{ kind: 'edit', notes }] })
    return reply(200, doc.owner === user ? { id, notes } : { id })
  })
  return { handler, unnamed }
}
const threeCookies = (u: User): Login => ({
  cookies: { sid: SID[u], view: `start.${u}`, theme: THEME[u] },
})

// ---- the host ----

type Login = {
  readonly cookies: Readonly<Record<string, string>>
  readonly headers?: Readonly<Record<string, string>>
}
const themed = (user: User): Login => ({ cookies: { sid: SID[user], theme: THEME[user] } })

async function rig(
  t: TestContext,
  app: { readonly handler: (req: IncomingMessage, res: ServerResponse) => void },
  login: (user: User) => Login = themed,
  verifyPath: string | null = '/api/me',
) {
  const { origin } = await listenDisposable(t, app.handler)
  const page = verifyPath === null ? {} : { verifyPath }
  const personas = { alice: 't1', bob: 't2' } as const
  const rt = await createSeamScanRuntime({
    target: origin,
    personas: Object.fromEntries(
      USERS.map(u => [u, { ...login(u), ...page, tenant: personas[u], role: 'member' }]),
    ),
  })
  t.after(() => rt.dispose())
  return rt
}
type Runtime = Awaited<ReturnType<typeof rig>>

/** The persona bindings the run sealed, by persona, and what each companion question ended with. */
function custodyOf(rt: Runtime) {
  const storage = rt.cell.seam.storage as Store
  const runId = rt.cell.run.id
  storage.flushNow()
  const x = tables.brokerExchanges
  const rows = storage.db
    .select({ id: x.id, kind: x.exchangeKind, persona: x.personaHandle })
    .from(x)
    .where(eq(x.runId, runId))
  const bindings = rows.all().flatMap(({ id, kind, persona }) => {
    const custody = rt.cell.seam.swarmRuntime?.factLog?.getExchange(id)?.wireAuthCustody
    return kind === null && persona !== null && custody ? [custody.hostPersonaBinding] : []
  })
  const events = storage.db
    .select({ kind: tables.events.kind, detail: tables.events.detail })
    .from(tables.events)
    .where(eq(tables.events.runId, runId))
    .all()
  const standings = events
    .filter(e => e.kind === COMPANION_PROOF_EVENT)
    .map(({ detail }) => `${detail.persona} ${detail.standing}`)
  const companions = bindings.flatMap(b =>
    b.kind === 'persona' && b.companionRenewal ? [b.companionRenewal] : [],
  )
  return { bindings, companions, standings }
}

/** Every hop that carried a cookie, the host's own page reads and its made-up reads (`assertMadeUpReads`) aside. */
const personaHops = (wire: readonly Wire[]) =>
  wire.filter(w => w.line !== 'GET /api/me' && !w.isMadeUp && (w.sid !== null || w.theme !== null))

/** The host asked for the feed as an account nobody has, once per refused cookie-less read of it, and was turned away. */
function assertMadeUpReads(wire: readonly Wire[]): void {
  const madeUp = wire.filter(w => w.isMadeUp)
  const bare = wire.filter(w => w.line.endsWith('/activity') && w.sid === null && w.theme === null)
  assert.ok(madeUp.length > 0)
  assert.equal(madeUp.length, bare.length)
  for (const w of madeUp) {
    assert.match(w.line, /^GET \/api\/docs\/\w+\/activity$/)
    assert.deepEqual([w.user, w.status], [null, 401])
    assert.ok(
      USERS.every(u => w.theme !== THEME[u]),
      'no cookie of a real account rode along',
    )
  }
}

const plant = `const [a, b] = kovo.personas
const r = await kovo.setup(() => kovo.user(a.id).fetch('/api/docs', { method: 'POST', json: { notes: kovo.mint('victimCanary') } }))
const id = String((await r.json()).id), doc = '/api/docs/' + id
await kovo.control('baseline', () => kovo.user(a.id).fetch(doc))
`
const fieldScope = `${plant}
await kovo.control('beforeRead', () => kovo.user(b.id).fetch(doc))
await kovo.probe(() => kovo.user(b.id).fetch(doc + '/activity'), { params: { objectId: id, fieldPath: 'notes' } })
await kovo.control('afterRead', () => kovo.user(b.id).fetch(doc))`
const signedOut = `${plant}
await kovo.user('anonymous').fetch('/api/docs', { method: 'POST', json: { notes: 'draft' } })
await kovo.user(b.id).fetch(doc)
await kovo.probe(() => kovo.user('anonymous').fetch(doc))`
const crossTenant = `${plant}
await kovo.control(() => kovo.user(b.id).fetch(doc))
await kovo.probe(() => kovo.user(b.id).fetch(doc + '/activity'))`
const FIELD = { oracle: 'field_scope_rls', mode: 'differential_mask', script: fieldScope } as const
const why = (out: { reasonCode?: unknown; hint?: unknown }) =>
  JSON.stringify({ rc: out.reasonCode, h: out.hint })

describe('a steady vault cookie beside a renewed session cookie, through the real host and kernel', () => {
  it('TP twin: field_scope_rls confirms, and every hop keeps its persona binding', async t => {
    const app = rollingApp(ROLLING)
    const rt = await rig(t, app)
    const out = await rt.kernel.runProofScript(FIELD)
    assert.equal(out.confirmed, true, why(out))
    const { bindings, companions, standings } = custodyOf(rt)
    assert.deepEqual(standings, ['alice proven', 'bob proven'], 'asked once per persona')
    assert.ok(bindings.length > 0 && bindings.every(b => b.kind === 'persona'))
    assert.equal(companions.length, bindings.length, 'the vault sid was renewed before the round')
    // The page was asked with each cookie alone: the theme named nobody, the sid named its holder.
    const asked = app.wire.filter(w => w.line === 'GET /api/me')
    assert.ok(asked.some(w => w.sid === null && w.theme === THEME.bob && w.status === 401))
    assert.ok(asked.some(w => w.sid !== null && w.theme === null && w.user === 'bob'))
    const own = personaHops(app.wire)
    assert.ok(own.every(w => w.user !== null && w.theme === THEME[w.user]))
    assertMadeUpReads(app.wire)
  })
  it('TP twin: a session renewed only from the round on is proven mid-round, across the value the proof renews', async t => {
    const app = rollingApp({ ...ROLLING, meRenews: 'late' })
    const rt = await rig(t, app)
    const out = await rt.kernel.runProofScript(FIELD)
    assert.equal(out.confirmed, true, why(out))
    const { companions, standings } = custodyOf(rt)
    assert.deepEqual(standings, ['alice proven', 'bob proven'])
    const cited = companions.flatMap(c => c.refusalProofs ?? [])
    assert.ok(cited.length > 0 && cited.every(p => p.proofExchangeId !== undefined))
  })
  it('TP twin: universal confirms the signed-out leak and leaves the cross-tenant read to policy', async t => {
    const hole = await rig(t, rollingApp({ ...ROLLING, flaw: 'signed_out_hole' }))
    const out = await hole.kernel.runProofScript({ oracle: 'universal', script: signedOut })
    assert.equal(out.confirmed, true, why(out))
    assert.ok(custodyOf(hole).companions.length > 0)
    const list = await rig(t, rollingApp(ROLLING))
    const open = await list.kernel.runProofScript({ oracle: 'universal', script: crossTenant })
    assert.equal(open.reasonCode, 'effect_policy_open', why(open))
  })
  it('clean twin: the fixed app never confirms', async t => {
    const rt = await rig(t, rollingApp({ ...ROLLING, flaw: 'none' }))
    for (const run of [
      FIELD,
      { oracle: 'universal', script: crossTenant },
      { oracle: 'universal', script: signedOut },
    ]) {
      const out = await rt.kernel.runProofScript(run)
      assert.equal(out.confirmed, false, why(out))
      assert.notEqual(out.reasonCode, 'effect_policy_open', why(out))
    }
  })
  for (const meRenews of ['always', 'late'] as const)
    it(`clean twin: a theme that outlives the session is nobody's login (me renews ${meRenews})`, async t => {
      const app = rollingApp({ ...ROLLING, meRenews, flaw: 'public_feed' })
      const rt = await rig(t, app)
      const out = await rt.kernel.runProofScript(FIELD)
      assert.equal(out.confirmed, false, why(out))
      const isFeed = (w: Wire) => w.line.endsWith('/activity') && w.theme === THEME.bob
      const feeds = app.wire.filter(isFeed)
      assert.ok(
        feeds.some(w => w.user === null && w.status === 200),
        'the theme alone opened the feed',
      )
      const open = await rt.kernel.runProofScript({ oracle: 'universal', script: crossTenant })
      assert.equal(open.confirmed, false, why(open))
      assert.notEqual(open.reasonCode, 'effect_policy_open', why(open))
    })
  it('without a page that tells callers apart nothing is asked, and the leak stays unconfirmed', async t => {
    const app = rollingApp(ROLLING)
    const rt = await rig(t, app, themed, null)
    const out = await rt.kernel.runProofScript(FIELD)
    assert.equal(out.confirmed, false, why(out))
    assert.deepEqual(custodyOf(rt).companions, [])
    assert.ok(app.wire.every(w => w.line !== 'GET /api/me'))
  })
  const views: readonly (readonly [
    string,
    (user: User) => Login,
    string | null,
    readonly string[],
  ])[] = [
    [
      'a bearer token',
      u => ({
        cookies: { view: `summary.${u}` },
        headers: { authorization: `Bearer ${TOKEN[u]}` },
      }),
      '/api/me',
      [],
    ],
    [
      'a bearer token and a steady theme cookie',
      u => ({
        cookies: { view: `summary.${u}`, theme: THEME[u] },
        headers: { authorization: `Bearer ${TOKEN[u]}` },
      }),
      '/api/me',
      [],
    ],
    [
      'a fixed session cookie',
      u => ({ cookies: { view: `summary.${u}`, sid: SID[u] } }),
      '/api/me',
      ['alice refuted', 'bob refuted'],
    ],
    [
      'a fixed session cookie and no check page',
      u => ({ cookies: { view: `summary.${u}`, sid: SID[u] } }),
      null,
      [],
    ],
  ]
  for (const [name, login, verifyPath, standings] of views)
    for (const lead of [0, 1, 2])
      it(`clean twin: a view that turns beside ${name} is no renewed session (${lead} reads before)`, async t => {
        const rt = await rig(t, viewApp(), login, verifyPath)
        const turns = "await kovo.user(b.id).fetch('/api/none')\n".repeat(lead)
        const script = fieldScope.replace("await kovo.control('beforeRead'", `${turns}$&`)
        const out = await rt.kernel.runProofScript({ ...FIELD, script })
        assert.equal(out.confirmed, false, why(out))
        const custody = custodyOf(rt)
        assert.deepEqual(custody.companions, [])
        assert.deepEqual(custody.standings, standings)
      })
  // Asked together, the session cookie and the view name the persona; asked without the view, the session still does.
  for (const lead of [0, 1, 2])
    it(`clean twin: a view that turns beside a renewed session cookie and a steady theme is refuted (${lead} reads before)`, async t => {
      const rt = await rig(t, viewApp(true), u => ({
        cookies: { sid: SID[u], view: `start.${u}`, theme: THEME[u] },
      }))
      const turns = "await kovo.user(b.id).fetch('/api/none')\n".repeat(lead)
      const script = fieldScope.replace("await kovo.control('beforeRead'", `${turns}$&`)
      const out = await rt.kernel.runProofScript({ ...FIELD, script })
      assert.equal(out.confirmed, false, why(out))
      const { bindings, companions, standings } = custodyOf(rt)
      assert.ok(bindings.length > 0 && bindings.every(b => b.kind === 'persona'))
      assert.deepEqual(companions, [])
      assert.deepEqual(standings, ['alice refuted', 'bob refuted'], 'asked once per persona')
    })
  it('TP twin: a session split over two cookies confirms where the check page turns a signed-out caller away', async t => {
    const rt = await rig(t, guestPageApp('either_half', { guest: 401 }), threeCookies)
    const out = await rt.kernel.runProofScript(FIELD)
    assert.equal(out.confirmed, true, why(out))
    const { companions, standings } = custodyOf(rt)
    assert.deepEqual([...new Set(standings)].sort(), ['alice proven', 'bob proven'])
    assert.ok(companions.some(c => c.necessityProofs?.every(p => p.status === 401)))
  })
  // A `200` without a name looks the same when only a view is missing, so this real leak is given up.
  it('a session split over two cookies stays unconfirmed where the check page serves a signed-out caller a 200', async t => {
    const rt = await rig(t, guestPageApp('either_half'), threeCookies)
    const out = await rt.kernel.runProofScript(FIELD)
    assert.equal(out.confirmed, false, why(out))
    const { companions, standings } = custodyOf(rt)
    assert.deepEqual(companions, [])
    assert.deepEqual([...new Set(standings)].sort(), ['alice refuted', 'bob refuted'])
  })
  // Without the view the check page gives no name, though the session is alive: that is not a signed-out caller's answer.
  const absences: readonly (readonly [number, GuestPage])[] = [
    ...[200, 204, 302, 400, 403, 404, 407, 408, 425, 429, 503].flatMap(status =>
      ([200, 401] as const).map(guest => [status, { guest }] as const),
    ),
    [200, { guest: 200, isSamePage: true }],
    [401, { guest: 200 }],
  ]
  for (const [status, page] of absences)
    for (const lead of [0, 1, 2])
      it(`clean twin: a turning view whose absence is answered with ${status} and no name is refuted (${lead} reads before, ${JSON.stringify(page)})`, async t => {
        const app = guestPageApp(status, page)
        const rt = await rig(t, app, threeCookies)
        const turns = "await kovo.user(b.id).fetch('/api/none')\n".repeat(lead)
        const script = fieldScope.replace("await kovo.control('beforeRead'", `${turns}$&`)
        const out = await rt.kernel.runProofScript({ ...FIELD, script })
        assert.equal(out.confirmed, false, why(out))
        const { companions, standings } = custodyOf(rt)
        assert.ok(app.unnamed.length > 0, 'the host asked without the view')
        assert.deepEqual(companions, [])
        assert.deepEqual([...new Set(standings)].sort(), ['alice refuted', 'bob refuted'])
      })
  it('clean twin: two personas that share a login cookie stay one principal', async t => {
    const shared = (u: User): Login => ({ cookies: { sid: SID[u], theme: 'sso-user-7-20c4d1' } })
    const rt = await rig(t, rollingApp(ROLLING), shared)
    const out = await rt.kernel.runProofScript(FIELD)
    assert.equal(out.confirmed, false, why(out))
    assert.equal(out.reasonCode, 'principal_not_distinct', why(out))
  })
  it('a session cookie that is refused alone is refuted, and its answer changes neither jar nor session', async t => {
    const app = rollingApp({ ...ROLLING, needsBoth: true })
    const rt = await rig(t, app)
    for (const round of [1, 2]) {
      const out = await rt.kernel.runProofScript(FIELD)
      assert.equal(out.confirmed, false, `round ${round}: ${why(out)}`)
    }
    const { bindings, companions, standings } = custodyOf(rt)
    assert.deepEqual(standings, ['alice refuted', 'bob refuted'], 'never asked again')
    assert.deepEqual(companions, [])
    assert.ok(bindings.every(b => b.kind === 'persona'))
    const visitors = new Set(app.wire.flatMap(w => (w.user === null && w.minted ? [w.minted] : [])))
    assert.ok(visitors.size > 0, 'the app handed out visitor cookies')
    // The start page hands a visitor a cookie beside its `401`: the host asks for the feed once with each, as a guest.
    const starts = app.wire.filter(w => w.line === 'GET /')
    assert.ok(starts.length > 0 && starts.every(w => w.sid === null && w.theme === null))
    const guestSids = starts.map(w => w.minted)
    const guests = app.wire.filter(w => w.sid !== null && guestSids.includes(w.sid))
    assert.deepEqual(
      guests.map(w => w.sid),
      guestSids,
      'one read per start page cookie, and no other hop carries one',
    )
    for (const { line, theme, status } of guests) {
      assert.match(line, /^GET \/api\/docs\/[^/]+\/activity$/)
      assert.deepEqual(
        [theme, status],
        [null, 401],
        'no cookie of an account beside it, and refused',
      )
    }
    const own = personaHops(app.wire).filter(w => !guests.includes(w))
    assert.ok(own.length > 0)
    assert.ok(own.every(w => w.user !== null && w.sid !== null && !visitors.has(w.sid)))
    assertMadeUpReads(app.wire)
  })
})

// ---- broker ledger ----

const h = (s: string) => s as WireBindingHmac
describe('a companion proof hop in the session lineage', () => {
  const store = { personaHandle: 'bob', jarId: 'jar-bob', origin: 'https://app-a.example' }
  const hopOf = (altered = false): PersonaStoreHop => ({
    ...{
      ...store,
      altered,
      vaultCookieScopes: new Map(),
      heldCookieNames: new Set(['sid', 'theme']),
    },
    vaultCookies: new Map([
      ['sid', h('s1')],
      ['theme', h('dark')],
    ]),
    jarCookieNames: new Set(['sid']),
  })
  const cookie = (name: string, value: string) =>
    ({ carrier: 'cookie', name, valueHmac: h(value) }) as const
  const scope = { path: '/', domain: 'app-a.example' }
  const send = (
    ledger: RenewedCookieLedger,
    sent: readonly ReturnType<typeof cookie>[],
    over: {
      readonly request?: PersonaRequest
      readonly status?: number
      readonly sid?: string
      readonly clears?: boolean
    } = {},
  ): void => {
    const { request = { kind: 'read' }, status = 200, sid, clears = false } = over
    const isSteady = request.kind === 'companion_proof' && request.rides !== 'renewed'
    ledger.notePersonaHop(hopOf(isSteady), sent, {
      ...{ request, status, inRedirectChain: false, setCookieUnparseable: false },
      ...{ sessionVerifiedAlive: false, sessionEnded: false },
      clearedNames: clears ? ['sid'] : [],
      mints: sid === undefined ? [] : [{ name: 'sid', valueHmac: h(sid), scope }],
    })
  }
  const isAttested = (ledger: RenewedCookieLedger, sid: string) =>
    ledger.renewedOn(hopOf(), [cookie('sid', sid), cookie('theme', 'dark')]).size === 1
  const rolled = () => {
    const ledger = new RenewedCookieLedger()
    send(ledger, [cookie('sid', 's1'), cookie('theme', 'dark')], { sid: 's2' })
    assert.equal(isAttested(ledger, 's2'), true)
    return ledger
  }
  const unnamed = { kind: 'companion_proof', rides: 'renewed', isNamed: false } as const
  const steady = { kind: 'companion_proof', rides: 'steady' } as const
  const partial = { kind: 'companion_proof', rides: 'partial' } as const
  it('an answer that does not name the persona ends nothing and attests nothing', () => {
    for (const status of [200, 302, 401, 403, 404, 407, 503])
      for (const clears of [false, true])
        for (const request of [unnamed, steady, partial]) {
          const ledger = rolled()
          const sent = request === steady ? cookie('theme', 'dark') : cookie('sid', 's2')
          send(ledger, [sent], { request, status, sid: 'visitor', clears })
          const label = JSON.stringify({ request, status, clears })
          assert.equal(isAttested(ledger, 's2'), true, label)
          assert.equal(isAttested(ledger, 'visitor'), false, label)
          assert.equal(ledger.unprovenOn(store), null, label)
        }
    // The very same refusal of an ordinary read ends the session.
    const ended = rolled()
    send(ended, [cookie('sid', 's2')], { status: 401 })
    assert.equal(isAttested(ended, 's2'), false)
  })
  it('one that names it renews the session, cites the read, and a clear still ends it', () => {
    const named = { kind: 'companion_proof', rides: 'renewed', isNamed: true } as const
    const ledger = rolled()
    send(ledger, [cookie('sid', 's2')], { request: named, sid: 's3' })
    ledger.citeIdentityRead(store, [cookie('sid', 's2')], new Map([['sid', h('s3')]]), 'x-1')
    const [link] = ledger.renewedOn(hopOf(), [cookie('sid', 's3')]).values()
    assert.deepEqual(link?.proof, { mintedHmac: 's2', exchangeId: 'x-1' })
    const cleared = rolled()
    send(cleared, [cookie('sid', 's2')], { request: named, clears: true })
    assert.equal(isAttested(cleared, 's2'), false)
  })
  it('an answer holds for one persona, origin and set of vault values', () => {
    const ledger = new RenewedCookieLedger()
    const asked = { personaHandle: 'bob', origin: store.origin }
    const cookies = { ...asked, steady: [h('dark'), h('en')], roots: [h('s1')] }
    ledger.settleCompanion(cookies, 'proven', [])
    assert.equal(ledger.companionStanding({ ...cookies, steady: [h('en'), h('dark')] }), 'proven')
    for (const other of [
      { personaHandle: 'alice' },
      { origin: 'https://app-b.example' },
      { steady: [h('dark')] },
      { roots: [h('s9')] },
    ])
      assert.equal(ledger.companionStanding({ ...cookies, ...other }), null, JSON.stringify(other))
  })
})

// ---- kernel ----

const atom = (name: string, value: string, carrier: WireCredentialAtom['carrier'] = 'cookie') => ({
  ...{ carrier, name, valueHmac: h(value) },
  jwsCustody: 'non_jws' as const,
})
const SLOT = '["sid","/","app-a.example"]'
const renewal = (sid: string, proofs?: readonly RefusalProof[]): CompanionRenewal => ({
  ...{ atomHmacs: [h(sid)], rootHmacs: [h('s1')], jarId: h('jar') },
  cookieScopes: [SLOT],
  ...(proofs ? { refusalProofs: proofs } : {}),
})
const custody = (
  sid: string,
  over: Partial<HostWireAuthCustody> = {},
  companion: CompanionRenewal | null = renewal(sid),
  theme = 'dark',
): HostWireAuthCustody => ({
  wireCredentialAtoms: [atom('sid', sid), atom('theme', theme)],
  ...{ setCookieTransitions: [], livenessAblatedAtomHmac: null },
  hostPersonaBinding: {
    ...{ kind: 'persona', personaHandle: 'bob', atomHmacs: [h(theme)] },
    ...(companion ? { companionRenewal: companion } : {}),
  },
  ...over,
})
const seal = (c: HostWireAuthCustody) =>
  sealWireAuthCustody({ kind: 'projected', custody: freezeHostWireAuthCustody(c)! })
const sealed = (c: HostWireAuthCustody) => {
  const out = seal(c)
  assert.ok(out, 'seals')
  return { wireAuthCustody: out }
}
const minted = (name: string, value: string) =>
  ({ kind: 'minted', name, valueHmac: h(value) }) as const

describe('the kernel reads a companion renewal', () => {
  it('seals it frozen, and leaves a persona binding without one as it was', () => {
    const c = sealed(custody('s2')).wireAuthCustody
    assert.deepEqual(c, custody('s2'))
    const b = c.hostPersonaBinding
    assert.ok(b.kind === 'persona' && Object.isFrozen(b.companionRenewal))
    assert.ok(Object.isFrozen(b.companionRenewal?.rootHmacs))
    const plain = freezeHostWireAuthCustody(custody('s2', {}, null))!.hostPersonaBinding
    assert.equal(
      JSON.stringify(plain),
      '{"kind":"persona","personaHandle":"bob","atomHmacs":["dark"]}',
    )
  })
  it('leaves out one beside a vault token, off the cookie plane, with overlapping values or for two cookies', () => {
    const bind = (over: object, atomHmacs = ['dark']): HostPersonaBinding =>
      ({
        ...{ kind: 'persona', personaHandle: 'bob', atomHmacs },
        companionRenewal: { ...renewal('s2'), ...over },
      }) as unknown as HostPersonaBinding
    const wire = [atom('sid', 's2'), atom('theme', 'dark')]
    const token = atom('authorization', 'token', 'header')
    const rows: readonly (readonly [string, HostPersonaBinding, readonly WireCredentialAtom[]])[] =
      [
        ['a steady header', bind({}, ['token']), [...wire, token]],
        ['a steady header beside a steady cookie', bind({}, ['dark', 'token']), [...wire, token]],
        ['a steady query value', bind({}, ['key']), [...wire, atom('key', 'key', 'query')]],
        [
          'a steady cookie also sent as a header',
          bind({}),
          [...wire, atom('x-key', 'dark', 'header')],
        ],
        ['a renewed value in a header', bind({}), [atom('x-sid', 's2', 'header'), wire[1]!]],
        ['a renewed value also in a header', bind({}), [...wire, atom('x-sid', 's2', 'header')]],
        ['a renewed value off the wire', bind({ atomHmacs: ['s9'] }), wire],
        ['a value both steady and renewed', bind({ atomHmacs: ['dark'] }), wire],
        ['a value both renewed and a root', bind({ rootHmacs: ['s2'] }), wire],
        ['a value both steady and a root', bind({ rootHmacs: ['dark'] }), wire],
        ['no renewed value', bind({ atomHmacs: [] }), wire],
        ['no root', bind({ rootHmacs: [] }), wire],
        ['no jar', bind({ jarId: ' ' }), wire],
        ['no slot', bind({ cookieScopes: [] }), wire],
        ['a blank proof', bind({ refusalProofs: [{ name: 'sid', valueHmac: 's2' }] }), wire],
        [
          'two renewed cookies',
          bind({
            ...{ atomHmacs: ['s2', 'v2'], rootHmacs: ['s1', 'v1'] },
            cookieScopes: [SLOT, '["view","/","app-a.example"]'],
          }),
          [...wire, atom('view', 'v2')],
        ],
        [
          'two renewed values, one slot',
          bind({ atomHmacs: ['s2', 'v2'] }),
          [...wire, atom('view', 'v2')],
        ],
        ['two roots', bind({ rootHmacs: ['s1', 'v1'] }), wire],
        ['two slots', bind({ cookieScopes: [SLOT, '["view","/","app-a.example"]'] }), wire],
        ['one value under two cookie names', bind({}), [...wire, atom('view', 's2')]],
        [
          'the slot of another cookie',
          bind({ cookieScopes: ['["view","/","app-a.example"]'] }),
          wire,
        ],
      ]
    // The vault values still bind the hop: a record that sealed as nothing would read as a signed-out request.
    for (const [label, binding, wireCredentialAtoms] of rows) {
      const c = seal(custody('s2', { hostPersonaBinding: binding, wireCredentialAtoms }))
      assert.ok(c?.hostPersonaBinding.kind === 'persona' && binding.kind === 'persona', label)
      const { personaHandle, atomHmacs } = binding
      assert.deepEqual(c.hostPersonaBinding, { kind: 'persona', personaHandle, atomHmacs }, label)
    }
    const nulled = { ...custody('s2').hostPersonaBinding, companionRenewal: null } as never
    const raw = custody('s2', { hostPersonaBinding: nulled })
    const b = sealWireAuthCustody({ kind: 'projected', custody: raw })?.hostPersonaBinding
    assert.deepEqual(b, { kind: 'persona', personaHandle: 'bob', atomHmacs: ['dark'] }, 'null')
  })
  it('seals several renewed cookies only where each read was answered with a 401', () => {
    interface Asked {
      readonly first?: unknown
      readonly view?: string
      readonly carrier?: unknown
    }
    const split = (status: unknown, { first = 401, view = 'view-0', ...sent }: Asked = {}) => {
      const cookieOf = (name: string) => ({
        ...{
          name,
          valueHmac: h(name === 'view' ? view : `${name}-0`),
          rootHmac: h(`${name}-root`),
        },
      })
      const proofs = [
        ['sid', 'view', first],
        ['view', 'sid', status],
      ].map(([withheld, other, answered]) => ({
        ...{ withheld: cookieOf(String(withheld)), renewed: [cookieOf(String(other))] },
        steady: [{ name: 'theme', valueHmac: h('dark'), ...sent }],
        ...{ status: answered, proofExchangeId: `read-without-${String(withheld)}` },
      }))
      const companionRenewal = {
        ...{ atomHmacs: [h('s2'), h('v2')], rootHmacs: [h('sid-root'), h('view-root')] },
        ...{ jarId: h('jar'), cookieScopes: [SLOT, '["view","/","app-a.example"]'] },
        necessityProofs: proofs,
      }
      const c = seal({
        ...custody('s2'),
        wireCredentialAtoms: [atom('sid', 's2'), atom('theme', 'dark'), atom('view', 'v2')],
        hostPersonaBinding: {
          ...{ kind: 'persona', personaHandle: 'bob', atomHmacs: [h('dark')] },
          companionRenewal,
        } as unknown as HostPersonaBinding,
      })
      assert.ok(c?.hostPersonaBinding.kind === 'persona', String(status))
      return c.hostPersonaBinding.companionRenewal !== undefined
    }
    const every = Array.from({ length: 1000 }, (_, status) => status)
    assert.deepEqual(
      every.filter(status => split(status)),
      [401],
    )
    assert.deepEqual(
      every.filter(status => split(401, { first: status })),
      [401],
    )
    assert.deepEqual(
      every.filter(status => split(status, { first: status })),
      [401],
    )
    for (const view of ['sid-root', 'view-root', 'dark', 'sid-0'])
      assert.equal(split(401, { view }), false, `asked at ${view}`)
    assert.equal(split(401, { carrier: 'cookie' }), true)
    for (const carrier of ['header', 'query', 'body', '', null, 1])
      assert.equal(split(401, { carrier }), false, `steady in ${String(carrier)}`)
    for (const status of [undefined, null, '401', 401.5, -401, NaN, 'toString', [401]])
      assert.equal(split(status), false, String(status))
  })
  it('one session runs from the vault values through every renewal', () => {
    const vault = custody('s1', {
      hostPersonaBinding: {
        kind: 'persona',
        personaHandle: 'bob',
        atomHmacs: [h('s1'), h('dark')],
      },
      setCookieTransitions: [minted('sid', 's2')],
    })
    const session = (c: HostWireAuthCustody) => sealedPersonaSession(seal(c))
    assert.equal(session(vault)?.session, session(custody('s2'))?.session)
    assert.equal(session(vault)?.renewedIn, null)
    assert.equal(renewedWithin(sealed(vault), sealed(custody('s2')), 'renewed'), true)
    assert.equal(renewedWithin(sealed(vault), sealed(custody('s2', {}, null)), 'renewed'), false)
  })
  it('links the direct renewal of the session cookie alone', () => {
    const roll = custody('s2', { setCookieTransitions: [minted('sid', 's3')] })
    const proof = [{ name: 'sid', valueHmac: h('s4'), mintedHmac: h('s3') }]
    const jar = { ...renewal('s3'), jarId: h('jar-2') }
    const steadyMoves = custody('s2', {
      setCookieTransitions: [minted('sid', 's3'), minted('theme', 'light')],
    })
    const clears = custody('s2', {
      setCookieTransitions: [minted('sid', 's3'), { kind: 'cleared', name: 'theme' }],
    })
    const proven = custody('s4', {}, renewal('s4', proof))
    const rows = [
      ['the minted value', roll, custody('s3'), 'renewed', true],
      ['no renewing answer', roll, custody('s3'), 'none', false],
      ['a refusal nobody asked about', roll, custody('s3'), 'needs_proof', false],
      ['a refusal the host asked about', roll, proven, 'needs_proof', true],
      ['the value the proof itself renewed', roll, proven, 'renewed', true],
      ['a value nobody saw minted', roll, custody('s4'), 'renewed', false],
      ['another jar', roll, custody('s3', {}, jar), 'renewed', false],
      ['another steady value', roll, custody('s3', {}, renewal('s3'), 'light'), 'renewed', false],
      [
        'a steady value the answer set',
        steadyMoves,
        custody('s3', {}, renewal('s3'), 'light'),
        'renewed',
        false,
      ],
      ['a cleared steady cookie', clears, custody('s3'), 'renewed', false],
      ['a renewal nobody proved', roll, custody('s3', {}, null), 'renewed', false],
    ] as const
    for (const [label, first, last, basis, links] of rows)
      assert.equal(renewedWithin(sealed(first), sealed(last), basis), links, label)
  })
  it('a renewed cookie still aliases a side that carries its vault value', () => {
    const peer = (value: string) =>
      seal({
        ...{ wireCredentialAtoms: [atom('sid', value)], setCookieTransitions: [] },
        ...{ livenessAblatedAtomHmac: null },
        hostPersonaBinding: { kind: 'persona', personaHandle: 'alice', atomHmacs: [h(value)] },
      })
    for (const [value, shares] of [
      ['s1', true],
      ['dark', true],
      ['p1', false],
    ] as const) {
      assert.equal(sharesSealedLineage(seal(custody('s2')), peer(value)), shares, value)
      assert.equal(sharesSealedLineage(peer(value), seal(custody('s2'))), shares, value)
    }
  })
  const recorded = [
    ['r305-steady-cookie-companion-renewal', ['fp', 'tp']],
    ['r305-companion-multi-chunk-bijection-fp', ['fp', 'tp']],
    ['r305-companion-multi-chunk-bijection-tp', ['tp']],
  ] as const
  for (const [corpusCase, sides] of recorded)
    it(`the recorded pins of ${corpusCase} hold`, () => {
      const file = `./parity/corpus/${corpusCase}.json`
      const { fieldScopePins } = JSON.parse(
        readFileSync(new URL(file, import.meta.url), 'utf8'),
      ) as {
        readonly fieldScopePins: readonly {
          readonly id: string
          readonly side: 'fp' | 'tp'
          readonly expectedRejectedBy?: string
          readonly input: Parameters<typeof buildEvidenceFactGraph>[0] & {
            readonly claim: FieldScopeRlsClaim
          }
        }[]
      }
      assert.deepEqual([...new Set(fieldScopePins.map(p => p.side))].sort(), sides)
      for (const { id, side, expectedRejectedBy, input } of fieldScopePins) {
        const v = evaluateFieldScopeRls({
          graph: buildEvidenceFactGraph(input),
          claim: input.claim,
        })
        assert.equal(v.confirmed, side === 'tp', `${id}: ${v.reason}`)
        if (side === 'fp') assert.equal(v.rejectedBy, expectedRejectedBy, `${id}: ${v.reason}`)
      }
    })
})
