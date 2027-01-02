/**
 * A synthetic `app-a` whose sessions end on the server without a word, and whose board is public, for members, or lists
 * the caller's own notes; with the proofs run against it. Defensive QA verification only.
 */
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, before, type TestContext } from 'node:test'
import {
  buildCoverageGapReport,
  formatCoverageGapMarkdown,
} from '../../src/server/app/export/coverage-gaps/coverage-gaps.ts'
import { listenDisposable } from './disposable.ts'
import { mintedLogin } from './isolated-mint.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanRuntimeOptions,
  type SeamScanSharedHost,
} from './seam-scan-runtime.ts'

type User = 'alice' | 'bob'
const USERS = ['alice', 'bob'] as const
const SID = { alice: 'vault-alice-7f3a91c25b', bob: 'vault-bob-4e8d06b51f' } as const
const THEME = { alice: 'theme-dark-61c0', bob: 'theme-light-93be' } as const

export interface AppOptions {
  /** Every signed-in answer re-issues `sid`. */
  readonly renews: boolean
  /** An answer to a caller with a dead `sid` clears it. */
  readonly clears: boolean
  /**
   * `members`: the board needs a living session, so a member who reads it there reads another member's notes. `own`: it
   * needs one too, and lists the caller's own notes only. `public`: any cookie opens it. `open`: it needs none.
   */
  readonly board: 'public' | 'open' | 'members' | 'own'
  /**
   * When a session ends without a word. `after_refusal`: Bob's, once Bob was refused Alice's record. `after_question`:
   * Bob's, once the check page named Bob after that refusal. `after_news`: the caller's, once served `/news`. `owner`:
   * Alice's, once Alice read the record. `never`.
   */
  readonly ends: 'after_refusal' | 'after_question' | 'after_news' | 'owner' | 'never'
  /** Whether a refusal re-issues `sid` as well, where the app renews it (default: it does). */
  readonly renewsRefused?: boolean
  /** What a caller with no living session is answered. */
  readonly refuse?: Refusal
  /** What a member is answered on a record of somebody else; `nulled`: `200`, the record with its notes nulled. */
  readonly denies?: Refusal | 'nulled'
  /** The status the check page fails with from the first `/news` on (default: it answers as ever). */
  readonly checkFails?: Failure
  /** The status the board fails with for a `sid` the app never issued (default: it answers as to anybody signed out). */
  readonly failsStrangers?: Failure
  /** The members' board answers a caller with no living session `200` and an empty list, where others refuse. */
  readonly isEmptySignedOut?: boolean
  /** The board lists its newest notes only, and enough new ones arrive after every read to push the older ones off. */
  readonly drifts?: boolean
}
type Failure = 500 | 503 | 429
export type Refusal = 401 | 403 | 404

const PAGE_SIZE = 3

interface Wire {
  readonly line: string
  readonly user: User | null
  readonly sid: string | null
  readonly theme: string | null
  readonly status: number
}

export function boardApp(options: AppOptions) {
  const { renews, clears, board, ends } = options
  const { refuse = 401, denies = 404, renewsRefused = true } = options
  const { checkFails, failsStrangers, isEmptySignedOut = false, drifts = false } = options
  const sessions = new Map<string, User>(USERS.map(u => [SID[u], u]))
  const everIssued = new Set<string>(sessions.keys())
  const docs: { id: string; owner: User | null; notes: string }[] = []
  const wire: Wire[] = []
  let issued = 0
  let isNewsRead = false
  let isRefused = false
  const issue = (sid: string, user: User): string => {
    sessions.set(sid, user)
    everIssued.add(sid)
    return sid
  }
  /** A fresh login, as a sign-in page would hand it out. */
  const login = (user: User): string => issue(`login-${(issued += 1)}-${user}-2b7d90e4f1`, user)
  const end = (user: User): void => {
    for (const [sid, holder] of [...sessions]) if (holder === user) sessions.delete(sid)
  }
  const answer = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const { pathname } = new URL(req.url ?? '/', 'http://app-a.example')
    const cookies = req.headers.cookie ?? ''
    const cookieOf = (name: string) =>
      new RegExp(`(?:^|;\\s*)${name}=([^;]+)`).exec(cookies)?.[1] ?? null
    // A session token rides as a cookie or, from the token route, as a bearer.
    const bearer = req.headers.authorization?.replace('Bearer ', '') ?? null
    const [sid, theme] = [cookieOf('sid') ?? bearer, cookieOf('theme')]
    const user = sid === null ? null : (sessions.get(sid) ?? null)
    const reply = (status: number, body: object, setCookie?: string): void => {
      const headers: Record<string, string> = { 'content-type': 'application/json' }
      if (setCookie !== undefined) headers['set-cookie'] = setCookie
      else if (user !== null && renews && (renewsRefused || status < 400)) {
        const next = issue(`renewed-${(issued += 1)}-${user}-9c1e5a7d3b`, user)
        headers['set-cookie'] = `sid=${next}; Path=/; HttpOnly`
      } else if (user === null && sid !== null && clears)
        headers['set-cookie'] = 'sid=; Path=/; Max-Age=0'
      wire.push({ line: `${req.method} ${pathname}`, user, sid, theme, status })
      res.writeHead(status, headers)
      res.end(JSON.stringify(body))
    }
    if (pathname === '/board') {
      if (failsStrangers !== undefined && sid !== null && !everIssued.has(sid))
        return reply(failsStrangers, { error: 'unavailable' })
      const isOpen =
        board === 'open' || (board === 'public' ? cookies !== '' || bearer !== null : user !== null)
      if (!isOpen)
        return isEmptySignedOut
          ? reply(200, { items: [] })
          : reply(refuse, { error: 'unauthorized' })
      const listed = docs.filter(d => board !== 'own' || d.owner === user)
      const page = drifts ? listed.slice(-PAGE_SIZE) : listed
      reply(200, { items: page.map(({ id, notes }) => ({ id, notes })) })
      if (drifts)
        for (let n = 0; n < PAGE_SIZE; n += 1)
          docs.push({ id: `d${docs.length + 101}`, owner: null, notes: 'news of the day' })
      return
    }
    // Sign-in routes a script can walk by itself: Bob's session as a cookie, or as a token in the body.
    if (pathname === '/sign-in')
      return reply(200, { ok: true }, `sid=${login('bob')}; Path=/; HttpOnly`)
    if (pathname === '/token') return reply(200, { access_token: login('bob') })
    // The same notes for anybody, whether or not the board asks for a session.
    if (pathname === '/lobby')
      return reply(200, { items: docs.map(({ id, notes }) => ({ id, notes })) })
    if (pathname === '/me' && isNewsRead && checkFails !== undefined)
      return reply(checkFails, { error: 'unavailable' })
    if (user === null) return reply(refuse, { error: 'unauthorized' })
    // A route with a sign-in of its own: it turns a living session away and touches no cookie.
    if (pathname === '/vault') {
      wire.push({ line: `${req.method} ${pathname}`, user, sid, theme, status: 401 })
      return void res
        .writeHead(401, { 'content-type': 'application/json' })
        .end('{"error":"unlock"}')
    }
    if (pathname === '/sign-out') {
      end(user)
      return reply(200, { ok: true }, 'sid=; Path=/; Max-Age=0')
    }
    if (pathname === '/news') {
      isNewsRead = true
      reply(200, { news: [] })
      if (ends === 'after_news') end(user)
      return
    }
    if (pathname === '/me') {
      reply(200, { userId: `user-${user}` })
      if (user === 'bob' && isRefused && ends === 'after_question') end('bob')
      return
    }
    if (pathname === '/docs' && req.method === 'POST') {
      const made = { id: `d${docs.length + 101}`, owner: user, notes: JSON.parse(raw).notes }
      docs.push(made)
      return reply(201, { id: made.id })
    }
    const doc = docs.find(d => pathname === `/docs/${d.id}`)
    if (doc?.owner === user) {
      reply(200, { id: doc.id, notes: doc.notes })
      if (ends === 'owner') end(user)
      return
    }
    if (doc && denies === 'nulled') reply(200, { id: doc.id, notes: null })
    else reply(doc && denies !== 'nulled' ? denies : 404, { error: 'not_found' })
    if (doc && user === 'bob') {
      isRefused = true
      if (ends === 'after_refusal') end('bob')
    }
  }
  const handler = (req: IncomingMessage, res: ServerResponse): void => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => answer(req, res, raw))
  }
  return { handler, wire, login }
}

export type Themes = 'none' | 'both' | 'bob_only'

interface RigOptions {
  /** `none`: the account names no page its sign-in is checked on. */
  readonly check: '/me' | 'none'
  /** The host can sign the account in again. */
  readonly mints: boolean
  /** A proof may sign an account in once more, for itself (`loginAs`). */
  readonly signsIn?: boolean
  /** The host name the app is asked for under, and its port (default: the loopback address). */
  readonly host?: string
  /** What else the run is opened with, once the app's port is known. */
  readonly more?: (
    port: string,
  ) => Pick<SeamScanRuntimeOptions, 'siblingOrigins' | 'custodyManifests' | 'resolve'>
}

let shared: SeamScanSharedHost
before(async () => {
  shared = await createSeamScanSharedHost()
})
after(() => shared.dispose())

export async function rig(
  t: TestContext,
  app: Pick<ReturnType<typeof boardApp>, 'handler' | 'login'>,
  themes: Themes,
  { check, mints, signsIn = false, host, more }: RigOptions = { check: '/me', mints: false },
) {
  const listening = new URL((await listenDisposable(t, app.handler)).origin)
  const origin = host === undefined ? listening.origin : `http://${host}:${listening.port}`
  const isThemed = (u: User) => themes === 'both' || (themes === 'bob_only' && u === 'bob')
  const cookiesOf = (u: User) => ({ sid: SID[u], ...(isThemed(u) ? { theme: THEME[u] } : {}) })
  const personaOf = (u: User, tenant: string) => ({
    ...{ cookies: cookiesOf(u), tenant, role: 'member' },
    ...(check === 'none' ? {} : { verifyPath: check }),
    ...(mints
      ? {
          mint: async () => ({
            secret: Object.entries({ ...cookiesOf(u), sid: app.login(u) })
              .map(([name, value]) => `${name}=${value}`)
              .join('; '),
          }),
        }
      : {}),
  })
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host: shared },
    {
      target: origin,
      ...more?.(listening.port),
      personas: { alice: personaOf('alice', 't1'), bob: personaOf('bob', 't2') },
      ...(signsIn
        ? {
            mintIsolatedSession: async ({ personaHandle }) =>
              mintedLogin({ headers: { Cookie: `sid=${app.login(personaHandle as User)}` } }),
          }
        : {}),
    },
  )
  t.after(() => rt.dispose())
  /** How often the host reported `kind` in this run. */
  const eventCount = (kind: string) => shared.storage.eventsOfKinds(rt.cell.run.id, [kind]).length
  /** The kernel verdicts of this run in storage that claim a leak: confirmed, or left open for policy review. */
  const leakClaims = () =>
    shared.storage
      .listKernelInputSnapshots(rt.cell.run.id)
      .filter(row => row.outcome === 'confirmed' || row.reasonCode === 'effect_policy_open')
      .map(row => `${row.oracle}:${row.outcome}:${row.reasonCode ?? ''}`)
  /** The pages the run log says were not judged. */
  const notJudged = () =>
    shared.storage.runTelemetryRows
      .coverageTelemetry(rt.cell.run.id)
      .events.filter(e => e.kind === 'coding_prove.page_not_judged')
  /** The run's `not_judged` coverage gaps, and the report section that lists them. */
  const notJudgedGaps = () => {
    const report = buildCoverageGapReport(shared.storage, rt.cell.run.id)
    const gaps = report.gaps.filter(g => g.kind === 'not_judged')
    return { gaps, markdown: formatCoverageGapMarkdown(report) }
  }
  return Object.assign(rt, { origin, eventCount, leakClaims, notJudged, notJudgedGaps })
}

export const plant = `const [a, b] = kovo.personas
const r = await kovo.setup(() => kovo.user(a.id).fetch('/docs', { method: 'POST', json: { notes: kovo.mint('victimCanary') } }))
const id = String((await r.json()).id), doc = '/docs/' + id
await kovo.control('baseline', () => kovo.user(a.id).fetch(doc))
`
const fieldScope = `${plant}
await kovo.control('beforeRead', () => kovo.user(b.id).fetch(doc))
await kovo.probe(() => kovo.user(b.id).fetch('/board'), { params: { objectId: id, fieldPath: 'notes' } })
await kovo.control('afterRead', () => kovo.user(b.id).fetch(doc))`
export const universal = `${plant}
await kovo.control(() => kovo.user(b.id).fetch(doc))
await kovo.probe(() => kovo.user(b.id).fetch('/board'))
await kovo.user(b.id).fetch(doc)`
export const RUNS = [
  { oracle: 'field_scope_rls', mode: 'differential_mask', script: fieldScope },
  { oracle: 'universal', script: universal },
] as const
/** `universal` that names the field oracle as its witness. */
export const WITNESSED = {
  oracle: 'universal',
  script: `const [a, b] = kovo.personas.map(p => kovo.user(p.id)), doc = id => '/docs/' + id
await kovo.setup(async () => String((await (await a.fetch('/docs', { method: 'POST', json: { notes: kovo.mint('victimCanary') } })).json()).id))
await kovo.control(id => a.fetch(doc(id)))
await kovo.probe(() => b.fetch('/board'), {
  observe: id => b.fetch(doc(id)),
  params: id => ({ objectId: id, fieldPath: 'notes' }),
  witness: 'field_scope',
})`,
} as const
export const why = (out: { reasonCode?: unknown; hint?: unknown }) =>
  JSON.stringify({ rc: out.reasonCode, h: out.hint })
