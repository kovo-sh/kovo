/**
 * A synthetic `app-a` whose sessions end on the server without a word, and whose board is public, for members, or lists
 * the caller's own notes; with the proofs run against it. Defensive QA verification only.
 */
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, before, type TestContext } from 'node:test'
import { listenDisposable } from './disposable.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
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
   * Bob's, once the check page named Bob after that refusal. `owner`: Alice's, once Alice read the record. `never`.
   */
  readonly ends: 'after_refusal' | 'after_question' | 'owner' | 'never'
  /** Whether a refusal re-issues `sid` as well, where the app renews it (default: it does). */
  readonly renewsRefused?: boolean
  /** What a caller with no living session is answered. */
  readonly refuse?: Refusal
  /** What a member is answered on a record of somebody else. */
  readonly denies?: Refusal
}
export type Refusal = 401 | 403 | 404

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
  const sessions = new Map<string, User>(USERS.map(u => [SID[u], u]))
  const docs: { id: string; owner: User; notes: string }[] = []
  const wire: Wire[] = []
  let issued = 0
  let isRefused = false
  /** A fresh login, as a sign-in page would hand it out. */
  const login = (user: User): string => {
    const sid = `login-${(issued += 1)}-${user}-2b7d90e4f1`
    sessions.set(sid, user)
    return sid
  }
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
      else if (user !== null && renews && (renewsRefused || status < 400)) {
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
      const isOpen = board === 'open' || (board === 'public' ? cookies !== '' : user !== null)
      const listed = docs.filter(d => board !== 'own' || d.owner === user)
      return isOpen
        ? reply(200, { items: listed.map(({ id, notes }) => ({ id, notes })) })
        : reply(refuse, { error: 'unauthorized' })
    }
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
    reply(doc ? denies : 404, { error: 'not_found' })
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
}

let shared: SeamScanSharedHost
before(async () => {
  shared = await createSeamScanSharedHost()
})
after(() => shared.dispose())

export async function rig(
  t: TestContext,
  app: ReturnType<typeof boardApp>,
  themes: Themes,
  { check, mints }: RigOptions = { check: '/me', mints: false },
) {
  const { origin } = await listenDisposable(t, app.handler)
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
    { target: origin, personas: { alice: personaOf('alice', 't1'), bob: personaOf('bob', 't2') } },
  )
  t.after(() => rt.dispose())
  return rt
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
