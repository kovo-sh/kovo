// @kernel
/**
 * Rung 1, $0: a session split over several rolling cookies (`appSession.0`, `appSession.1`, ...) beside a `theme` cookie
 * that never changes, and a login the renewal clock replaces. Real host path (`createSeamScanRuntimeOnHost` ->
 * `RequestBroker` -> `HostFactLog` -> kernel) against a 127.0.0.1 `app-a`. The leak confirms; an app where one of the
 * renewed cookies is a mere preference, or whose session ended, never does. Defensive QA only: a synthetic app and
 * synthetic personas.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, before, describe, it, type TestContext } from 'node:test'
import {
  COMPANION_PROOF_EVENT,
  RENEWAL_PROOF_EVENT,
} from '../src/server/boundary/transport/broker-renewal-proof.ts'
import { recordDenialCode } from './helpers/field-scope-record-denial.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { why } from './helpers/public-board-lab.ts'
import { PERIODIC } from './helpers/refresh-trigger.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

type User = 'alice' | 'bob'
const USERS = ['alice', 'bob'] as const
const VIEWS = ['summary', 'detail', 'minimal'] as const
type Refusal = 401 | 403 | 404

interface AppOptions {
  /** How many cookies the session is split over. */
  readonly parts: number
  /** A `view` cookie turns on every answer; a record shows its notes only in the `detail` view. */
  readonly hasView: boolean
  /** A `theme` cookie that never changes rides beside the session. */
  readonly hasTheme: boolean
  /** The session counts only beside a theme or a view: two cookies, either of which will do. */
  readonly needsPreference: boolean
  /**
   * `members`: the feed shows any member the notes (the flaw). `public`: whoever sends a cookie may read it. `view`: no
   * feed of its own; every member may read every record. `none`: the feed shows nobody else's notes.
   */
  readonly feed: 'members' | 'public' | 'view' | 'none'
  /** What a member gets on somebody else's record; `200`: the record without its notes. */
  readonly denies: 200 | Refusal
  /** Whether the check page renews a session that still is the vault's. */
  readonly meRenews: 'always' | 'late'
  /** A session is good for one request. */
  readonly singleUse: boolean
  /**
   * When Bob's session ends without a word. `on_part`: once a request carried some but not all of its cookies. `after_mask`:
   * once Bob was turned away from Alice's record.
   */
  readonly ends: 'never' | 'on_part' | 'after_mask'
}
const SPLIT: AppOptions = {
  ...{ parts: 2, hasView: false, hasTheme: true, needsPreference: false },
  ...{ feed: 'members', denies: 200 },
  ...{ meRenews: 'always', singleUse: false, ends: 'never' },
}
interface Wire {
  readonly line: string
  readonly user: User | null
  readonly cookies: ReadonlyMap<string, string>
  readonly status: number
}

function splitApp(o: AppOptions) {
  const sessions = new Map<string, User>()
  const wire: Wire[] = []
  const docs: { readonly id: string; readonly owner: User; readonly notes: string }[] = []
  let issued = 0
  const nameOf = (part: number) => `appSession.${part}`
  /** A new session of `user`, as its cookie values in order. */
  const issue = (user: User): readonly string[] => {
    const id = `s${(issued += 1)}-${user}-9c1e5a7d3b`
    sessions.set(id, user)
    return Array.from({ length: o.parts }, (_, part) => `p${part}.${id}`)
  }
  const vault = new Map(USERS.map(u => [u, issue(u)]))
  const end = (user: User): void => {
    for (const [id, holder] of [...sessions]) if (holder === user) sessions.delete(id)
  }
  const cookiesOf = (user: User, values = vault.get(user) ?? []) => ({
    ...Object.fromEntries(values.map((value, part) => [nameOf(part), value])),
    ...(o.hasView ? { view: `start.${user}` } : {}),
    ...(o.hasTheme ? { theme: `theme-${user}-${issued}` } : {}),
  })
  const logins = new Map(USERS.map(u => [u, cookiesOf(u)]))
  const answer = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const { pathname } = new URL(req.url ?? '/', 'http://app-a.example')
    const cookies = new Map(
      (req.headers.cookie ?? '').split(/;\s*/).flatMap(pair => {
        const at = pair.indexOf('=')
        return at > 0 ? [[pair.slice(0, at), pair.slice(at + 1)] as const] : []
      }),
    )
    const sent = Array.from({ length: o.parts }, (_, part) =>
      (cookies.get(nameOf(part)) ?? '').replace(`p${part}.`, ''),
    )
    const id = sent[0] ?? ''
    const isWhole = sent.every(s => s === id)
    const isPreferred = cookies.has('theme') || cookies.has('view')
    const user = isWhole && (!o.needsPreference || isPreferred) ? (sessions.get(id) ?? null) : null
    if (o.ends === 'on_part' && !isWhole && sent.some(s => sessions.get(s) === 'bob')) end('bob')
    const [view = 'start', viewer = 'visitor'] = (cookies.get('view') ?? '').split('.')
    const reply = (status: number, body: object): void => {
      const isVault = USERS.some(u => vault.get(u)?.[0] === cookies.get(nameOf(0)))
      const keeps = pathname === '/api/me' && o.meRenews === 'late' && isVault
      const lines: string[] = []
      if (user !== null && !keeps) {
        if (o.singleUse) sessions.delete(id)
        issue(user).forEach((value, part) =>
          lines.push(`${nameOf(part)}=${value}; Path=/; HttpOnly`),
        )
      }
      if (o.hasView) {
        const next = VIEWS[(VIEWS.findIndex(v => v === view) + 1) % VIEWS.length]
        lines.push(`view=${next}.${viewer}; Path=/`)
      }
      wire.push({ line: `${req.method} ${pathname}`, user, cookies, status })
      res.writeHead(status, {
        'content-type': 'application/json',
        ...(lines.length > 0 ? { 'set-cookie': lines } : {}),
      })
      res.end(JSON.stringify(body))
    }
    const [, docId, feed] = /^\/api\/docs\/([^/]+)(\/activity)?$/.exec(pathname) ?? []
    const doc = docs.find(d => d.id === docId)
    const events = doc && { id: doc.id, events: [{ kind: 'edit', notes: doc.notes }] }
    if (o.feed === 'public' && feed && events && cookies.size > 0) return reply(200, events)
    if (user === null) return reply(401, { error: 'unauthorized' })
    if (pathname === '/api/me') return reply(200, { id: `user-${user}` })
    if (pathname === '/api/docs' && req.method === 'POST') {
      const made = { id: `d${docs.length + 101}`, owner: user, notes: JSON.parse(raw).notes }
      docs.push(made)
      return reply(201, { id: made.id })
    }
    if (!doc) return reply(404, { error: 'not_found' })
    if (o.feed === 'view') return reply(200, view === 'detail' ? doc : { id: doc.id })
    if (doc.owner === user) return reply(200, { id: doc.id, notes: doc.notes })
    if (feed && events) return reply(200, o.feed === 'members' ? events : { id: doc.id })
    reply(o.denies, o.denies === 200 ? { id: doc.id } : { error: 'refused' })
    if (o.ends === 'after_mask' && user === 'bob') end('bob')
  }
  const handler = (req: IncomingMessage, res: ServerResponse): void => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => answer(req, res, raw))
  }
  /** Signs `user` in again: a new session and a new theme. */
  const login = (user: User) => cookiesOf(user, issue(user))
  return { handler, wire, logins, login }
}
type App = ReturnType<typeof splitApp>

let host: SeamScanSharedHost
before(async () => {
  host = await createSeamScanSharedHost()
})
after(() => host.dispose())

/** `app` in a run whose renewal clock strikes for Bob whenever `/tick` is asked for. */
async function rig(t: TestContext, app: App) {
  const outcomes: string[] = []
  const handler: App['handler'] = (req, res) => {
    if (req.url !== '/tick') return app.handler(req, res)
    void rt.sessions.refresh('bob', PERIODIC, rt.cell.run.id).then(
      outcome => {
        outcomes.push(outcome)
        res.writeHead(200, { 'content-type': 'application/json' }).end('{"ok":true}')
      },
      (err: unknown) => res.writeHead(500).end(String(err)),
    )
  }
  const { origin } = await listenDisposable(t, handler)
  const personaOf = (user: User, tenant: string) => ({
    ...{ cookies: app.logins.get(user) ?? {}, tenant, role: 'member', verifyPath: '/api/me' },
    mint: async () => ({
      secret: Object.entries(app.login(user))
        .map(([name, value]) => `${name}=${value}`)
        .join('; '),
    }),
  })
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    { target: origin, personas: { alice: personaOf('alice', 't1'), bob: personaOf('bob', 't2') } },
  )
  t.after(() => rt.dispose())
  const standings = () =>
    host.storage
      .eventsOfKinds(rt.cell.run.id, [COMPANION_PROOF_EVENT])
      .map(({ detail }) => `${detail.persona} ${detail.standing}`)
  const proofs = () => host.storage.eventsOfKinds(rt.cell.run.id, [RENEWAL_PROOF_EVENT])
  return { rt, standings, proofs, outcomes }
}
type Rig = Awaited<ReturnType<typeof rig>>

const TICK = `await kovo.user(a.id).fetch('/tick')\n`
const plant = `const [a, b] = kovo.personas
const r = await kovo.setup(() => kovo.user(a.id).fetch('/api/docs', { method: 'POST', json: { notes: kovo.mint('victimCanary') } }))
const id = String((await r.json()).id), doc = '/api/docs/' + id
await kovo.control('baseline', () => kovo.user(a.id).fetch(doc))
`
const fieldScope = (lead = '', feed = '/activity') => `${plant}${lead}
await kovo.control('beforeRead', () => kovo.user(b.id).fetch(doc))
await kovo.probe(() => kovo.user(b.id).fetch(doc + '${feed}'), { params: { objectId: id, fieldPath: 'notes' } })
await kovo.control('afterRead', () => kovo.user(b.id).fetch(doc))`
const universal = (lead = '', feed = '/activity') => `${plant}${lead}
await kovo.control(() => kovo.user(b.id).fetch(doc))
await kovo.probe(() => kovo.user(b.id).fetch(doc + '${feed}'))`
const FIELD = { oracle: 'field_scope_rls', mode: 'differential_mask' } as const

/** `denies`: what Bob got on the record itself. The list leak confirms beside a masked field only. */
async function assertLeak({ rt }: Rig, denies: AppOptions['denies'], lead = ''): Promise<void> {
  const field = await rt.kernel.runProofScript({ ...FIELD, script: fieldScope(lead) })
  if (denies === 200) assert.equal(field.confirmed, true, why(field))
  else assert.equal(field.reasonCode, recordDenialCode(denies), why(field))
  const open = await rt.kernel.runProofScript({ oracle: 'universal', script: universal(lead) })
  assert.equal(open.reasonCode, 'effect_policy_open', why(open))
}
async function assertClean({ rt }: Rig, lead = ''): Promise<void> {
  for (const run of [
    { ...FIELD, script: fieldScope(lead) },
    { oracle: 'universal', script: universal(lead) },
  ]) {
    const out = await rt.kernel.runProofScript(run)
    assert.equal(out.confirmed, false, why(out))
    assert.notEqual(out.reasonCode, 'effect_policy_open', why(out))
  }
}
/**
 * The record itself is read three times and only the view differs. That a member reads another tenant's record at all is a
 * question of policy `universal` rightly leaves open, so it is only held to confirm nothing.
 */
async function assertViewIsNoLeak({ rt }: Rig, lead: number): Promise<void> {
  const turns = `await kovo.user(b.id).fetch('/api/none')\n`.repeat(lead)
  for (const run of [
    { ...FIELD, script: fieldScope(turns, '') },
    { oracle: 'universal', script: universal(turns, '') },
  ]) {
    const out = await rt.kernel.runProofScript(run)
    assert.equal(out.confirmed, false, why(out))
  }
}
const names = (w: Wire) => [...w.cookies.keys()].sort().join(' ')

describe('a session split over several rolling cookies beside a steady one', () => {
  for (const parts of [2, 3])
    for (const meRenews of ['always', 'late'] as const)
      for (const denies of [200, 401, 403, 404] as const)
        it(`TP twin: ${parts} cookies, the check page renews ${meRenews}, a record is refused with ${denies}`, async t => {
          const app = splitApp({ ...SPLIT, parts, meRenews, denies })
          const r = await rig(t, app)
          await assertLeak(r, denies)
          assert.deepEqual([...new Set(r.standings())].sort(), ['alice proven', 'bob proven'])
          // The theme alone, then all but one cookie in turn, then the session alone.
          const asked = app.wire.filter(w => w.line === 'GET /api/me').map(names)
          const all = Array.from({ length: parts }, (_, part) => `appSession.${part}`)
          const order = [
            'theme',
            ...all.map(left => [...all.filter(n => n !== left), 'theme'].join(' ')),
            all.join(' '),
          ]
          const from = asked.indexOf('theme')
          assert.deepEqual(asked.slice(from, from + order.length), order)
        })
  for (const denies of [401, 403, 404] as const) {
    it(`TP twin: two cookies and no steady one, refused with ${denies}`, async t => {
      const r = await rig(t, splitApp({ ...SPLIT, hasTheme: false, denies }))
      await assertLeak(r, denies)
      assert.deepEqual(r.standings(), [], 'no steady cookie to tell them from')
      assert.ok(r.proofs().length > 0)
    })
    it(`clean twin: two cookies and no steady one, the session ended at the ${denies}`, async t => {
      const ended = { hasTheme: false, feed: 'public', ends: 'after_mask' } as const
      await assertClean(await rig(t, splitApp({ ...SPLIT, ...ended, denies })))
    })
  }
  it('clean twin: the fixed app', async t => {
    for (const denies of [200, 401, 404] as const)
      await assertClean(await rig(t, splitApp({ ...SPLIT, feed: 'none', denies })))
  })
  for (const parts of [1, 2])
    for (const singleUse of [false, true])
      for (const lead of [0, 1, 2])
        it(`clean twin: a view that turns beside ${parts} session cookies, single use ${singleUse} (${lead} reads before)`, async t => {
          const app = splitApp({ ...SPLIT, parts, singleUse, hasView: true, feed: 'view' })
          const r = await rig(t, app)
          await assertViewIsNoLeak(r, lead)
          assert.ok(r.standings().every(s => s.endsWith('refuted')))
          // A sign-in page that gives each caller one request leaves nobody to ask.
          if (!singleUse) assert.ok(r.standings().length > 0)
        })
  for (const lead of [0, 1, 2])
    it(`clean twin: a session that counts beside a theme or a view (${lead} reads before)`, async t => {
      const either = { parts: 1, hasView: true, needsPreference: true, feed: 'view' } as const
      const r = await rig(t, splitApp({ ...SPLIT, ...either }))
      await assertViewIsNoLeak(r, lead)
      assert.deepEqual([...new Set(r.standings())].sort(), ['alice refuted', 'bob refuted'])
    })
  for (const ends of ['on_part', 'after_mask'] as const)
    for (const meRenews of ['always', 'late'] as const)
      for (const denies of [200, 401, 404] as const)
        it(`clean twin: the feed is public and the session ends ${ends}, me renews ${meRenews}, refused with ${denies}`, async t => {
          const app = splitApp({ ...SPLIT, feed: 'public', ends, meRenews, denies })
          await assertClean(await rig(t, app))
          const isFeed = (w: Wire) => w.line.endsWith('/activity') && w.cookies.has('theme')
          assert.ok(
            app.wire.some(w => isFeed(w) && w.user === null && w.status === 200),
            'the feed served a signed-out caller',
          )
        })
})

describe('the clock signs the account in again beside a new steady cookie', () => {
  for (const parts of [1, 2])
    for (const denies of [401, 403, 404] as const) {
      it(`TP twin: in every round, ${parts} cookies, refused with ${denies}`, async t => {
        const app = splitApp({ ...SPLIT, parts, denies })
        const r = await rig(t, app)
        await assertLeak(r, denies, TICK)
        // Neither proof confirms beside a refused record, so each runs once; the clock struck in both.
        assert.deepEqual(r.outcomes, ['refreshed', 'refreshed'])
        // One read of the renewed cookies settled both questions: the next hop is the one the script asked for.
        const at = app.wire.findIndex(
          w => w.status === denies && w.line.startsWith('GET /api/docs/'),
        )
        const next = app.wire.slice(at + 1)
        const probe = next.findIndex(w => w.line.endsWith('/activity'))
        const alone = next.slice(0, probe).filter(w => w.user === 'bob' && !w.cookies.has('theme'))
        assert.equal(alone.length, 1, 'the renewed cookies rode alone once')
        assert.ok(r.proofs().every(({ detail }) => detail.proven === true))
      })
      it(`TP twin: between two proofs, ${parts} cookies, refused with ${denies}`, async t => {
        const r = await rig(t, splitApp({ ...SPLIT, parts, denies }))
        for (const round of [1, 2]) {
          await assertLeak(r, denies)
          const outcome = await r.rt.sessions.refresh('bob', PERIODIC, r.rt.cell.run.id)
          assert.equal(outcome, 'refreshed', `round ${round}`)
        }
      })
      it(`clean twin: the new session ended at the refusal, ${parts} cookies, refused with ${denies}`, async t => {
        const app = splitApp({ ...SPLIT, parts, denies, feed: 'public', ends: 'after_mask' })
        await assertClean(await rig(t, app), TICK)
        assert.ok(app.wire.some(w => w.line.endsWith('/activity') && w.user === null))
      })
    }
})
