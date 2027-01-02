// @kernel
/**
 * R1 (rung 1, < 10s, $0): an app that renews its session cookie on every response keeps each persona's host custody.
 *
 *   - Real host path (`createSeamScanRuntime` -> `RequestBroker` -> `HostFactLog` -> kernel) against a 127.0.0.1
 *     `app-a` with sliding sessions: a field leak confirms under `field_scope_rls` and a signed-out leak under
 *     `universal`; the fixed app and the app whose records are public never confirm, even while it rotates a visitor
 *     cookie on every response. A signed-in cross-tenant read has no Tier 1 confirmation under `universal` with any
 *     cookie: it must reach the same open-policy verdict (argued by Tier 2) on renewed cookies as on fixed ones.
 *   - The same host path against an app whose short-lived API token outlives the sign-out by design: never a finding.
 *   - Broker ledger: one renewal chain, and each refusal pinned on its own.
 *   - Kernel seal and the shared persona-session helper.
 * Defensive QA verification only: a synthetic app, synthetic personas and benign canary values.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import {
  BrokerWireAuthCustody,
  hostWireAuthCustodyOf,
  projectWireAuthCustody,
  type WireAuthCustodyInput,
  type WireAuthJar,
} from '../src/server/boundary/transport/wire-auth-atoms.ts'
import {
  freezeHostWireAuthCustody,
  type HostWireAuthCustody,
  type RefusalProof,
  type WireBindingHmac,
} from '../src/server/core/ports/kernel-host-ports.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import {
  renewedWithin as linksRenewal,
  sealedPersonaSession,
  sealWireAuthCustody,
  sharesSealedLineage,
} from '../src/server/kernel/support/evidence-binding-types.ts'
import {
  evaluateFieldScopeRls,
  type FieldScopeRlsClaim,
  renewalBasisOf,
} from '../src/server/kernel/oracles/field-scope-rls.ts'
import { IDENTITY_BASELINE_FAILED_EVENT } from '../src/server/boundary/transport/broker-identity-baseline.ts'
import { personaRequestOf } from '../src/server/boundary/transport/renewed-cookie-lineage.ts'
import type { CookieSlotScope } from '../src/server/boundary/transport/broker-hop-cookies.ts'
import { splitRenewalProofSetCookies } from '../src/server/boundary/transport/broker-renewal-proof.ts'
import { attestedActorStateOf } from '../src/server/kernel/support/attested-actor.ts'
import { eq } from 'drizzle-orm'
import type { Store } from '../src/server/store.ts'
import * as tables from '../src/server/storage/schema.ts'
import { scanExchangesOf } from '../src/server/storage/repos/run-coverage-reads.ts'
import { recordDenialCode } from './helpers/field-scope-record-denial.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

// ---- the synthetic sliding-session app ----

type Variant = 'vulnerable' | 'signed_out_hole' | 'clean' | 'public' | 'expires' | 'step_up'
interface Wire {
  readonly user: string | null
  readonly sid: string | null
  readonly path: string
}
const VAULT = { alice: 'vault-alice-7f3a91c25b', bob: 'vault-bob-4e8d06b51f' } as const

/**
 * Every response renews the caller's `sid`. A signed-out caller is handed a rotating visitor `sid` the same way, except
 * where the hole itself needs a cookie-free visitor. `renews: false` is the same app on fixed sessions; `created` is the
 * status its create route answers.
 */
function slidingApp(variant: Variant, renews: boolean, created: 200 | 201 | 202) {
  const sessions = new Map<string, string | null>([
    [VAULT.alice, 'alice'],
    [VAULT.bob, 'bob'],
  ])
  const docs: { id: string; owner: string; notes: string }[] = []
  const elevated = new Set<string>()
  const wire: Wire[] = []
  let issued = 0
  const answer = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const url = new URL(req.url ?? '/', 'http://app-a.example')
    const sid = /(?:^|;\s*)sid=([^;]+)/.exec(req.headers.cookie ?? '')?.[1] ?? null
    const user = sid === null ? null : (sessions.get(sid) ?? null)
    wire.push({ user, sid, path: `${req.method} ${url.pathname}` })
    const next = `renewed-${(issued += 1)}-${user ?? 'visitor'}-9c1e5a7d3b`
    sessions.set(next, user)
    const reply = (status: number, body: unknown): void => {
      res.writeHead(status, {
        'content-type': 'application/json',
        ...(renews && (user !== null || variant !== 'signed_out_hole')
          ? { 'set-cookie': `sid=${next}; Path=/; HttpOnly; Max-Age=1800` }
          : {}),
      })
      res.end(JSON.stringify(body))
    }
    // `/expire` ends the session as many apps do: a redirect home with a fresh visitor cookie and no clear.
    if (variant === 'expires' && url.pathname === '/expire') {
      sessions.set(next, null)
      res.writeHead(302, { location: '/', 'set-cookie': `sid=${next}; Path=/; HttpOnly` })
      return void res.end()
    }
    // `/leave` signs out: a `200` with a fresh visitor cookie, or a bare `204` that leaves the dead cookie in place.
    if (variant === 'expires' && url.pathname.startsWith('/leave')) {
      if (sid !== null) sessions.set(sid, null)
      sessions.set(next, null)
      if (url.pathname === '/leave/silent') return void res.writeHead(204).end()
      return reply(200, { ok: true })
    }
    // `/admin/step-up` hands out an elevated cookie that only `/admin` requests carry.
    if (variant === 'step_up' && url.pathname === '/admin/step-up') {
      elevated.add(next)
      res.writeHead(200, {
        'content-type': 'application/json',
        'set-cookie': `sid=${next}; Path=/admin; HttpOnly`,
      })
      return void res.end('{"ok":true}')
    }
    const m = /^(?:\/admin)?\/api\/docs\/([^/]+)(\/activity)?$/.exec(url.pathname)
    const doc = m ? docs.find(d => d.id === m[1]) : undefined
    if (variant === 'public' && req.method === 'GET' && doc)
      return reply(200, { id: doc.id, notes: doc.notes })
    // Public by design: the feed serves every visitor who holds a cookie; the record route shows a non-owner no notes.
    if (variant === 'expires' && m?.[2] && doc && sid !== null && sessions.has(sid))
      return reply(200, { id: doc.id, events: [{ kind: 'edit', notes: doc.notes }] })
    if (variant === 'step_up' && m?.[2] && doc && sid !== null && elevated.has(sid))
      return reply(200, { id: doc.id, events: [{ kind: 'edit', notes: doc.notes }] })
    if (variant === 'signed_out_hole' && req.method === 'GET' && doc)
      return user === null || user === doc.owner
        ? reply(200, { id: doc.id, notes: doc.notes })
        : reply(403, { error: 'forbidden' })
    if (user === null) return reply(401, { error: 'unauthorized' })
    if (req.method === 'POST' && url.pathname === '/api/docs') {
      const id = `d${docs.length + 101}`
      docs.push({ id, owner: user, notes: String((JSON.parse(raw) as { notes: unknown }).notes) })
      return reply(created, { id })
    }
    if (!m || !doc) return reply(404, { error: 'not_found' })
    if (doc.owner === user) return reply(200, { id: doc.id, notes: doc.notes })
    // The flaw: the activity feed skips the owner check the record itself enforces.
    if (m[2] && variant === 'vulnerable')
      return reply(200, { id: doc.id, events: [{ kind: 'edit', notes: doc.notes }] })
    return m[2]
      ? reply(200, { id: doc.id, events: [{ kind: 'edit' }] })
      : reply(200, { id: doc.id })
  }
  const handler = (req: IncomingMessage, res: ServerResponse): void => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => answer(req, res, raw))
  }
  return { handler, wire }
}

async function rig(
  t: TestContext,
  variant: Variant,
  tenants: readonly [string, string],
  renews = true,
  created: 200 | 201 | 202 = 201,
) {
  const app = slidingApp(variant, renews, created)
  const listener = await listenDisposable(t, app.handler)
  const rt = await createSeamScanRuntime({
    target: listener.origin,
    personas: {
      alice: { tenant: tenants[0], role: 'member', cookies: { sid: VAULT.alice } },
      bob: { tenant: tenants[1], role: 'member', cookies: { sid: VAULT.bob } },
    },
  })
  t.after(() => rt.dispose())
  return { rt, wire: app.wire }
}

const plant = `const [a, b] = kovo.personas
const r = await kovo.setup(() => kovo.user(a.id).fetch('/api/docs', { method: 'POST', json: { notes: kovo.mint('victimCanary') } }))
const id = String((await r.json()).id), doc = '/api/docs/' + id
await kovo.control('baseline', () => kovo.user(a.id).fetch(doc))
`
const fieldScope = (visitor: boolean): string => `${plant}
${visitor ? 'await kovo.users.anon.fetch(doc)\nawait kovo.users.anon.fetch(doc)' : ''}
await kovo.control('beforeRead', () => kovo.user(b.id).fetch(doc))
await kovo.probe(() => kovo.user(b.id).fetch(doc + '/activity'), { params: { objectId: id, fieldPath: 'notes' } })
await kovo.control('afterRead', () => kovo.user(b.id).fetch(doc))`
const universal = (visitor: boolean): string => `${plant}
${visitor ? 'await kovo.users.anon.fetch(doc)\nawait kovo.users.anon.fetch(doc)' : ''}
await kovo.control(() => kovo.user(b.id).fetch(doc))
await kovo.probe(() => kovo.user(b.id).fetch(doc + '/activity'))`
const signedOut = `${plant}
await kovo.user('anonymous').fetch('/api/docs', { method: 'POST', json: { notes: 'draft' } })
await kovo.user(b.id).fetch(doc)
await kovo.probe(() => kovo.user('anonymous').fetch(doc))`

const FIELD = { oracle: 'field_scope_rls', mode: 'differential_mask' } as const
const why = (out: { reasonCode?: unknown; hint?: unknown }) =>
  JSON.stringify({ rc: out.reasonCode, h: out.hint })

/** `user` really moved off its vault cookie, and every cookie it rode was its own live session. */
function assertRenewedOnWire(wire: readonly Wire[], user: 'alice' | 'bob'): void {
  const sids = wire.filter(w => w.user === user).map(w => w.sid)
  assert.ok(
    sids.some(sid => sid?.startsWith('renewed-')),
    `${user} rode a renewed sid`,
  )
}

describe('sliding session cookies through the real host and kernel', () => {
  it('field_scope_rls: the leak confirms on renewed cookies', async t => {
    const { rt, wire } = await rig(t, 'vulnerable', ['t1', 't1'])
    const out = await rt.kernel.runProofScript({ ...FIELD, script: fieldScope(false) })
    assert.equal(out.confirmed, true, why(out))
    assertRenewedOnWire(wire, 'alice')
    assertRenewedOnWire(wire, 'bob')
  })
  for (const created of [200, 202] as const) {
    it(`field_scope_rls: the leak confirms when the owner's create answers ${created}`, async t => {
      const { rt, wire } = await rig(t, 'vulnerable', ['t1', 't1'], true, created)
      const out = await rt.kernel.runProofScript({ ...FIELD, script: fieldScope(false) })
      assert.equal(out.confirmed, true, why(out))
      assertRenewedOnWire(wire, 'alice')
      assertRenewedOnWire(wire, 'bob')
    })
    it(`clean twin: the fixed app whose create answers ${created} never confirms`, async t => {
      const { rt } = await rig(t, 'clean', ['t1', 't1'], true, created)
      const out = await rt.kernel.runProofScript({ ...FIELD, script: fieldScope(false) })
      assert.equal(out.confirmed, false, why(out))
    })
  }
  it('universal: the signed-out leak confirms beside a renewed owner session', async t => {
    const { rt, wire } = await rig(t, 'signed_out_hole', ['t1', 't2'])
    const out = await rt.kernel.runProofScript({ oracle: 'universal', script: signedOut })
    assert.equal(out.confirmed, true, why(out))
    assertRenewedOnWire(wire, 'alice')
  })
  it('universal: a cross-tenant read reaches the same open-policy verdict as on fixed cookies', async t => {
    for (const renews of [false, true]) {
      const { rt, wire } = await rig(t, 'vulnerable', ['t1', 't2'], renews)
      const out = await rt.kernel.runProofScript({ oracle: 'universal', script: universal(false) })
      assert.equal(out.reasonCode, 'effect_policy_open', why(out))
      if (renews) assertRenewedOnWire(wire, 'bob')
    }
  })
  it('clean twin: neither oracle confirms the fixed app', async t => {
    const { rt } = await rig(t, 'clean', ['t1', 't2'])
    for (const run of [
      { ...FIELD, script: fieldScope(false) },
      { oracle: 'universal', script: universal(false) },
      { oracle: 'universal', script: signedOut },
    ]) {
      const out = await rt.kernel.runProofScript(run)
      assert.equal(out.confirmed, false, why(out))
      assert.notEqual(out.reasonCode, 'effect_policy_open', why(out))
    }
  })
  it('public data read on the visitor cookie of an expiry redirect stays public', async t => {
    const { rt, wire } = await rig(t, 'expires', ['t1', 't1'])
    const script = `${fieldScope(false)}
await kovo.user(a.id).fetch('/expire', { redirect: 'manual' })
await kovo.user(a.id).fetch(doc + '/activity')`
    const out = await rt.kernel.runProofScript({ ...FIELD, script })
    assert.equal(out.confirmed, false, why(out))
    assert.equal(out.reasonCode, 'anon_public_veto', why(out))
    assert.ok(
      wire.some(w => w.user === null && w.sid?.startsWith('renewed-')),
      'the visitor sid rode',
    )
  })
  for (const [path, created] of [
    ['/leave', 201],
    ['/leave/silent', 201],
    ['/leave', 200],
    ['/leave/silent', 200],
  ] as const)
    it(`public data stays public after POST ${path} signs out and clears no cookie (create: ${created})`, async t => {
      const { rt, wire } = await rig(t, 'expires', ['t1', 't1'], true, created)
      const script = `${fieldScope(false)}
await kovo.user(a.id).fetch('${path}', { method: 'POST' })
await kovo.user(a.id).fetch(doc + '/activity')
await kovo.user(a.id).fetch(doc + '/activity')`
      const out = await rt.kernel.runProofScript({ ...FIELD, script })
      assert.equal(out.confirmed, false, why(out))
      assert.equal(out.reasonCode, 'anon_public_veto', why(out))
      assert.ok(
        wire.some(w => w.user === null && w.sid?.startsWith('renewed-')),
        'the visitor sid rode',
      )
    })
  it('a step-up cookie at another path never borrows the masks of the un-elevated session', async t => {
    const { rt, wire } = await rig(t, 'step_up', ['t1', 't1'])
    const script = `${plant}
await kovo.user(b.id).fetch('/admin/step-up')
await kovo.control('beforeRead', () => kovo.user(b.id).fetch(doc))
await kovo.probe(() => kovo.user(b.id).fetch('/admin' + doc + '/activity'), { params: { objectId: id, fieldPath: 'notes' } })
await kovo.control('afterRead', () => kovo.user(b.id).fetch(doc))`
    const out = await rt.kernel.runProofScript({ ...FIELD, script })
    assert.equal(out.confirmed, false, why(out))
    const leak = wire.find(w => w.path.startsWith('GET /admin/api/docs/'))
    const sids = wire.filter(w => w.path.startsWith('GET /api/docs/')).map(w => w.sid)
    assert.ok(leak?.sid && !sids.includes(leak.sid), 'the elevated sid rode the witness alone')
  })
  it('public data stays public while the server rotates every visitor cookie', async t => {
    const { rt, wire } = await rig(t, 'public', ['t1', 't2'])
    const field = await rt.kernel.runProofScript({ ...FIELD, script: fieldScope(true) })
    assert.equal(field.confirmed, false)
    assert.equal(field.reasonCode, 'anon_public_veto', why(field))
    const any = await rt.kernel.runProofScript({ oracle: 'universal', script: universal(true) })
    assert.equal(any.confirmed, false, why(any))
    assert.ok(
      wire.some(w => w.user === null && w.sid?.includes('visitor')),
      'a visitor sid rode',
    )
  })
})

// ---- rolling session middleware ----

type RollingVariant = 'vulnerable' | 'clean' | 'signed_out_hole' | 'visitor_on_404' | 'cut_line'
/** `/api/me` as the app answers `user`, or a visitor (`null`: a `401`; a number: that status); `hit` counts its answers. */
type WhoAmI = (user: 'alice' | 'bob' | null, hit: number) => object | number | null
interface RollingOptions {
  readonly me: WhoAmI
  /** The page the operator checks each persona's sign-in on; `null`: none was named. */
  readonly verifyPath: string | null
  /** A second credential each persona holds, which the app takes just as well. */
  readonly second: 'cookie' | 'bearer' | null
}
const byId: WhoAmI = user => (user === null ? null : { id: `user-${user}`, name: user })
const ROLLING: RollingOptions = { me: byId, verifyPath: '/api/me', second: null }
const SECOND = { alice: 'second-alice-51be07d2c4', bob: 'second-bob-c80f4e93a6' } as const
const PAD = 'k'.repeat(3_600)

/**
 * Rolling-session middleware with three common habits at once, on every response: it clears the spare chunk cookies
 * nobody holds, re-issues a 3,600-character encrypted session cookie, and does so on a `404` as well. A record that is
 * not the caller's is a `404`; `/api/me` answers by caller. `visitor_on_404`: the safe app whose `404` ends the session
 * and hands out a visitor cookie, beside a list any cookie holder may read. Each member's `theme` cookie never changes
 * and is set beside the session.
 */
function rollingApp(variant: RollingVariant, { me }: RollingOptions) {
  type User = 'alice' | 'bob'
  const sessions = new Map<string, User | null>([
    [VAULT.alice, 'alice'],
    [VAULT.bob, 'bob'],
  ])
  const docs: { id: string; owner: string; notes: string }[] = []
  const wire: (Wire & { status: number; cookie: string; bearer: string | null })[] = []
  let issued = 0
  let asked = 0
  const handler = (req: IncomingMessage, res: ServerResponse): void => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const { pathname } = new URL(req.url ?? '/', 'http://app-a.example')
      const sid = /(?:^|;\s*)sid=([^;]+)/.exec(req.headers.cookie ?? '')?.[1] ?? null
      const cookie = req.headers.cookie ?? ''
      const bearer = req.headers.authorization ?? null
      const other = (['alice', 'bob'] as const).find(
        u => bearer === `Bearer ${SECOND[u]}` || cookie.includes(`auth=${SECOND[u]}`),
      )
      const user = (sid === null ? null : sessions.get(sid)) ?? other ?? null
      const reply = (status: number, body: unknown, leaves = false): void => {
        const signsOut = leaves || (variant === 'visitor_on_404' && status === 404)
        const next = `renewed-${(issued += 1)}-${PAD}`
        const holder = signsOut ? null : user
        sessions.set(next, holder)
        const spare = ['sid.2', 'sid.3', 'sid.4'].map(n => `${n}=; Path=/; Max-Age=0; HttpOnly`)
        const session = `sid=${next}; Path=/; HttpOnly; Max-Age=1800`
        const renews = user !== null || variant === 'visitor_on_404'
        // Two members with one value for any cookie read as one principal, so each has a theme of its own.
        const theme = `theme=${user === 'bob' ? 'light' : 'dark'}; Path=/`
        const nameless = variant === 'cut_line' ? [`=${next}; Path=/`] : []
        wire.push({ user, sid, path: `${req.method} ${pathname}`, status, cookie, bearer })
        res.writeHead(status, {
          'content-type': 'application/json',
          'set-cookie': [...spare, ...(renews ? [session, theme] : []), ...nameless],
        })
        res.end(JSON.stringify(body))
      }
      const [, id] = /^\/api\/docs\/([^/]+)$/.exec(pathname) ?? []
      const doc = docs.find(d => d.id === id)
      if (variant === 'visitor_on_404' && pathname === '/api/docs' && req.method === 'GET')
        return sid !== null && sessions.has(sid)
          ? reply(200, { docs: docs.map(d => ({ id: d.id, notes: d.notes })) })
          : reply(401, { error: 'cookie_required' })
      if (variant === 'signed_out_hole' && user === null && doc && req.method === 'GET')
        return reply(200, { id: doc.id, notes: doc.notes })
      if (pathname === '/api/me') {
        const body = me(user, (asked += 1))
        if (body === null || typeof body === 'number')
          return reply(body ?? 401, { error: 'unauthorized' })
        return reply(200, body)
      }
      if (user === null) return reply(401, { error: 'unauthorized' })
      // Signs out and says so only by the visitor cookie it hands out.
      if (pathname === '/api/leave') {
        if (sid !== null) sessions.set(sid, null)
        return reply(200, { ok: true }, true)
      }
      if (pathname === '/api/docs' && req.method === 'POST') {
        const made = { id: `d${docs.length + 101}`, owner: user, notes: JSON.parse(raw).notes }
        docs.push(made)
        return reply(201, { id: made.id })
      }
      if (pathname === '/api/docs') {
        const seen = docs.filter(d => variant === 'vulnerable' || d.owner === user)
        return reply(200, { docs: seen.map(d => ({ id: d.id, notes: d.notes })) })
      }
      return doc && doc.owner === user
        ? reply(200, { id: doc.id, notes: doc.notes })
        : reply(variant === 'signed_out_hole' && doc ? 403 : 404, { error: 'not_found' })
    })
  }
  return { handler, wire }
}

async function rollingRig(
  t: TestContext,
  variant: RollingVariant,
  over: Partial<RollingOptions> = {},
) {
  const options = { ...ROLLING, ...over }
  const app = rollingApp(variant, options)
  const listener = await listenDisposable(t, app.handler)
  const rt = await createSeamScanRuntime({
    target: listener.origin,
    personas: {
      alice: { tenant: 't1', role: 'member', ...rollingPersona('alice', options) },
      bob: { tenant: 't2', role: 'member', ...rollingPersona('bob', options) },
    },
  })
  t.after(() => rt.dispose())
  return { rt, wire: app.wire }
}

const rollingPersona = (user: 'alice' | 'bob', { verifyPath, second }: RollingOptions) => ({
  cookies: { sid: VAULT[user], ...(second === 'cookie' ? { auth: SECOND[user] } : {}) },
  ...(second === 'bearer' ? { headers: { authorization: `Bearer ${SECOND[user]}` } } : {}),
  ...(verifyPath === null ? {} : { verifyPath }),
})

/** What the host stored of a run, what a scan reader sees of it, and the identity proofs its sealed exchanges cite. */
function hostReadsOf(rt: Awaited<ReturnType<typeof createSeamScanRuntime>>) {
  const { swarmRuntime } = rt.cell.seam
  const storage = rt.cell.seam.storage as Store
  const runId = rt.cell.run.id
  storage.flushNow()
  const x = tables.brokerExchanges
  const rows = storage.db
    .select({ id: x.id, kind: x.exchangeKind, path: x.pathAndQuery, status: x.status })
    .from(x)
    .where(eq(x.runId, runId))
    .all()
  const scanned = storage.db.select({ id: x.id }).from(x).where(scanExchangesOf(storage.db, runId))
  const proofs = rows.flatMap(({ id }) => {
    const b = swarmRuntime?.factLog?.getExchange(id)?.wireAuthCustody?.hostPersonaBinding
    return b?.kind === 'renewed_persona' ? (b.refusalProofs ?? []) : []
  })
  return { rows, scanned: scanned.all().map(({ id }) => id), proofs }
}

/** No script asks `/api/me`: only the host does, on the page the operator named. */
const rollingField = `${plant}
await kovo.control('beforeRead', () => kovo.user(b.id).fetch(doc))
await kovo.probe(() => kovo.user(b.id).fetch('/api/docs'), { params: { objectId: id, fieldPath: 'notes' } })
await kovo.control('afterRead', () => kovo.user(b.id).fetch(doc))`
const rollingUniversal = `${plant}
await kovo.control(() => kovo.user(b.id).fetch(doc))
await kovo.probe(() => kovo.user(b.id).fetch('/api/docs'))`
/** The owner misses once, and reads its record on the cookie that miss renewed; then nobody signed in reads it. */
const rollingSignedOut = `${plant.replace("await kovo.control('baseline'", "await kovo.user(a.id).fetch('/api/docs/none')\nawait kovo.control('baseline'")}
await kovo.user('anonymous').fetch('/api/docs', { method: 'POST', json: { notes: 'draft' } })
await kovo.user(b.id).fetch(doc)
await kovo.probe(() => kovo.user('anonymous').fetch(doc))`

describe('rolling session middleware: spare chunk clears, long cookies and renewal on a 404', () => {
  it('TP twin: field_scope_rls carries the list leak across the refused reads to the open-policy verdict', async t => {
    const { rt, wire } = await rollingRig(t, 'vulnerable')
    const out = await rt.kernel.runProofScript({ ...FIELD, script: rollingField })
    assert.equal(out.reasonCode, recordDenialCode(404), why(out))
    const bob = wire.filter(w => w.user === 'bob').map(w => `${w.path} ${w.status}`)
    const miss = bob.findIndex(p => p.endsWith(' 404'))
    assert.deepEqual(bob.slice(miss + 1, miss + 3), ['GET /api/me 200', 'GET /api/docs 200'])
  })
  it('TP twin: universal confirms the signed-out leak, and the list leak reaches the open-policy verdict', async t => {
    const list = await rollingRig(t, 'vulnerable')
    const open = await list.rt.kernel.runProofScript({
      ...{ oracle: 'universal', script: rollingUniversal },
    })
    assert.equal(open.reasonCode, 'effect_policy_open', why(open))
    const hole = await rollingRig(t, 'signed_out_hole')
    const out = await hole.rt.kernel.runProofScript({
      ...{ oracle: 'universal', script: rollingSignedOut },
    })
    assert.equal(out.confirmed, true, why(out))
  })
  it('clean twin: neither oracle finds anything', async t => {
    const { rt } = await rollingRig(t, 'clean')
    for (const run of [
      { ...FIELD, script: rollingField },
      { oracle: 'universal', script: rollingUniversal },
      { oracle: 'universal', script: rollingSignedOut },
    ]) {
      const out = await rt.kernel.runProofScript(run)
      assert.equal(out.confirmed, false, why(out))
      assert.notEqual(out.reasonCode, 'effect_policy_open', why(out))
    }
  })
  it('clean twin: a 404 that hands out a visitor cookie never speaks for the persona', async t => {
    const { rt, wire } = await rollingRig(t, 'visitor_on_404')
    const field = await rt.kernel.runProofScript({ ...FIELD, script: rollingField })
    assert.equal(field.confirmed, false, why(field))
    assert.equal(field.reasonCode, 'anon_public_veto', why(field))
    assert.ok(wire.some(w => w.user === null && w.path === 'GET /api/me' && w.sid !== null))
    const any = await rt.kernel.runProofScript({ oracle: 'universal', script: rollingUniversal })
    assert.equal(any.confirmed, false, why(any))
  })
  const shapes: readonly (readonly [string, WhoAmI])[] = [
    [
      'userId, organizationId and role',
      u => u && { userId: `u-${u}`, organizationId: `o-${u}`, role: u },
    ],
    ['an email alone', u => u && { email: `${u}@app-a.example` }],
    [
      'a nested subject beside a nonce',
      (u, n) => u && { data: { me: { sub: `s-${u}` } }, nonce: `n-${n}` },
    ],
  ]
  for (const [name, me] of shapes)
    it(`the host proves the cookie by ${name}: the leak stays an open policy and cites the read, the fixed app stays clean`, async t => {
      const { rt, wire } = await rollingRig(t, 'vulnerable', { me })
      const out = await rt.kernel.runProofScript({ ...FIELD, script: rollingField })
      assert.equal(out.reasonCode, recordDenialCode(404), why(out))
      const read = hostReadsOf(rt)
      const kinds = new Set(read.rows.map(r => r.kind))
      assert.deepEqual([...kinds].sort(), ['host_identity_read', 'host_renewal_proof', null])
      assert.ok(read.rows.every(r => (r.kind === null) !== (r.path === '/api/me')))
      assert.deepEqual(
        new Set(read.scanned),
        new Set(read.rows.flatMap(r => (r.kind ? [] : [r.id]))),
      )
      // The witness itself cites the stored read that proved its cookie.
      const cited = read.proofs.map(p => read.rows.find(r => r.id === p.proofExchangeId)?.kind)
      assert.ok(
        cited.length > 0 && cited.every(kind => kind === 'host_renewal_proof'),
        String(cited),
      )
      // A proof hop carries the one cookie it asks about; every other bob hop after the first carries the theme too.
      const asked = wire.filter(w => w.path === 'GET /api/me' && w.user === 'bob')
      assert.ok(asked.some(w => w.sid !== null && !w.cookie.includes('theme=')))
      assert.ok(wire.some(w => w.path === 'GET /api/docs' && w.cookie.includes('theme=light')))
      const fixed = await rollingRig(t, 'clean', { me })
      const safe = await fixed.rt.kernel.runProofScript({ ...FIELD, script: rollingField })
      assert.equal(safe.confirmed, false, why(safe))
    })
  it('asks every caller once, in turns, before the first request of the script', async t => {
    const { rt, wire } = await rollingRig(t, 'vulnerable')
    await rt.kernel.runProofScript({ ...FIELD, script: rollingField })
    const users = wire.slice(0, 6).map(w => `${w.path} ${w.user}`)
    const round = ['alice', 'bob', null].map(u => `GET /api/me ${u}`)
    assert.deepEqual(users, [...round, ...round])
  })
  it('asks a visitor again with the cookie the app handed it, and keeps that cookie to that read', async t => {
    const { rt, wire } = await rollingRig(t, 'visitor_on_404')
    await rt.kernel.runProofScript({ ...FIELD, script: rollingField })
    const visitors = wire.slice(0, 7).filter(w => w.user === null)
    assert.deepEqual(
      visitors.map(w => [w.path, w.sid === null]),
      [
        ['GET /api/me', true],
        ['GET /api/me', true],
        ['GET /api/me', false],
      ],
    )
    const [handed] = visitors.map(w => w.sid).filter(sid => sid !== null)
    assert.equal(wire.filter(w => w.sid === handed).length, 1)
  })
  const guests: readonly (readonly [string, WhoAmI])[] = [
    ['a 401', byId],
    ['a guest id', u => ({ userId: u ? `u-${u}` : 'guest-7' })],
    ['a new guest id every time', (u, n) => ({ userId: u ? `u-${u}` : `guest-${n}` })],
    [
      'the same defaults as everybody',
      u => ({ ...(u && { userId: `u-${u}` }), unread: 0, beta: false }),
    ],
  ]
  for (const [name, me] of guests)
    it(`clean twin: a 404 that signs out and hands out a visitor cookie, whose visitor gets ${name}`, async t => {
      const { rt } = await rollingRig(t, 'visitor_on_404', { me })
      const out = await rt.kernel.runProofScript({ ...FIELD, script: rollingField })
      assert.equal(out.confirmed, false, why(out))
      assert.deepEqual(hostReadsOf(rt).proofs, [])
    })
  it('a page that turned one visitor away proves nothing, and says so', async t => {
    for (const status of [429, 503]) {
      const me: WhoAmI = (u, n) => (u ? { userId: `u-${u}` } : n > 3 ? status : null)
      const { rt } = await rollingRig(t, 'vulnerable', { me })
      const out = await rt.kernel.runProofScript({ ...FIELD, script: rollingField })
      assert.equal(out.confirmed, false, why(out))
      const store = rt.cell.seam.storage as Store
      const failed = store.db
        .select({ kind: tables.events.kind, detail: tables.events.detail })
        .from(tables.events)
        .where(eq(tables.events.runId, rt.cell.run.id))
        .all()
        .filter(e => e.kind === IDENTITY_BASELINE_FAILED_EVENT)
      assert.equal(failed.length, 1)
      assert.equal(failed[0]?.detail.status, status)
      assert.deepEqual(hostReadsOf(rt).proofs, [])
    }
  })
  it('clean twin: a sign-out between the refused read and the next one ends the session', async t => {
    const { rt } = await rollingRig(t, 'visitor_on_404')
    const leave = "await kovo.user(b.id).fetch('/api/leave', { method: 'POST' })\nawait kovo.probe("
    const script = rollingField.replace('await kovo.probe(', leave)
    assert.notEqual(script, rollingField)
    const out = await rt.kernel.runProofScript({ ...FIELD, script })
    assert.equal(out.confirmed, false, why(out))
    assert.deepEqual(hostReadsOf(rt).proofs, [])
  })
  for (const second of ['cookie', 'bearer'] as const)
    it(`clean twin: a second ${second} credential never speaks for the visitor cookie beside it`, async t => {
      const { rt, wire } = await rollingRig(t, 'visitor_on_404', { second })
      const script = `${rollingField}\nawait kovo.user(b.id).fetch('/api/docs')`
      await rt.kernel.runProofScript({ ...FIELD, script })
      const read = hostReadsOf(rt)
      const answers = read.rows.filter(r => r.kind === 'host_renewal_proof').map(r => r.status)
      assert.ok(answers.length > 0 && answers.every(status => status === 401), String(answers))
      assert.deepEqual(read.proofs, [])
      const alone = wire.filter(w => w.path === 'GET /api/me' && w.status === 401 && w.sid !== null)
      assert.ok(alone.some(w => w.bearer === null && !w.cookie.includes('auth=')))
    })
  it('without an identity path, or with an unreadable Set-Cookie, the leak stays unconfirmed', async t => {
    for (const [variant, verifyPath] of [
      ['vulnerable', null],
      ['vulnerable', '/api/missing'],
      ['cut_line', '/api/me'],
    ] as const) {
      const { rt, wire } = await rollingRig(t, variant, { verifyPath })
      const out = await rt.kernel.runProofScript({ ...FIELD, script: rollingField })
      assert.equal(out.confirmed, false, `${variant} ${verifyPath}: ${why(out)}`)
      if (verifyPath === null) assert.ok(wire.every(w => w.path !== 'GET /api/me'))
    }
  })
})

// ---- a proof hop answered as to a new browser ----

/** What `/api/me` answers a caller that shows its session cookie and no device cookie: the host's proof hop. */
interface ProofAnswer {
  readonly status: number
  /** The `sid` line of the answer, given the next live value. */
  readonly sid: (next: string) => string
}
const RENEWING: ProofAnswer = { status: 200, sid: next => `sid=${next}; Path=/; HttpOnly` }
interface DeviceWire {
  readonly user: string | null
  readonly line: string
  readonly status: number
  readonly sid: string | null
  readonly device: string | null
  readonly csrf: string | null
  readonly setCookie: readonly string[]
  /** It carried a `sid` the app never handed out: the host asked as an account nobody has. */
  readonly isMadeUp: boolean
}

/**
 * Renewed sessions beside a device cookie: every answer to a member renews its `sid`, a `404` too, and a caller without a
 * device cookie is handed one. The proof hop spends the `sid` it carried, so only the one it renews lives on. Each answer names the anti-forgery token of its page in a header, and
 * `/api/me` in its body as well.
 */
function deviceApp(leaks: boolean, proof: ProofAnswer) {
  const sessions = new Map<string, string>([
    [VAULT.alice, 'alice'],
    [VAULT.bob, 'bob'],
  ])
  const everIssued = new Set<string>(sessions.keys())
  const docs: { id: string; owner: string; notes: string }[] = []
  const wire: DeviceWire[] = []
  let issued = 0
  const handler = (req: IncomingMessage, res: ServerResponse): void => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const { pathname } = new URL(req.url ?? '/', 'http://app-a.example')
      const cookieOf = (name: string) =>
        new RegExp(`(?:^|;\\s*)${name}=([^;]+)`).exec(req.headers.cookie ?? '')?.[1] ?? null
      const [sid, device] = [cookieOf('sid'), cookieOf('device')]
      const user = (sid === null ? null : sessions.get(sid)) ?? null
      const reply = (status: number, body: object, spends = false): void => {
        const n = (issued += 1)
        const setCookie: string[] = []
        const isMadeUp = sid !== null && !everIssued.has(sid)
        if (user !== null) {
          const next = `renewed-${n}-${user}-5b7d20c9e1`
          sessions.set(next, user)
          everIssued.add(next)
          if (spends && status === 200) sessions.delete(sid!)
          setCookie.push((spends ? proof : RENEWING).sid(next))
          if (device === null) setCookie.push(`device=device-${n}-${user}-83fa1c; Path=/`)
        }
        const csrf = (req.headers['x-csrf-token'] as string | undefined) ?? null
        const line = `${req.method} ${pathname}`
        wire.push({ user, line, status, sid, device, csrf, setCookie, isMadeUp })
        const token = pathname === '/api/me' ? `me-token-${n}-0a6e94` : 'form-token-6c18d3b7'
        res.writeHead(status, {
          'content-type': 'application/json',
          'x-csrf-token': token,
          'set-cookie': setCookie,
        })
        res.end(JSON.stringify(pathname === '/api/me' ? { ...body, csrfToken: token } : body))
      }
      if (user === null) return reply(401, { error: 'unauthorized' })
      if (pathname === '/api/me')
        return sid !== VAULT[user as 'alice' | 'bob'] && device === null
          ? reply(proof.status, proof.status === 200 ? { id: `user-${user}` } : {}, true)
          : reply(200, { id: `user-${user}` })
      if (pathname === '/api/docs' && req.method === 'POST') {
        const made = { id: `d${docs.length + 101}`, owner: user, notes: JSON.parse(raw).notes }
        docs.push(made)
        return reply(201, { id: made.id })
      }
      if (pathname === '/api/docs')
        return reply(200, { docs: docs.filter(d => leaks || d.owner === user) })
      const doc = docs.find(d => pathname === `/api/docs/${d.id}` && d.owner === user)
      return doc ? reply(200, doc) : reply(404, { error: 'not_found' })
    })
  }
  return { handler, wire }
}

/** Bob is refused once, so the host asks about the cookie that handed out right before his write. */
const missThenWrite = `${plant}
await kovo.user(b.id).fetch(doc)
await kovo.user(b.id).fetch('/api/docs', { method: 'POST', json: { notes: 'mine' } })`

/** Runs `script` and splits bob's hops at the first proof hop; the host's made-up reads are no hop of his. */
async function deviceRun(
  t: TestContext,
  leaks: boolean,
  proof: ProofAnswer = RENEWING,
  script = rollingField,
) {
  const app = deviceApp(leaks, proof)
  const listener = await listenDisposable(t, app.handler)
  const persona = (user: 'alice' | 'bob', tenant: string) => ({
    ...{ tenant, role: 'member', cookies: { sid: VAULT[user] }, verifyPath: '/api/me' },
  })
  const rt = await createSeamScanRuntime({
    target: listener.origin,
    personas: { alice: persona('alice', 't1'), bob: persona('bob', 't2') },
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({ ...FIELD, script })
  const madeUp = app.wire.filter(w => w.isMadeUp)
  const bob = app.wire.filter(w => w.sid !== null && !w.isMadeUp && !w.sid.includes('alice'))
  const at = bob.findIndex(
    w => w.line === 'GET /api/me' && w.device === null && w.sid !== VAULT.bob,
  )
  assert.ok(at > 0, 'the host asked with the unproven cookie alone')
  return { out, before: bob.slice(0, at), asked: bob[at]!, after: bob.slice(at + 1), madeUp }
}
const mintedBy = (hop: DeviceWire | undefined, name: string): string | undefined =>
  hop?.setCookie
    .find(l => l.startsWith(`${name}=`))
    ?.slice(name.length + 1)
    .split(';')[0]

describe('a renewal proof hop changes nothing of the jar but the cookies it asks about', () => {
  it('TP twin: the leak stays an open policy on one device cookie, and the session the proof hop spent goes on', async t => {
    const { out, before, asked, after, madeUp } = await deviceRun(t, true)
    assert.equal(out.reasonCode, recordDenialCode(404), why(out))
    const held = before.findLast(w => w.device !== null)?.device
    assert.ok(held)
    assert.ok(mintedBy(asked, 'device'), 'the answer handed out another device cookie')
    const own = after.filter(w => w.line !== 'GET /api/me')
    assert.deepEqual(new Set(own.map(w => w.device)), new Set([held]))
    assert.equal(after[0]?.sid, mintedBy(asked, 'sid'), 'the sid the proof hop renewed rides next')
    assert.ok(own.every(w => w.user === 'bob'))
    const refused = ['GET /api/docs', 401, null, null, []]
    assert.deepEqual(
      madeUp.map(w => [w.line, w.status, w.user, w.device, w.setCookie]),
      [refused],
      'the one round asked once as an account nobody has, with no cookie of the jar',
    )
  })
  it('clean twin: the fixed app never confirms', async t => {
    const { out, madeUp } = await deviceRun(t, false)
    assert.equal(out.confirmed, false, why(out))
    assert.deepEqual(madeUp, [], 'nothing leaked, so no page is asked for again')
  })
  it('the anti-forgery token of its answer never replaces the one a write sends', async t => {
    const { after } = await deviceRun(t, true, RENEWING, missThenWrite)
    assert.equal(after[0]?.line, 'POST /api/docs', 'the write follows the proof hop')
    assert.equal(after[0]?.csrf, 'form-token-6c18d3b7')
  })
  it('a session cookie minted outside a 2xx is discarded: the jar keeps the one it asked about', async t => {
    const { out, asked, after } = await deviceRun(t, true, { ...RENEWING, status: 503 })
    assert.equal(out.confirmed, false, why(out))
    assert.equal(after[0]?.sid, asked.sid)
  })
  it('a cleared session cookie is cleared, whatever the status', async t => {
    for (const status of [200, 401, 503]) {
      const sid = () => 'sid=; Path=/; Max-Age=0'
      const { out, asked, after } = await deviceRun(t, true, { status, sid })
      assert.equal(out.confirmed, false, why(out))
      assert.ok(after.length > 0, 'bob asked on')
      assert.ok(
        after.every(w => w.sid !== asked.sid),
        String(status),
      )
    }
  })
  it('splits each Set-Cookie line, folded ones included, by name, action and status', () => {
    const only = [{ name: 'sid', valueHmac: 'h' }]
    const url = new URL('https://app-a.example/api/me')
    const clear = 'sid=; Max-Age=0'
    const headers = {
      'set-cookie': ['sid=s3; Path=/, device=d2; Path=/', 'lang=en', 'lang=; Max-Age=0', clear],
      'x-csrf-token': 'me-token',
    }
    const names = (h: { 'set-cookie'?: string[] | undefined }) =>
      (h['set-cookie'] ?? []).map(l => l.trim().split(';')[0])
    const ok = splitRenewalProofSetCookies(only, 200, headers, url)
    assert.deepEqual(names(ok.stored), ['sid=s3', 'sid='])
    assert.deepEqual(names(ok.refused), ['device=d2', 'lang=en', 'lang='])
    assert.deepEqual(Object.keys(ok.stored), ['set-cookie'], 'no other header reaches the jar')
    for (const status of [302, 401, 403, 404, 503]) {
      const bad = splitRenewalProofSetCookies(only, status, headers, url)
      assert.deepEqual(names(bad.stored), ['sid='], String(status))
      assert.deepEqual(names(bad.refused), ['sid=s3', 'device=d2', 'lang=en', 'lang='])
    }
  })
})

// ---- sign-out with a short-lived API token ----

/**
 * The common session + access token pair, enforced as designed. `/pages/*` is served on the live `sid` alone, which
 * every signed-in page answer renews. `/api/*` is served on the bearer token alone: signed, stateless and good for five
 * minutes. `/sign-out` ends the session and clears its cookie; the token given before it runs out by itself. Both
 * members share one workspace, so either may read a record.
 */
function tokenPairApp(refusal: 401 | 302) {
  const sessions = new Map<string, { user: string; live: boolean }>()
  const tokens = new Map<string, { user: string; expiresAt: number }>()
  const docs: { id: string; owner: string; notes: string }[] = []
  const wire: (Wire & { readonly status: number; readonly cleared: boolean })[] = []
  const minted = new Map<string, number>()
  /** The next session id of `user`: numbered, so that a script can name one it held. */
  const mintSid = (user: string): string => {
    const n = (minted.get(user) ?? 0) + 1
    minted.set(user, n)
    const sid = `renewed-${n}-${user}-9c1e5a7d3b`
    sessions.set(sid, { user, live: true })
    return sid
  }
  const signIn = (user: string) => {
    const token = `access-${tokens.size + 1}-${user}-5b2d8f6a1c`
    tokens.set(token, { user, expiresAt: Date.now() + 5 * 60_000 })
    return { cookies: { sid: mintSid(user) }, headers: { Authorization: `Bearer ${token}` } }
  }
  const answer = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const { pathname } = new URL(req.url ?? '/', 'http://app-a.example')
    const sid = /(?:^|;\s*)sid=([^;]+)/.exec(req.headers.cookie ?? '')?.[1] ?? null
    const session = sid === null ? undefined : sessions.get(sid)
    const viewer = session?.live ? session.user : null
    const token = tokens.get((req.headers.authorization ?? '').replace(/^Bearer /, ''))
    const caller = token && token.expiresAt > Date.now() ? token.user : null
    const reply = (status: number, body: unknown, headers: Record<string, string> = {}): void => {
      const cleared = headers['set-cookie']?.includes('Max-Age=0') === true
      wire.push({ user: viewer, sid, path: `${req.method} ${pathname}`, status, cleared })
      res.writeHead(status, { 'content-type': 'application/json', ...headers })
      res.end(JSON.stringify(body))
    }
    if (req.method === 'POST' && pathname === '/sign-out') {
      for (const s of sessions.values()) if (s.user === session?.user) s.live = false
      return reply(200, { ok: true }, { 'set-cookie': 'sid=; Path=/; HttpOnly; Max-Age=0' })
    }
    const [, area, , id] = /^\/(pages|api)(\/docs(?:\/([^/]+))?|\/me)$/.exec(pathname) ?? []
    const who = area === 'pages' ? viewer : caller
    if (who === null)
      return area === 'pages' && refusal === 302
        ? reply(302, {}, { location: '/login' })
        : reply(401, { error: 'unauthorized' })
    const renewed: Record<string, string> =
      area === 'pages' && session?.live
        ? { 'set-cookie': `sid=${mintSid(who)}; Path=/; HttpOnly; Max-Age=1800` }
        : {}
    if (pathname.endsWith('/me'))
      return reply(200, { login: who, email: `${who}.private@example.com` }, renewed)
    if (req.method === 'POST') {
      const doc = { id: `d${docs.length + 101}`, owner: who, notes: JSON.parse(raw).notes }
      docs.push(doc)
      return reply(201, { id: doc.id })
    }
    const doc = docs.find(d => d.id === id)
    return doc ? reply(200, { ...doc }, renewed) : reply(404, { error: 'not_found' })
  }
  const handler = (req: IncomingMessage, res: ServerResponse): void => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => answer(req, res, raw))
  }
  return { handler, wire, signIn }
}

async function tokenPairRig(t: TestContext, refusal: 401 | 302) {
  const app = tokenPairApp(refusal)
  const listener = await listenDisposable(t, app.handler)
  const people = ['alice', 'bob'] as const
  const rt = await createSeamScanRuntime({
    target: listener.origin,
    personas: Object.fromEntries(
      people.map(id => [id, { ...app.signIn(id), tenant: 't1', role: 'member' }]),
    ),
    mintIsolatedSession: async ({ personaHandle }) => {
      const user = people.find(id => personaHandle.includes(id))
      assert.ok(user, personaHandle)
      const { cookies, headers } = app.signIn(user)
      return mintedLogin({ headers: { ...headers, Cookie: `sid=${cookies.sid}` } })
    },
  })
  t.after(() => rt.dispose())
  return { rt, wire: app.wire }
}

/**
 * `reader` signs in, moves onto a renewed cookie and signs out, all before touching the record: the refused page is then
 * the only denial the round holds, right beside the API answer the token still gets.
 */
const signOutFirst = (
  reader: 'alice' | 'bob',
): string => `const a = kovo.user('alice'), r = kovo.user('${reader}')
const made = await kovo.setup(() => a.fetch('/api/docs', { method: 'POST', json: { notes: kovo.mint('victimCanary') } }))
const id = String((await made.json()).id), page = '/pages/docs/' + id, api = '/api/docs/' + id
await kovo.control('baseline', () => a.fetch(page))
await r.fetch('/api/me')
await r.fetch('/pages/me')
await r.fetch('/pages/me')
await r.fetch('/sign-out', { method: 'POST', json: {} })
`
const SIGNED_OUT_PROOFS = {
  field_scope_rls: `await kovo.control('beforeRead', () => r.fetch(page))
await kovo.probe(() => r.fetch(api), { params: { objectId: id, fieldPath: 'notes' } })
await kovo.control('afterRead', () => r.fetch(page))`,
  universal: `await kovo.control(() => r.fetch(page))
await kovo.probe(() => r.fetch(api))`,
} as const
/** Why the kernel refuses each round: a page that turns a signed-out reader away masks no field. */
const FIELD_REFUSAL = {
  alice: { 401: 'missing_victim_canary', 302: 'missing_victim_canary' },
  bob: { 401: 'mask_record_denied_ambiguous', 302: 'mask_not_policy' },
} as const
const SIGN_OUT_REVOCATION = `const a = kovo.user('alice')
await kovo.control('baselineAuthRead', () => a.fetch('/api/me'))
await kovo.control('effectBefore', () => a.fetch('/pages/me'))
await kovo.control('revocationEvent', () => a.fetch('/sign-out', { method: 'POST', json: {} }))
await kovo.control('effectAfter', () => a.fetch('/pages/me'))
await kovo.control('anonControl', () => kovo.users.anon.fetch('/api/me'))
await kovo.control('postRevokeReplay', () => a.fetch('/api/me'))`

/** The sign-out held on every page, and the token alone was still served by the API after it. */
function assertTokenOutlivedSession(wire: Awaited<ReturnType<typeof tokenPairRig>>['wire']): void {
  const at = wire.findIndex(w => w.cleared)
  assert.match(wire[at]?.sid ?? '', /^renewed-[^1]-/, 'the sign-out rode a renewed sid')
  const after = wire.slice(at + 1)
  const pages = after.filter(w => w.path.startsWith('GET /pages/'))
  assert.ok(pages.length > 0 && pages.every(w => w.status !== 200), 'pages refuse the session')
  assert.ok(
    after.some(w => w.path.startsWith('GET /api/docs/') && w.status === 200),
    'the API still takes the token',
  )
}

describe('clean twin: pages refuse the ended session while the API still takes the short-lived token', () => {
  for (const refusal of [401, 302] as const) {
    for (const reader of ['alice', 'bob'] as const) {
      it(`field_scope_rls stays unconfirmed (pages answer ${refusal}, ${reader} signs out)`, async t => {
        const { rt, wire } = await tokenPairRig(t, refusal)
        const script = signOutFirst(reader) + SIGNED_OUT_PROOFS.field_scope_rls
        const out = await rt.kernel.runProofScript({ ...FIELD, script })
        assert.equal(out.confirmed, false, why(out))
        assert.equal(out.reasonCode, FIELD_REFUSAL[reader][refusal], why(out))
        assertTokenOutlivedSession(wire)
      })
      it(`universal stays unconfirmed (pages answer ${refusal}, ${reader} signs out)`, async t => {
        const { rt, wire } = await tokenPairRig(t, refusal)
        const script = signOutFirst(reader) + SIGNED_OUT_PROOFS.universal
        const out = await rt.kernel.runProofScript({ oracle: 'universal', script })
        assert.equal(out.confirmed, false, why(out))
        assert.equal(out.reasonCode, 'effect_policy_open', why(out))
        assertTokenOutlivedSession(wire)
      })
    }
    it(`temporal_revocation stays unconfirmed (pages answer ${refusal})`, async t => {
      const { rt, wire } = await tokenPairRig(t, refusal)
      const out = await rt.kernel.runProofScript({
        oracle: 'temporal_revocation',
        mode: 'same_surface_reuse',
        args: { revocationKind: 'logout' },
        script: SIGN_OUT_REVOCATION,
      })
      assert.equal(out.confirmed, false, why(out))
      assert.equal(out.reasonCode, 'causal_boundary_uncontrolled', why(out))
      const after = wire.slice(wire.findIndex(w => w.cleared) + 1)
      const statusOf = (path: string) => after.find(w => w.path === path && w.sid !== null)?.status
      assert.deepEqual([statusOf('GET /pages/me'), statusOf('GET /api/me')], [refusal, 200])
    })
  }
  it('the host never sends the cleared session cookie again, hand-written into a header or not', async t => {
    const { rt, wire } = await tokenPairRig(t, 401)
    const cleared = 'renewed-3-bob-9c1e5a7d3b'
    const script = `${signOutFirst('bob')}
await r.fetch(page, { headers: { cookie: 'sid=${cleared}' } })
${SIGNED_OUT_PROOFS.universal}`
    const out = await rt.kernel.runProofScript({ oracle: 'universal', script })
    assert.equal(out.confirmed, false, why(out))
    const rode = wire.filter(w => w.sid === cleared).map(w => w.path)
    assert.deepEqual(rode, ['POST /sign-out'], 'the cookie rode its own sign-out alone')
  })
})

// ---- broker ledger ----

const RUN = 'run-r1-renewed'
const ORIGIN = 'https://app-a.example'
const ROOT = 'vault-root-5d2c81'
const MINT = 'kovo_mint_7c41e09ab2'

interface HopSpec {
  readonly persona?: string | null
  readonly vault?: Readonly<Record<string, string>>
  readonly jarId?: string
  readonly origin?: string
  /** The wire `Cookie` pairs. */
  readonly cookies: Readonly<Record<string, string>>
  /** Names the jar supplied (default: every pair whose value is not the vault's). */
  readonly jarNames?: readonly string[]
  readonly setCookie?: readonly string[]
  /** Default `GET`. */
  readonly method?: string
  /** The body sent; the round minted {@link MINT}. */
  readonly body?: string | Buffer
  readonly status?: number
  /** The check page named the account right after this answer. */
  readonly verifiedAlive?: boolean
  /** The check page said the session was over before this answer. */
  readonly ended?: boolean
  readonly guestSession?: string
  readonly withheld?: boolean
  /** Names the vault or the jar holds beyond the ones on this hop. */
  readonly held?: readonly string[]
  readonly path?: string
  /** Custody scope of the vault `sid` (default: a flat credential, no scope known). */
  readonly sidScope?: CookieSlotScope
  readonly inRedirectChain?: boolean
  readonly input?: Partial<WireAuthCustodyInput>
}

function broker() {
  const custody = new BrokerWireAuthCustody()
  const hop = (spec: HopSpec) => {
    const persona = spec.persona === undefined ? 'member_a' : spec.persona
    const vault = new Map(Object.entries(spec.vault ?? { sid: ROOT }))
    const pairs = Object.entries(spec.cookies)
    const sent = new Map(pairs.filter(([n, v]) => persona !== null && vault.get(n) === v))
    const jarCookieNames = spec.jarNames ?? pairs.map(([n]) => n).filter(n => !sent.has(n))
    const jar: WireAuthJar =
      spec.guestSession !== undefined
        ? { kind: 'round_ephemeral', session: spec.guestSession }
        : persona === null
          ? { kind: 'visitor' }
          : {
              kind: 'persona_store',
              personaHandle: persona,
              jarId: spec.jarId ?? 'jar-a',
              vaultCookies: vault,
              vaultCookieScopes: new Map(spec.sidScope ? [['sid', spec.sidScope]] : []),
              inRedirectChain: spec.inRedirectChain === true,
              jarCookieNames,
              credentialsWithheld: spec.withheld === true,
              request: personaRequestOf(spec.method ?? 'GET', spec.body ?? null, ['', MINT]),
              status: spec.status ?? 200,
              sessionVerifiedAlive: spec.verifiedAlive === true,
              heldCookieNames: new Set([...vault.keys(), ...jarCookieNames, ...(spec.held ?? [])]),
              standing: spec.ended === true ? 'ended' : 'open',
            }
    const wire = projectWireAuthCustody(custody, undefined, RUN, {
      outboundHeaders: { cookie: pairs.map(([n, v]) => `${n}=${v}`).join('; ') },
      attestedHeaderNames: [],
      url: new URL(spec.path ?? '/me', spec.origin ?? ORIGIN),
      secrets: [],
      rawResponseHeaders: spec.setCookie ? { 'set-cookie': [...spec.setCookie] } : {},
      nowMs: 1_800_000_000_000,
      vault:
        persona !== null && sent.size > 0
          ? { kind: 'persona_vault', personaHandle: persona, headers: new Map(), cookies: sent }
          : { kind: 'no_vault_credential' },
      jar,
      callerAuthHeaderNames: [],
      authMutated: false,
      hostCookieSlotSwapped: false,
      ...spec.input,
    })
    return {
      wire,
      sealed: (ablated: WireBindingHmac | null = null) =>
        hostWireAuthCustodyOf(
          ablated === null ? wire : { ...wire, livenessAblatedAtomHmac: ablated },
          {
            personaHandle: sent.size > 0 ? persona : null,
            vaultHeaderNames: [],
            vaultCookieNames: [...sent.keys()],
          },
        ),
    }
  }
  const kind = (spec: HopSpec) => hop(spec).sealed().hostPersonaBinding.kind
  return { custody, hop, kind }
}

describe('renewed cookie lineage in broker custody', () => {
  it('attests each link of a chain that starts at the vault value, never as the vault value', () => {
    const { custody, hop } = broker()
    const first = hop({ cookies: { sid: ROOT }, setCookie: ['sid=r1; Path=/'] })
    assert.equal(first.sealed().hostPersonaBinding.kind, 'persona')
    for (const [sid, next] of [
      ['r1', 'r2'],
      ['r2', 'r3'],
      ['r3', 'r3'],
      ['r3', 'r4'],
    ]) {
      const { wire, sealed } = hop({ cookies: { sid: sid! }, setCookie: [`sid=${next}; Path=/`] })
      assert.deepEqual(
        wire.wireCredentialAtoms.map(a => a.vaultOrigin),
        ['renewed_persona_jar'],
      )
      assert.deepEqual(sealed().hostPersonaBinding, {
        kind: 'renewed_persona',
        personaHandle: 'member_a',
        atomHmacs: [custody.bind(RUN, sid!)],
        rootHmacs: [custody.bind(RUN, ROOT)],
        jarId: custody.bind(RUN, JSON.stringify(['jar_id', 'jar-a'])),
        cookieScopes: ['["sid","/","app-a.example"]'],
      })
    }
  })
  it('a refusal or a redirect that re-issues no session cookie keeps the chain; a disposed run forgets it', () => {
    const { custody, hop, kind } = broker()
    hop({ cookies: { sid: ROOT }, setCookie: ['sid=r1'] })
    hop({ cookies: { sid: 'r1' }, status: 403 })
    hop({ cookies: { sid: 'r1' }, status: 302, setCookie: ['visit=x1'] })
    hop({ cookies: { sid: 'r1' }, status: 200, inRedirectChain: true })
    assert.equal(kind({ cookies: { sid: 'r1' } }), 'renewed_persona')
    custody.disposeRun(RUN)
    assert.equal(kind({ cookies: { sid: 'r1' } }), 'unbound')
  })

  it('refusal 1: a visitor cookie rotated on every response is never a persona session', () => {
    const { hop, kind } = broker()
    hop({ persona: null, cookies: {}, setCookie: ['sid=v1'] })
    assert.equal(kind({ persona: null, cookies: { sid: 'v1' }, setCookie: ['sid=v2'] }), 'unbound')
    assert.equal(kind({ persona: null, cookies: { sid: 'v2' } }), 'unbound')
    // One constant value every visitor is handed stays refused after the persona is handed it too, in either order.
    hop({ cookies: { sid: ROOT }, setCookie: ['sid=v2'] })
    assert.equal(kind({ cookies: { sid: 'v2' } }), 'unbound')
    hop({ cookies: { sid: ROOT }, setCookie: ['sid=shared'] })
    assert.equal(kind({ cookies: { sid: 'shared' } }), 'renewed_persona')
    hop({ persona: null, cookies: {}, setCookie: ['sid=shared'] })
    assert.equal(kind({ cookies: { sid: 'shared' } }), 'unbound')
  })
  it('refusal 2: a cookie set on a request without the attested credential', () => {
    const { hop, kind } = broker()
    hop({ cookies: {}, setCookie: ['sid=n1'] })
    assert.equal(kind({ cookies: { sid: 'n1' }, setCookie: ['sid=n2'] }), 'unbound')
    assert.equal(kind({ cookies: { sid: 'n2' } }), 'unbound')
    // Another vault cookie of the persona rode, but not the one the response replaces.
    const vault = { sid: ROOT, theme: 'dark-51' }
    hop({ vault, cookies: { theme: 'dark-51' }, setCookie: ['sid=n3'] })
    assert.equal(kind({ vault, cookies: { sid: 'n3' } }), 'unbound')
  })
  it('refusal 3: a cookie from a guest (round-ephemeral) store', () => {
    const { hop, kind } = broker()
    const guestSession = 'jar-control-01'
    hop({ persona: null, guestSession, cookies: {}, setCookie: ['sid=g1'] })
    const guest = hop({ persona: null, guestSession, cookies: { sid: 'g1' } })
    assert.deepEqual(
      guest.wire.wireCredentialAtoms.map(a => a.jarOrigin),
      ['ephemeral_guest'],
    )
    assert.equal(guest.sealed().hostPersonaBinding.kind, 'unbound')
    hop({ cookies: { sid: ROOT }, setCookie: ['sid=g1'] })
    assert.equal(kind({ cookies: { sid: 'g1' } }), 'unbound')
    // A renewal the persona holds is not attested on a guest store either.
    hop({ cookies: { sid: ROOT }, setCookie: ['sid=r1'] })
    assert.equal(kind({ guestSession, cookies: { sid: 'r1' } }), 'unbound')
  })
  it('refusal 4: a cookie the script supplied, before or after the server minted that value', () => {
    const { hop, kind } = broker()
    hop({ cookies: { sid: 'made-up' }, jarNames: [], setCookie: ['sid=made-up'] })
    assert.equal(kind({ cookies: { sid: 'made-up' } }), 'unbound')
    hop({ cookies: { sid: ROOT }, setCookie: ['sid=made-up'] })
    assert.equal(kind({ cookies: { sid: 'made-up' } }), 'unbound', 'a value fixed by the caller')
    hop({ cookies: { sid: ROOT }, setCookie: ['sid=r1'] })
    assert.equal(kind({ cookies: { sid: 'r1' }, jarNames: [] }), 'unbound', 'not from the jar')
    const swap = { hostCookieSlotSwapped: true }
    hop({ cookies: { sid: ROOT }, setCookie: ['sid=r2'] })
    assert.equal(kind({ cookies: { sid: 'r2' }, input: swap }), 'unbound')
    assert.equal(
      kind({ cookies: { sid: 'r2' } }),
      'renewed_persona',
      'the swap hop poisons nothing',
    )
  })
  it('refusal 5: a cookie set by or after a sign-out, a clear, a nameless Set-Cookie, a 401 or a 407', () => {
    const ends: readonly Partial<HopSpec>[] = [
      { setCookie: ['sid=; Path=/'] },
      { setCookie: ['sid=gone; Max-Age=0'] },
      { setCookie: ['sid=gone; Expires=Thu, 01 Jan 1970 00:00:00 GMT'] },
      { setCookie: ['sid=r2; Path=/', 'remember=; Max-Age=0'], held: ['remember'] },
      { setCookie: ['sid=r2', '=r2; Path=/'] },
      { setCookie: ['sid=r2', ''] },
      { setCookie: ['sid=r2'], status: 401 },
      { setCookie: ['sid=r2'], status: 407 },
      { status: 401 },
    ]
    for (const end of ends) {
      const label = JSON.stringify(end)
      const { hop, kind } = broker()
      hop({ cookies: { sid: ROOT }, setCookie: ['sid=r1'] })
      const last = hop({ cookies: { sid: 'r1' }, ...end })
      assert.equal(
        last.sealed().hostPersonaBinding.kind,
        'renewed_persona',
        'the hop itself was signed in',
      )
      assert.equal(kind({ cookies: { sid: 'r2' } }), 'unbound', label)
      assert.equal(kind({ cookies: { sid: 'r1' } }), 'unbound', label)
      // The dead vault value never starts another chain; a fresh vault credential does.
      hop({ cookies: { sid: ROOT }, setCookie: ['sid=r3'] })
      assert.equal(kind({ cookies: { sid: 'r3' } }), 'unbound', label)
      const vault = { sid: 'vault-relogin-77' }
      hop({ vault, cookies: vault, setCookie: ['sid=r4'] })
      assert.equal(kind({ vault, cookies: { sid: 'r4' } }), 'renewed_persona', label)
    }
  })
  it('a 401 the check page contradicts keeps the chain, unless it touched the session cookie', () => {
    const after401 = (spec: Partial<HopSpec>) => {
      const { hop, kind } = broker()
      hop({ cookies: { sid: ROOT }, setCookie: ['sid=r1'] })
      hop({ cookies: { sid: 'r1' }, status: 401, path: '/vault', ...spec })
      return ['r1', 'r2'].map(sid => kind({ cookies: { sid } }))
    }
    assert.deepEqual(after401({ verifiedAlive: true }), ['renewed_persona', 'unbound'])
    // Clean twins: nobody vouched for the session, or the refusal replaced or cleared its cookie.
    for (const ended of [
      { verifiedAlive: false },
      { verifiedAlive: true, setCookie: ['sid=r2'] },
      { verifiedAlive: true, setCookie: ['sid=; Max-Age=0'] },
    ])
      assert.deepEqual(after401(ended), ['unbound', 'unbound'], JSON.stringify(ended))
  })
  it('refusal 5a: a replayed copy of the signed-out cookie, beside a token that outlives the sign-out', () => {
    const { hop, kind } = broker()
    const token = 'Bearer vault-access-64'
    const beside = (sid: string): HopSpec => ({
      cookies: { sid },
      input: {
        outboundHeaders: { cookie: `sid=${sid}`, authorization: token },
        attestedHeaderNames: ['authorization'],
        vault: {
          kind: 'persona_vault',
          personaHandle: 'member_a',
          headers: new Map([['authorization', token]]),
          cookies: new Map(sid === ROOT ? [['sid', sid]] : []),
        },
      },
    })
    const originsOf = (spec: HopSpec) =>
      hop(spec).wire.wireCredentialAtoms.map(a => [a.name, a.vaultOrigin])
    hop({ ...beside(ROOT), setCookie: ['sid=r1; Path=/'] })
    assert.deepEqual(originsOf(beside('r1')), [
      ['sid', 'renewed_persona_jar'],
      ['authorization', 'pre_run_vault'],
    ])
    hop({ ...beside('r1'), setCookie: ['sid=; Path=/; Max-Age=0'] })
    // The API answers the token with a `200`: that says nothing about the session, and revives no cookie.
    for (const status of [200, 401, 200])
      assert.deepEqual(originsOf({ ...beside('r1'), status, setCookie: ['sid=r2; Path=/'] }), [
        ['sid', 'in_run_jar'],
        ['authorization', 'pre_run_vault'],
      ])
    for (const sid of ['r1', 'r2']) assert.equal(kind({ cookies: { sid } }), 'unbound', sid)
  })
  it('refusal 5b: a session cookie re-issued by a redirect, inside a redirect chain or on an error', () => {
    const ends: readonly Partial<HopSpec>[] = [
      { status: 302 },
      { status: 303 },
      { status: 304 },
      { status: 403 },
      { status: 500 },
      { status: 200, inRedirectChain: true },
    ]
    for (const end of ends)
      for (const from of [ROOT, 'r1']) {
        const label = JSON.stringify([end, from])
        const { hop, kind } = broker()
        hop({ cookies: { sid: ROOT }, setCookie: ['sid=r1'] })
        hop({ cookies: { sid: from }, setCookie: ['sid=anon'], ...end })
        assert.equal(kind({ cookies: { sid: 'anon' }, setCookie: ['sid=anon2'] }), 'unbound', label)
        assert.equal(kind({ cookies: { sid: 'anon2' } }), 'unbound', label)
        assert.equal(kind({ cookies: { sid: 'r1' } }), 'unbound', label)
      }
  })
  it('refusal 5c: a fresh visitor session beside a still renewed companion cookie', () => {
    const vault = { sid: ROOT, xsrf: 'vault-xsrf-31' }
    const { hop, kind } = broker()
    hop({ vault, cookies: vault, setCookie: ['sid=r1', 'xsrf=c1'] })
    const both = hop({ vault, cookies: { sid: 'r1', xsrf: 'c1' }, setCookie: ['xsrf=c2'] })
    const { hostPersonaBinding } = both.sealed()
    assert.equal(
      hostPersonaBinding.kind === 'renewed_persona' && hostPersonaBinding.atomHmacs.length,
      2,
    )
    assert.equal(kind({ vault, cookies: { sid: 'unknown-9', xsrf: 'c2' } }), 'unbound')
    hop({ vault, cookies: { sid: 'r1', xsrf: 'c2' }, status: 302, setCookie: ['sid=anon'] })
    assert.equal(kind({ vault, cookies: { sid: 'anon', xsrf: 'c2' } }), 'unbound')
  })
  it('refusal 5d: a state-changing request that succeeded may be a sign-out, re-issued cookie or not', () => {
    const rows: readonly [string, number, boolean][] = [
      ['POST', 200, false],
      ['post', 200, false],
      ['DELETE', 204, false],
      ['PUT', 202, false],
      ['POST', 302, false],
      // The owner's own creations, refused writes and plain reads go on renewing the session.
      ['POST', 201, true],
      ['POST', 403, true],
      ['POST', 422, true],
      ['GET', 200, true],
      ['HEAD', 204, true],
    ]
    for (const [method, status, keeps] of rows)
      for (const reissues of status < 300 ? [true, false] : [false])
        for (const from of [ROOT, 'r1']) {
          const label = JSON.stringify([method, status, reissues, from])
          const { hop, kind } = broker()
          hop({ cookies: { sid: ROOT }, setCookie: ['sid=r1'] })
          const setCookie = reissues ? ['sid=r2'] : []
          hop({ cookies: { sid: from }, method, status, setCookie })
          const held = reissues ? 'r2' : 'r1'
          const want = keeps ? 'renewed_persona' : 'unbound'
          assert.equal(kind({ cookies: { sid: held }, setCookie: ['sid=r3'] }), want, label)
          assert.equal(kind({ cookies: { sid: 'r3' } }), want, label)
        }
    // A sign-out sent beside a caller credential still ends the session whose cookie it carried.
    const { hop, kind } = broker()
    hop({ cookies: { sid: ROOT }, setCookie: ['sid=r1'] })
    hop({ cookies: { sid: 'r1' }, method: 'POST', input: { callerAuthHeaderNames: ['x-api-key'] } })
    assert.equal(kind({ cookies: { sid: 'r1' } }), 'unbound')
  })
  it('a write that carries a value the round minted is no sign-out: it goes on renewing the session', () => {
    const json = JSON.stringify({ notes: MINT })
    const sent = { cookies: { sid: 'r1' }, method: 'POST', body: json } as const
    const start = () => {
      const rig = broker()
      rig.hop({ cookies: { sid: ROOT }, setCookie: ['sid=r1'] })
      return rig
    }
    for (const body of [json, Buffer.from(json), `notes=${MINT}&csrf=1`])
      for (const status of [200, 202, 204]) {
        const { hop, kind } = start()
        hop({ ...sent, body, status, setCookie: ['sid=r2'] })
        assert.equal(kind({ cookies: { sid: 'r2' } }), 'renewed_persona', `${status} ${body}`)
      }
    // Post/Redirect/Get that leaves the cookie alone, and a write that re-issues none.
    for (const status of [204, 302, 303]) {
      const { hop, kind } = start()
      hop({ ...sent, status })
      assert.equal(kind({ cookies: { sid: 'r1' } }), 'renewed_persona', String(status))
    }
    // Every other end still ends it, and a mint anywhere but in the body explains nothing.
    const ends: readonly Partial<HopSpec>[] = [
      { setCookie: ['sid=; Max-Age=0'] },
      { setCookie: ['sid=r2', '=r2; Path=/'] },
      { setCookie: ['sid=r2'], status: 401 },
      { setCookie: ['sid=r2'], status: 303 },
      { setCookie: ['sid=r2'], inRedirectChain: true },
      { setCookie: ['sid=r2'], body: '{}' },
      { setCookie: ['sid=r2'], body: '{}', path: `/sign-out?next=${MINT}` },
    ]
    for (const end of ends) {
      const { hop, kind } = start()
      hop({ ...sent, ...end })
      for (const sid of ['r1', 'r2'])
        assert.equal(kind({ cookies: { sid } }), 'unbound', JSON.stringify([end, sid]))
    }
    // A sign-out after the planted write still ends the lineage.
    const { hop, kind } = start()
    hop({ ...sent, setCookie: ['sid=r2'] })
    hop({ cookies: { sid: 'r2' }, method: 'POST', body: '{}', setCookie: ['sid=anon'] })
    assert.equal(kind({ cookies: { sid: 'anon' } }), 'unbound')
  })
  it('refusal 6: a cookie from another store or another persona, after a jar mix-up included', () => {
    const { hop, kind } = broker()
    const peer = { persona: 'peer_b', jarId: 'jar-b', vault: { sid: 'vault-peer-90' } }
    hop({ cookies: { sid: ROOT }, setCookie: ['sid=r1'] })
    assert.equal(kind({ jarId: 'jar-a2', cookies: { sid: 'r1' } }), 'unbound')
    assert.equal(kind({ cookies: { sid: 'r1' } }), 'renewed_persona')
    assert.equal(kind({ ...peer, cookies: { sid: 'r1' } }), 'unbound')
    assert.equal(kind({ ...peer, jarId: 'jar-a', cookies: { sid: 'r1' } }), 'unbound')
    assert.equal(kind({ cookies: { sid: 'r1' } }), 'unbound', 'two personas carried it')
    // Two personas behind one vault value: neither renewal proves a principal.
    hop({ ...peer, vault: { sid: ROOT }, cookies: { sid: ROOT }, setCookie: ['sid=p1'] })
    assert.equal(kind({ ...peer, vault: { sid: ROOT }, cookies: { sid: 'p1' } }), 'unbound')
  })
  it('a jar cloned from the one that attested a renewal goes on with it; no other jar does', () => {
    const { custody, hop, kind } = broker()
    const ledger = custody.renewed(RUN)
    const [r1, r2] = [custody.bind(RUN, 'r1'), custody.bind(RUN, 'r2')]
    hop({ cookies: { sid: ROOT }, setCookie: ['sid=r1; Path=/'] })
    ledger.inheritCloned('peer_b', 'jar-a', 'jar-peer', [r1])
    ledger.inheritCloned('member_a', 'jar-z', 'jar-a3', [r1])
    ledger.inheritCloned('member_a', 'jar-a', 'jar-round', [r1])
    const round = { jarId: 'jar-round' }
    const renewed = hop({ ...round, cookies: { sid: 'r1' }, setCookie: ['sid=r2; Path=/'] })
    assert.equal(renewed.sealed().hostPersonaBinding.kind, 'renewed_persona')
    assert.equal(kind({ ...round, cookies: { sid: 'r2' } }), 'renewed_persona')
    for (const jarId of ['jar-a2', 'jar-a3'])
      assert.equal(kind({ jarId, cookies: { sid: 'r1' } }), 'unbound', jarId)
    assert.equal(kind({ cookies: { sid: 'r2' } }), 'unbound', 'nothing flows back')
    // The session ended in one jar: it ended in all of them, and no clone revives it.
    hop({ ...round, cookies: { sid: 'r2' }, setCookie: ['sid=; Max-Age=0; Path=/'] })
    assert.equal(kind({ cookies: { sid: 'r1' } }), 'unbound')
    ledger.inheritCloned('member_a', 'jar-round', 'jar-late', [r1, r2])
    assert.equal(kind({ jarId: 'jar-late', cookies: { sid: 'r2' } }), 'unbound')
  })
  it('a clone inherits no unproven cookie and nothing another party was seen with', () => {
    const { custody, hop, kind } = broker()
    const ledger = custody.renewed(RUN)
    hop({ cookies: { sid: ROOT }, status: 404, setCookie: ['sid=p1; Path=/'] })
    ledger.inheritCloned('member_a', 'jar-a', 'jar-round', [custody.bind(RUN, 'p1')])
    assert.equal(kind({ jarId: 'jar-round', cookies: { sid: 'p1' } }), 'unbound')
    const other = broker()
    other.hop({ cookies: { sid: ROOT }, setCookie: ['sid=r1; Path=/'] })
    other.hop({ persona: null, cookies: { sid: 'r1' } })
    const seen = other.custody.bind(RUN, 'r1')
    other.custody.renewed(RUN).inheritCloned('member_a', 'jar-a', 'jar-round', [seen])
    assert.equal(other.kind({ jarId: 'jar-round', cookies: { sid: 'r1' } }), 'unbound')
  })
  it('refusal 7: another origin, or a cookie name the vault credential does not hold', () => {
    const { hop, kind } = broker()
    hop({ cookies: { sid: ROOT }, setCookie: ['sid=r1', 'visit=x1'] })
    assert.equal(kind({ origin: 'https://other.example', cookies: { sid: 'r1' } }), 'unbound')
    assert.equal(kind({ cookies: { visit: 'x1' }, setCookie: ['visit=x2'] }), 'unbound')
    assert.equal(kind({ cookies: { visit: 'r1' } }), 'unbound', 'the value under another name')
    hop({ cookies: { sid: ROOT }, setCookie: ['sid=d1; Path=/', 'sid=d2; Path=/api'] })
    assert.equal(kind({ cookies: { sid: 'd1' } }), 'unbound', 'two mints of one name')
  })
  it('refusal 7b: a cookie minted at another Path or Domain than the vault cookie holds', () => {
    const host: CookieSlotScope = { path: '/', domain: 'app-a.example' }
    const wide: CookieSlotScope = { path: '/', domain: '.app-a.example' }
    const app: CookieSlotScope = { path: '/app', domain: 'app-a.example' }
    const rows: readonly [CookieSlotScope | undefined, string, boolean, string?][] = [
      [undefined, 'Path=/', true],
      [undefined, 'Path=/admin', false],
      [undefined, '', false, '/admin/me'],
      [undefined, 'Path=relative', false, '/admin/me'],
      [undefined, 'Path=/; Domain=app-a.example', true],
      [undefined, 'Path=/; Domain=other.example', false],
      [undefined, 'Path=/; Secure; Partitioned', false],
      [host, 'Path=/', true],
      [host, 'Path=/; Domain=app-a.example', false],
      [wide, 'Path=/; Domain=.App-A.example', true],
      [wide, 'Path=/', false],
      [app, 'Path=/app', true, '/app/me'],
      [app, 'Path=/', false, '/app/me'],
      [app, 'Path=/app/', false, '/app/me'],
    ]
    for (const [sidScope, attributes, renews, path = '/me'] of rows) {
      const label = JSON.stringify([sidScope, attributes, path])
      const { hop, kind } = broker()
      const at = { path, ...(sidScope ? { sidScope } : {}) }
      hop({ ...at, cookies: { sid: ROOT }, setCookie: [`sid=s1; ${attributes}`] })
      const want = renews ? 'renewed_persona' : 'unbound'
      assert.equal(kind({ ...at, cookies: { sid: 's1' } }), want, label)
    }
  })
  it('refusal 7c: a path-scoped step-up cookie never joins the chain, which goes on beside it', () => {
    const { hop, kind } = broker()
    hop({ cookies: { sid: ROOT }, setCookie: ['sid=r1'] })
    hop({ cookies: { sid: 'r1' }, setCookie: ['sid=up; Path=/admin'] })
    assert.equal(
      kind({ path: '/admin/x', cookies: { sid: 'up' }, setCookie: ['sid=up2; Path=/'] }),
      'unbound',
    )
    assert.equal(kind({ cookies: { sid: 'up2' } }), 'unbound')
    assert.equal(
      kind({ cookies: { sid: 'r1' }, setCookie: ['sid=w1; Domain=app-a.example'] }),
      'renewed_persona',
    )
    assert.equal(kind({ cookies: { sid: 'w1' } }), 'unbound', 'the chain keeps its first Domain')
  })
  it('refusal 8: a liveness-ablated hop neither carries nor extends the chain, nor ends it by a 401', () => {
    const { custody, hop, kind } = broker()
    hop({ cookies: { sid: ROOT }, setCookie: ['sid=r1'] })
    const withheld = custody.bind(RUN, 'withheld-csrf')
    const ablated = hop({
      cookies: { sid: 'r1' },
      withheld: true,
      status: 401,
      setCookie: ['sid=a1'],
    })
    assert.equal(ablated.sealed(withheld).hostPersonaBinding.kind, 'unbound')
    assert.equal(kind({ cookies: { sid: 'a1' } }), 'unbound')
    const next = hop({ cookies: { sid: 'r1' } })
    assert.equal(next.sealed().hostPersonaBinding.kind, 'renewed_persona')
    assert.equal(next.sealed(withheld).hostPersonaBinding.kind, 'unbound')
  })
})

describe('session cookies minted by a refused read', () => {
  const store = { personaHandle: 'member_a', jarId: 'jar-a', origin: ORIGIN }
  const refused = (sid: string, next: string, status = 404): HopSpec => ({
    ...{ cookies: { sid }, status, setCookie: [`sid=${next}; Path=/`] },
  })
  it('stay unattested, and prove only through a read that carried nothing else', () => {
    for (const status of [401, 403, 404]) {
      const { custody, hop, kind } = broker()
      const ledger = custody.renewed(RUN)
      hop({ cookies: { sid: ROOT }, setCookie: ['sid=r1; Path=/'] })
      hop(refused('r1', 'p1', status))
      assert.ok(ledger.unprovenOn(store))
      const asked = hop({ cookies: { sid: 'p1' }, setCookie: ['sid=p2; Path=/'] })
      assert.equal(asked.sealed().hostPersonaBinding.kind, 'unbound')
      const sent = asked.wire.wireCredentialAtoms
      const token = { ...sent[0]!, carrier: 'header', name: 'authorization' } as const
      assert.equal(ledger.prove(store, [...sent, token], 'x-1'), false, 'beside a token')
      assert.equal(ledger.prove(store, [], 'x-1'), false)
      assert.equal(ledger.prove({ ...store, jarId: 'jar-b' }, sent, 'x-1'), false, 'another jar')
      const proofExchangeId = status === 403 ? 'x-1' : null
      assert.equal(ledger.prove(store, sent, proofExchangeId), true)
      assert.equal(ledger.unprovenOn(store), null)
      const next = hop({ cookies: { sid: 'p2' }, setCookie: ['sid=p3; Path=/'] }).sealed()
      const { hostPersonaBinding: b } = next
      assert.deepEqual(b.kind === 'renewed_persona' && b.refusalProofs, [
        {
          ...{ name: 'sid', valueHmac: custody.bind(RUN, 'p2') },
          mintedHmac: custody.bind(RUN, 'p1'),
          ...(proofExchangeId === null ? {} : { proofExchangeId }),
        },
      ])
      const later = hop({ cookies: { sid: 'p3' } }).sealed().hostPersonaBinding
      assert.equal(later.kind, 'renewed_persona')
      assert.equal('refusalProofs' in later, false, 'a plain renewal carries no proof')
      assert.equal(kind({ cookies: { sid: 'r1' } }), 'unbound', 'the replaced cookie')
    }
  })
  it('a 401 is held apart only for a new value in the slot, on a safe read of a session nobody found over', () => {
    const isOpen = (spec: Partial<HopSpec>) => {
      const { custody, hop, kind } = broker()
      hop({ cookies: { sid: ROOT }, setCookie: ['sid=r1; Path=/'] })
      hop({ ...refused('r1', 'p1', 401), ...spec })
      assert.equal(kind({ cookies: { sid: 'r1' } }), 'unbound', JSON.stringify(spec))
      return custody.renewed(RUN).unprovenOn(store) !== null
    }
    for (const open of [{}, { verifiedAlive: true }])
      assert.equal(isOpen(open), true, JSON.stringify(open))
    for (const over of [
      { status: 407 },
      { ended: true },
      { method: 'POST', body: MINT },
      { inRedirectChain: true },
      { setCookie: ['sid=r1; Path=/'] },
      { setCookie: ['sid=p1; Path=/admin'] },
      { setCookie: ['sid=p1; Path=/', 'sid=; Max-Age=0'] },
      { setCookie: [] },
    ])
      assert.equal(isOpen(over), false, JSON.stringify(over))
  })
  it('after a 401 the vault value renews nothing in any jar until a read proves the session', () => {
    const { custody, hop, kind } = broker()
    const ledger = custody.renewed(RUN)
    hop(refused(ROOT, 'p1', 401))
    for (const jarId of ['jar-a', 'jar-b']) {
      hop({ jarId, cookies: { sid: ROOT }, setCookie: [`sid=${jarId}-1; Path=/`] })
      assert.equal(kind({ jarId, cookies: { sid: `${jarId}-1` } }), 'unbound', jarId)
    }
    const asked = hop({ cookies: { sid: 'jar-a-1' }, setCookie: ['sid=p2; Path=/'] })
    assert.equal(ledger.prove(store, asked.wire.wireCredentialAtoms, 'x-1'), true)
    assert.equal(kind({ cookies: { sid: 'p2' } }), 'renewed_persona')
    hop({ jarId: 'jar-c', cookies: { sid: ROOT }, setCookie: ['sid=c1; Path=/'] })
    assert.equal(kind({ jarId: 'jar-c', cookies: { sid: 'c1' } }), 'renewed_persona')
  })
  it('never ride unasked: a hop that carried them attests nothing it was handed', () => {
    const { custody, hop, kind } = broker()
    hop(refused(ROOT, 'p1'))
    assert.equal(kind({ cookies: { sid: 'p1' }, setCookie: ['sid=p2; Path=/'] }), 'unbound')
    assert.equal(kind(refused('p2', 'p3')), 'unbound')
    assert.equal(kind({ cookies: { sid: 'p3' } }), 'unbound')
    // The newest one can still be asked about.
    assert.equal(
      custody.renewed(RUN).unprovenOn(store)?.links[0]?.valueHmac,
      custody.bind(RUN, 'p3'),
    )
  })
  it("a write that stores the round's own data keeps them unproven; any other write ends them", () => {
    for (const [body, open] of [
      [MINT, true],
      ['{}', false],
    ] as const) {
      const { custody, hop, kind } = broker()
      hop(refused(ROOT, 'p1'))
      hop({ cookies: { sid: 'p1' }, method: 'POST', body, setCookie: ['sid=p2; Path=/'] })
      const unproven = custody.renewed(RUN).unprovenOn(store)
      assert.equal(unproven?.links[0]?.valueHmac, open ? custody.bind(RUN, 'p2') : undefined)
      assert.equal(kind({ cookies: { sid: 'p2' } }), 'unbound')
    }
    // A refused write is no safe refusal, whatever it carried: the cookie it hands out ends the lineage.
    const { custody, hop } = broker()
    hop({ ...refused(ROOT, 'p1'), method: 'POST', body: MINT })
    assert.equal(custody.renewed(RUN).unprovenOn(store), null)
  })
  it('end the lineage when refuted, cleared, or minted outside a safe refusal', () => {
    const { custody, hop, kind } = broker()
    const ledger = custody.renewed(RUN)
    hop(refused(ROOT, 'p1'))
    ledger.refute(store, ledger.unprovenOn(store)!)
    assert.equal(ledger.unprovenOn(store), null)
    hop({ cookies: { sid: ROOT }, setCookie: ['sid=r1; Path=/'] })
    assert.equal(kind({ cookies: { sid: 'r1' } }), 'unbound')
    for (const end of [
      { method: 'POST' },
      { inRedirectChain: true },
      { setCookie: ['sid=p1; Path=/admin'] },
      { setCookie: ['sid=p1; Path=/', 'sid=p2; Path=/'] },
      { setCookie: ['sid=p1; Path=/', 'sid=; Max-Age=0'] },
    ]) {
      const b = broker()
      b.hop({ ...refused(ROOT, 'p1'), ...end })
      assert.equal(b.custody.renewed(RUN).unprovenOn(store), null, JSON.stringify(end))
      b.hop({ cookies: { sid: ROOT }, setCookie: ['sid=r1; Path=/'] })
      assert.equal(b.kind({ cookies: { sid: 'r1' } }), 'unbound', JSON.stringify(end))
    }
  })
  it('the same value again on a refusal is the same cookie', () => {
    const { hop, kind } = broker()
    hop({ cookies: { sid: ROOT }, setCookie: ['sid=r1; Path=/'] })
    hop(refused('r1', 'r1'))
    assert.equal(kind({ cookies: { sid: 'r1' } }), 'renewed_persona')
  })
  it('clearing spare chunks keeps the chain; clearing a chunk once held ends it', () => {
    const spare = ['sid.2=; Path=/; Max-Age=0', 'sid.3=; Path=/; Max-Age=0']
    const { hop, kind } = broker()
    hop({ cookies: { sid: ROOT }, setCookie: ['sid=r1; Path=/', ...spare] })
    assert.equal(kind({ cookies: { sid: 'r1' }, setCookie: spare }), 'renewed_persona')
    assert.equal(kind({ cookies: { sid: 'r1' } }), 'renewed_persona')
    const vault = { sid: ROOT, 'sid.1': 'vault-chunk-71' }
    const rows: readonly [string, Partial<HopSpec>][] = [
      ['carried', { vault, cookies: { sid: 'r1', 'sid.1': 'vault-chunk-71' } }],
      ['in the vault', { vault }],
      ['held at another path', { held: ['sid.1'] }],
    ]
    for (const [label, over] of rows) {
      const b = broker()
      const base = { ...(over.vault ? { vault: over.vault } : {}) }
      b.hop({ ...base, cookies: over.vault ?? { sid: ROOT }, setCookie: ['sid=r1; Path=/'] })
      const clear = { cookies: { sid: 'r1' }, setCookie: ['sid.1=; Path=/; Max-Age=0'] }
      b.hop({ ...clear, ...over })
      assert.equal(b.kind({ ...base, cookies: { sid: 'r1' } }), 'unbound', label)
    }
    const minted = broker()
    minted.hop({ cookies: { sid: ROOT }, setCookie: ['sid=r1; Path=/', 'sid.1=c1; Path=/'] })
    minted.hop({ cookies: { sid: 'r1' }, setCookie: ['sid.1=; Path=/; Max-Age=0'] })
    assert.equal(minted.kind({ cookies: { sid: 'r1' } }), 'unbound', 'minted earlier in this jar')
  })
})

// ---- kernel seal ----

const ROUND3 = 'r305-renewed-cookie-round3-proof-exchange-tp'
const h = (s: string) => s as WireBindingHmac
const renewedCustody = (over: Partial<HostWireAuthCustody> = {}): HostWireAuthCustody => ({
  wireCredentialAtoms: [{ carrier: 'cookie', name: 'sid', valueHmac: h('hm-r1') }],
  setCookieTransitions: [],
  livenessAblatedAtomHmac: null,
  hostPersonaBinding: {
    kind: 'renewed_persona',
    personaHandle: 'Member_A',
    atomHmacs: [h('hm-r1')],
    rootHmacs: [h('hm-root')],
    ...{ jarId: h('hm-jar'), cookieScopes: ['["sid","/","app-a.example"]'] },
  },
  ...over,
})
const factOf = (custody: HostWireAuthCustody) =>
  buildEvidenceFactGraph({
    mintedCanaries: [],
    exchanges: [
      {
        ...{ exchangeId: 'x1', seq: 1, origin: ORIGIN, method: 'GET', pathAndQuery: '/api/me' },
        ...{ actorPersona: 'member_a', tenant: 't1', role: 'member', status: 200 },
        ...{ requestHeaders: {}, responseHeaders: { 'content-type': 'application/json' } },
        responseBody: '{"id":"d1"}',
        wireAuthCustody: { kind: 'projected', custody: freezeHostWireAuthCustody(custody)! },
      },
    ],
  }).exchanges[0]!

describe('the kernel reads a renewed session through one helper', () => {
  it('a renewed session is signed in as its persona', () => {
    const fact = factOf(renewedCustody())
    assert.equal(fact.hasAuthHeaders, true)
    assert.equal(fact.isAnonymous, false)
    assert.equal(fact.canonicalActor, 'member_a')
    assert.equal(fact.wireAuthCustody?.hostPersonaBinding.kind, 'renewed_persona')
  })
  it('an ablated or guest-stamped renewal attests no session', () => {
    for (const over of [
      { livenessAblatedAtomHmac: h('hm-withheld') },
      { guestAtomHmacs: [h('hm-r1')] },
      { hostPersonaBinding: { kind: 'unbound' as const } },
    ])
      assert.equal(factOf(renewedCustody(over)).hasAuthHeaders, false, JSON.stringify(over))
  })
  it('one guest-stamped atom among the bound ones attests no session', () => {
    const custody = renewedCustody({
      wireCredentialAtoms: [
        { carrier: 'cookie', name: 'sid', valueHmac: h('hm-r1') },
        { carrier: 'cookie', name: 'xsrf', valueHmac: h('hm-c1') },
      ],
      hostPersonaBinding: {
        ...{ kind: 'renewed_persona', personaHandle: 'member_a', jarId: h('hm-jar') },
        ...{ atomHmacs: [h('hm-r1'), h('hm-c1')], rootHmacs: [h('hm-root')] },
        cookieScopes: ['["sid","/","app-a.example"]', '["xsrf","/","app-a.example"]'],
      },
    })
    assert.equal(factOf(custody).hasAuthHeaders, true)
    assert.equal(factOf({ ...custody, guestAtomHmacs: [h('hm-c1')] }).hasAuthHeaders, false)
  })
  it('a renewed session names its sender whatever the label says', () => {
    const custody = sealWireAuthCustody({ kind: 'projected', custody: renewedCustody() })
    for (const label of ['member_a', 'anonymous', null])
      assert.deepEqual(attestedActorStateOf(custody, label, true), {
        kind: 'persona',
        persona: 'member_a',
      })
  })
  it('a vault value behind one side aliases the other side that carries it anywhere, in either order', () => {
    const beside = (cookie: string) =>
      renewedCustody({
        wireCredentialAtoms: [
          { carrier: 'header', name: 'authorization', valueHmac: h('hm-key') },
          { carrier: 'cookie', name: 'legacy', valueHmac: h(cookie) },
        ],
        hostPersonaBinding: { kind: 'persona', personaHandle: 'peer_b', atomHmacs: [h('hm-key')] },
      })
    for (const [cookie, shares] of [
      ['hm-root', true],
      ['hm-theme', false],
    ] as const) {
      assert.equal(sharesSealedLineage(renewedCustody(), beside(cookie)), shares)
      assert.equal(sharesSealedLineage(beside(cookie), renewedCustody()), shares)
    }
    assert.equal(sharesSealedLineage(renewedCustody(), null), false)
  })
  it('a malformed renewed binding never seals', () => {
    const base = renewedCustody().hostPersonaBinding
    for (const over of [
      { personaHandle: ' ' },
      { atomHmacs: [] },
      { atomHmacs: [h('hm-off-wire')] },
      { rootHmacs: [] },
      { rootHmacs: undefined },
      { rootHmacs: [h('hm-r1')] },
      { jarId: '' },
      { jarId: undefined },
      { cookieScopes: [] },
      { cookieScopes: undefined },
      { refusalProofs: 'yes' },
      { refusalProofs: [{ name: 'sid', valueHmac: 'hm-r1' }] },
      ...[' ', null, 7].map(proofExchangeId => ({
        refusalProofs: [{ name: 'sid', valueHmac: 'hm-r1', mintedHmac: 'hm-r0', proofExchangeId }],
      })),
      { refusalProofs: [{ name: 'sid', valueHmac: 'hm-off-wire', mintedHmac: 'hm-r0' }] },
    ]) {
      const custody = { ...renewedCustody(), hostPersonaBinding: { ...base, ...over } } as never
      assert.equal(sealWireAuthCustody({ kind: 'projected', custody }), null, JSON.stringify(over))
    }
    const wireCredentialAtoms = [
      { carrier: 'header' as const, name: 'authorization', valueHmac: h('hm-r1') },
    ]
    const custody = renewedCustody({ wireCredentialAtoms })
    assert.equal(sealWireAuthCustody({ kind: 'projected', custody }), null, 'not a cookie')
  })
  it('a proof that cites its stored read confirms; one that names a blank exchange seals nothing', () => {
    const url = new URL(`./parity/corpus/${ROUND3}.json`, import.meta.url)
    const { fieldScopePins } = JSON.parse(readFileSync(url, 'utf8')) as {
      readonly fieldScopePins: readonly {
        readonly side: 'fp' | 'tp'
        readonly expectedRejectedBy?: string
        readonly input: Parameters<typeof buildEvidenceFactGraph>[0] & {
          readonly claim: FieldScopeRlsClaim
        }
      }[]
    }
    assert.deepEqual([...new Set(fieldScopePins.map(p => p.side))].sort(), ['fp', 'tp'])
    for (const { side, expectedRejectedBy, input } of fieldScopePins) {
      const v = evaluateFieldScopeRls({ graph: buildEvidenceFactGraph(input), claim: input.claim })
      assert.equal(v.confirmed, side === 'tp', v.reason)
      if (side === 'fp') assert.equal(v.rejectedBy, expectedRejectedBy, v.reason)
    }
  })
  it('two renewals of one vault session read as one session; another root or persona does not', () => {
    const session = (atom: string, root: string, personaHandle = 'member_a') =>
      sealedPersonaSession(
        renewedCustody({
          wireCredentialAtoms: [{ carrier: 'cookie', name: 'sid', valueHmac: h(atom) }],
          hostPersonaBinding: {
            ...{ kind: 'renewed_persona', personaHandle },
            ...{ atomHmacs: [h(atom)], rootHmacs: [h(root)] },
            ...{ jarId: h('hm-jar'), cookieScopes: ['["sid","/","app-a.example"]'] },
          },
        }),
      )?.session
    assert.equal(session('hm-r1', 'hm-root'), session('hm-r2', 'hm-root'))
    assert.notEqual(session('hm-r1', 'hm-root'), session('hm-r2', 'hm-root-2'))
    assert.notEqual(session('hm-r1', 'hm-root'), session('hm-r2', 'hm-root', 'peer_b'))
  })
  it('renewedWithin links only direct single-hop renewals that clear no held cookie', () => {
    const hop = (
      atom: string,
      setCookieTransitions: HostWireAuthCustody['setCookieTransitions'] = [],
      status = 200,
      proofs: readonly RefusalProof[] = [],
      method = 'GET',
    ) => ({
      ...{ method, status },
      wireAuthCustody: renewedCustody({
        wireCredentialAtoms: [{ carrier: 'cookie', name: 'sid', valueHmac: h(atom) }],
        setCookieTransitions,
        hostPersonaBinding: {
          ...{ kind: 'renewed_persona', personaHandle: 'Member_A', jarId: h('hm-jar') },
          ...{ atomHmacs: [h(atom)], rootHmacs: [h('hm-root')] },
          cookieScopes: ['["sid","/","app-a.example"]'],
          ...(proofs.length > 0 ? { refusalProofs: proofs } : {}),
        },
      }),
    })
    const renewedWithin = (first: ReturnType<typeof hop>, last: ReturnType<typeof hop>) =>
      linksRenewal(first, last, renewalBasisOf(first))
    const minted = (value: string) =>
      [{ kind: 'minted', name: 'sid', valueHmac: h(value) }] as const
    const proof = (value: string, mintedHmac: string, name = 'sid') => [
      { name, valueHmac: h(value), mintedHmac: h(mintedHmac) },
    ]
    assert.equal(renewedWithin(hop('hm-r1', minted('hm-r2')), hop('hm-r2')), true)
    // A refused read links only through the host's identity read of the very cookie it minted.
    for (const [status, method, value, proofs, links] of [
      [404, 'GET', 'hm-r3', proof('hm-r3', 'hm-r2'), true],
      [403, 'HEAD', 'hm-r2', proof('hm-r2', 'hm-r2'), true],
      [404, 'GET', 'hm-r2', [], false],
      [404, 'GET', 'hm-r3', proof('hm-r3', 'hm-other'), false],
      [404, 'GET', 'hm-r3', proof('hm-r3', 'hm-r2', 'xsrf'), false],
      [404, 'POST', 'hm-r3', proof('hm-r3', 'hm-r2'), false],
      [302, 'GET', 'hm-r3', proof('hm-r3', 'hm-r2'), false],
      [401, 'GET', 'hm-r3', proof('hm-r3', 'hm-r2'), true],
      [401, 'GET', 'hm-r2', [], false],
      [401, 'GET', 'hm-r3', proof('hm-r3', 'hm-other'), false],
      [401, 'POST', 'hm-r3', proof('hm-r3', 'hm-r2'), false],
      [407, 'GET', 'hm-r3', proof('hm-r3', 'hm-r2'), false],
      [200, 'GET', 'hm-r3', proof('hm-r3', 'hm-r2'), false],
    ] as const)
      assert.equal(
        renewedWithin(
          hop('hm-r1', minted('hm-r2'), status, [], method),
          hop(value, [], 200, proofs),
        ),
        links,
        JSON.stringify([status, method, value, proofs]),
      )
    assert.equal(
      renewedWithin(
        hop('hm-r1', [
          { kind: 'minted', name: 'sid', valueHmac: h('hm-r2') },
          { kind: 'cleared', name: 'sid' },
        ]),
        hop('hm-r2'),
      ),
      false,
    )
    // A name the hop never held is a spare chunk: clearing it says nothing about the session.
    assert.equal(
      renewedWithin(
        hop('hm-r1', [...minted('hm-r2'), { kind: 'cleared', name: 'other' }]),
        hop('hm-r2'),
      ),
      true,
    )
    assert.equal(
      renewedWithin(
        hop('hm-r1', [{ kind: 'minted', name: 'sid', valueHmac: h('hm-r2') }]),
        hop('hm-r3'),
      ),
      false,
    )
  })
})
