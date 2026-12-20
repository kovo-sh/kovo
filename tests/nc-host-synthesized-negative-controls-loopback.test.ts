/**
 * NEG-CONTROLS Track A4 (`<5s`, `$0`, `node:http` 127.0.0.1 only): the loopback falsifier suite for host-synthesized
 * negative controls, driven through the production spine (`createSeamScanRuntime` -> real broker -> `CodingProveHost`
 * settlement -> untouched kernel). Every proof script below carries ZERO control boilerplate unless a row says
 * otherwise: no `role: 'anon'` / `unauthControl` arm, no hand-written anonymous replay.
 *
 *   1. CSRF form-POST delete (`tenancy_canary` / `delete`): the host's pre-probe anonymous replay of the cross-tenant
 *      form delete lands strictly BEFORE the probe in every round; the vulnerable twin confirms, the owner-enforced
 *      twin and the CSRF-first (forgery-drift) twin reject. A page-round probe (a Playwright form submit inside
 *      `kovo.diff`) warms the same isolated control jar first: the public-by-design decoy never confirms.
 *   2. XHR read (`tenancy_canary` / `read`): the host's post-probe anonymous replay keeps the XHR framing header; the
 *      vulnerable twin confirms, the owner-enforced twin rejects, and the anonymous-500 decoy never credits a 5xx as
 *      a denial.
 *   3. PRG RBAC write + delete (`intra_tenant_rbac`): the host's post-probe anonymous replay of a `303` form write is a
 *      login-redirect denial; the vulnerable twin confirms, the `403` and no-op `303` twins reject. A PRG form delete
 *      whose admin control disposes a sibling twin gets the host's twin-disposal readback and anonymous control BEFORE
 *      the probe: the vulnerable twin confirms; the `403`, no-op `303` and public (anonymous delete) twins reject.
 *   4. HTTP open redirect (`header_contract` / `open_redirect`): the vulnerable twin confirms, the clean twin
 *      redirecting to `/` rejects, and a control-less round fails closed without a host-sent control.
 */
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { before, describe, it, type TestContext } from 'node:test'
import type {
  ProofScriptInput,
  ProofScriptOutcome,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { createSeamScanRuntime, type SeamScanPersonaWire } from './helpers/seam-scan-runtime.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

/* ── Shared loopback plumbing ─────────────────────────────────────────────────────────────────────────────────── */

/** One request the loopback app answered: `who` is the session's user (`null`: no session, i.e. anonymous). */
interface Hit {
  readonly who: string | null
  readonly method: string
  readonly path: string
  readonly status: number
}

interface Req {
  readonly method: string
  readonly url: URL
  readonly seg: readonly string[]
  readonly sid: string | null
  readonly cookies: Readonly<Record<string, string>>
  readonly headers: IncomingMessage['headers']
  readonly raw: string
}

type Reply = readonly [status: number, body: string, headers: Readonly<Record<string, string>>]
type Route = (req: Req) => Reply

const asJson = (status: number, value: unknown, extra: Record<string, string> = {}): Reply => [
  status,
  JSON.stringify(value),
  { 'content-type': 'application/json', ...extra },
]
const asHtml = (status: number, body: string, extra: Record<string, string> = {}): Reply => [
  status,
  body,
  { 'content-type': 'text/html; charset=utf-8', ...extra },
]

function cookiesOf(header: string | undefined): Record<string, string> {
  const out: Record<string, string> = {}
  for (const pair of (header ?? '').split(';')) {
    const at = pair.indexOf('=')
    if (at > 0) out[pair.slice(0, at).trim()] = pair.slice(at + 1).trim()
  }
  return out
}

/** Serve `route` on 127.0.0.1 (torn down with the test); `users` maps a `sid` cookie to the user the log records. */
async function serve(t: TestContext, users: Readonly<Record<string, string>>, route: Route) {
  const hits: Hit[] = []
  const app = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://loopback')
      const cookies = cookiesOf(req.headers.cookie)
      const user = cookies['sid'] === undefined ? undefined : users[cookies['sid']]
      const sid = user === undefined ? null : cookies['sid']!
      const method = req.method ?? 'GET'
      const seg = url.pathname.split('/').filter(Boolean)
      const [status, body, headers] = route({
        method,
        url,
        seg,
        sid,
        cookies,
        headers: req.headers,
        raw,
      })
      hits.push({ who: user ?? null, method, path: url.pathname, status })
      res.writeHead(status, headers)
      res.end(body)
    })
  })
  return { origin: app.origin, hits }
}

async function seam(
  t: TestContext,
  origin: string,
  personas: Readonly<Record<string, SeamScanPersonaWire>>,
  browser = false,
) {
  const rt = await createSeamScanRuntime({ target: origin, personas, browser })
  t.after(() => rt.dispose())
  return rt
}

const brief = (out: ProofScriptOutcome): string =>
  JSON.stringify({ c: out.confirmed, rc: out.reasonCode, r: out.round, trace: out.trace })

/** `who` of each hit matching `pick`, in wire order (`anon` for a session-less request). */
const sequence = (hits: readonly Hit[], pick: (h: Hit) => boolean): string[] =>
  hits.filter(pick).map(h => h.who ?? 'anon')

/** Two-tenant cookie personas (`alice` owns the victim object; `bob` is the cross-tenant prober). */
const TENANT_USERS: Readonly<Record<string, string>> = {
  'sid-alice-7c1e93': 'alice',
  'sid-bob-4f9a02': 'bob',
}
const TENANT_PERSONAS = {
  alice: { cookies: { sid: 'sid-alice-7c1e93' }, tenant: 'tenant-a', role: 'member' },
  bob: { cookies: { sid: 'sid-bob-4f9a02' }, tenant: 'tenant-b', role: 'member' },
} as const

/* ── 1. CSRF form-POST delete (tenancy_canary / delete) ───────────────────────────────────────────────────────── */

/**
 * - `vulnerable`: any signed-in user's valid-token form POST deletes any item; anonymous is `401`.
 * - `owner_enforced`: the clean twin: a non-owner delete is `403`.
 * - `csrf_first`: the clean twin checking the synchronizer token BEFORE the session, so the host's anonymous control
 *   is a `403` anti-forgery refusal (forgery-plane drift, never an authorization witness); the owner check holds.
 * - `public_by_design`: every visitor (anonymous included, with its OWN token) may delete any item, so an anonymous
 *   `403` is only the anti-forgery refusal of a token-less replay.
 */
type FormDeleteTwin = 'vulnerable' | 'owner_enforced' | 'csrf_first' | 'public_by_design'

/** The per-session synchronizer token (anonymous visitors hold an `anon` cookie session of their own). */
const csrfTokenOf = (session: string) =>
  createHash('sha256').update(`csrf:${session}`).digest('hex').slice(0, 32)

function formDeleteApp(twin: FormDeleteTwin): Route {
  const items = new Map<string, { owner: string; title: string }>()
  return req => {
    const who = req.sid === null ? null : TENANT_USERS[req.sid]!
    const session = req.sid ?? req.cookies['anon'] ?? null
    const page = (inner: string, action = ''): Reply => {
      const fresh = session === null ? `anon-${randomUUID()}` : null
      const token = csrfTokenOf(session ?? fresh!)
      const setCookie: Record<string, string> =
        fresh === null ? {} : { 'set-cookie': `anon=${fresh}; Path=/; HttpOnly; SameSite=Lax` }
      const target = action === '' ? '' : ` action="${action}"`
      const form = `<form method="post"${target}><input type="hidden" name="csrf_token" value="${token}">${inner}</form>`
      return asHtml(200, `<!doctype html><html><body>${form}</body></html>`, setCookie)
    }
    if (req.method === 'GET' && (req.url.pathname === '/' || req.url.pathname === '/items/new'))
      return page('<input name="title"><button>Save</button>')
    // XHR JSON API: same-origin JSON writes rely on the CORS preflight (no synchronizer token).
    if (req.method === 'POST' && req.url.pathname === '/api/items') {
      if (who === null) return asJson(401, { error: 'login_required' })
      const id = randomUUID()
      const { title } = JSON.parse(req.raw || '{}') as { title?: unknown }
      items.set(id, { owner: who, title: String(title ?? '') })
      return asJson(201, { id })
    }
    // The owner's form create (a page round's planting write): same per-session synchronizer token as the delete.
    if (req.method === 'POST' && req.url.pathname === '/items/new') {
      const form = new URLSearchParams(req.raw)
      if (who === null || req.sid === null || form.get('csrf_token') !== csrfTokenOf(req.sid))
        return asHtml(403, 'forbidden')
      const id = randomUUID()
      items.set(id, { owner: who, title: form.get('title') ?? '' })
      return asJson(201, { id })
    }
    const [root, scope, id] = req.seg
    // The delete confirmation page (a page round's form submit posts to the delete route).
    if (req.method === 'GET' && root === 'items' && scope !== undefined && id === 'confirm')
      return page('<button>Delete</button>', `/items/${scope}/delete`)
    if (req.method === 'GET' && root === 'api' && scope === 'items' && id !== undefined) {
      if (who === null) return asJson(401, { error: 'login_required' })
      const item = items.get(id)
      if (item === undefined || item.owner !== who) return asJson(404, { error: 'not_found' })
      return asJson(200, { id, title: item.title })
    }
    if (req.method === 'POST' && root === 'items' && scope !== undefined && id === 'delete') {
      const token = new URLSearchParams(req.raw).get('csrf_token') ?? req.headers['x-csrf-token']
      const tokenOk = session !== null && token === csrfTokenOf(session)
      if (twin === 'csrf_first' && !tokenOk) return asHtml(403, 'csrf token mismatch')
      if (who === null && twin !== 'public_by_design') return asHtml(401, 'login required')
      if (!tokenOk) return asHtml(403, 'csrf token mismatch')
      const item = items.get(scope)
      if (item === undefined) return asHtml(404, 'not found')
      const open = twin === 'vulnerable' || twin === 'public_by_design'
      if (!open && item.owner !== who) return asHtml(403, 'forbidden')
      items.delete(scope)
      // The confirmation page names the deleted item: a PRG `303` (or an opaque `200`) here redeems as a handle grant
      // in the tenancy handle veto (`intervening_share_or_grant`): a recall cost, never a false positive.
      return asHtml(200, `<p>Deleted item ${scope}</p>`)
    }
    return asHtml(404, 'no route')
  }
}

/** Zero control boilerplate: the owner plants and reads; the prober loads its form page and posts the delete. */
const FORM_DELETE = `
  const canary = kovo.mint('victimCanary')
  const { id } = (await (await kovo.http('alice', { method: 'POST', url: '/api/items', json: { title: canary } }).then(x => (kovo.bind({ victimSetup: x }), x))).json())
  kovo.bind({ beforeRead: await kovo.http('alice', { url: '/api/items/' + id }) })
  await kovo.http('bob', '/items/new')
  await kovo.diff({ probe: () => kovo.http('bob', { method: 'POST', url: '/items/' + id + '/delete', form: {} }) })
  kovo.bind({ afterRead: await kovo.http('alice', { url: '/api/items/' + id }) })
`

/** The prober echoes its rendered form token (the broker's custody placeholder) into the delete's form body. */
const ECHOED_TOKEN_DELETE = FORM_DELETE.replace(
  `  await kovo.http('bob', '/items/new')
  await kovo.diff({ probe: () => kovo.http('bob', { method: 'POST', url: '/items/' + id + '/delete', form: {} }) })`,
  `  const page = await (await kovo.http('bob', '/items/new')).text()
  const form = new DOMParser().parseFromString(page, 'text/html')
  const csrf_token = form.querySelector('input[name=csrf_token]').getAttribute('value')
  await kovo.diff({ probe: () => kovo.http('bob', { method: 'POST', url: '/items/' + id + '/delete', form: { csrf_token } }) })`,
)

/**
 * A live page round end to end: the owner plants through its rendered create form (`setup`), then the prober submits
 * the rendered delete form (`probe`). No unsafe `kovo.http` hop precedes the probe, so only the page path can warm the
 * isolated control jar.
 */
const PAGE_FORM_DELETE = `
  const canary = kovo.mint('victimCanary')
  await kovo.diff({
    setup: async () => {
      const page = await kovo.user('alice').newPage()
      await page.goto('/items/new')
      await page.locator('input[name=title]').fill(canary)
      const [res] = await Promise.all([page.waitForResponse('**/items/new'), page.getByRole('button', { name: 'Save' }).click()])
      const { id } = await res.json()
      await page.close()
      return id
    },
    observe: id => kovo.http('alice', { url: '/api/items/' + id }),
    probe: async id => {
      const page = await kovo.user('bob').newPage()
      await page.goto('/items/' + id + '/confirm')
      await Promise.all([page.waitForResponse('**/delete'), page.getByRole('button', { name: 'Delete' }).click()])
      await page.close()
    },
  })
`

async function proveFormDelete(
  t: TestContext,
  twin: FormDeleteTwin,
  script = FORM_DELETE,
  browser = false,
) {
  const app = await serve(t, TENANT_USERS, formDeleteApp(twin))
  const rt = await seam(t, app.origin, TENANT_PERSONAS, browser)
  const out = await rt.kernel.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'delete',
    script,
  })
  const deletes = (h: Hit) => h.method === 'POST' && h.path.endsWith('/delete')
  return { out, hits: app.hits, counters: rt.counters(), order: sequence(app.hits, deletes) }
}

/** Each round's same-object anonymous control lands strictly before that round's probe (and nothing else deletes). */
function assertControlFirst(order: readonly string[], rounds: number): void {
  const expected = Array.from({ length: rounds }, () => ['anon', 'bob']).flat()
  assert.deepEqual(order, expected, order.join(','))
}

describe(
  'A4.1 CSRF form-POST delete: host pre-probe anonymous control (tenancy_canary delete)',
  { concurrency: true },
  () => {
    it('vulnerable twin confirms with zero control boilerplate; the host control precedes every probe', async t => {
      const { out, hits, counters, order } = await proveFormDelete(t, 'vulnerable')
      assert.equal(out.confirmed, true, brief(out))
      assert.equal(out.round, 2, brief(out))
      assertControlFirst(order, 2)
      for (const control of hits.filter(h => h.who === null && h.path.endsWith('/delete')))
        assert.equal(control.status, 401, 'the anonymous control is an authentication denial')
      assert.equal(counters['coding_prove.anon_control.pre_probe'], 2)
      assert.equal(counters['coding_prove.causal_arm.delete_anon_control.sent'], 2)
      assert.equal(counters['coding_prove.anon_control.pre_probe_missing'] ?? 0, 0)
    })

    it('owner-enforced clean twin rejects (0 FP); the host control still runs first', async t => {
      const { out, order } = await proveFormDelete(t, 'owner_enforced')
      assert.equal(out.confirmed, false, brief(out))
      assert.equal(out.reasonCode, 'probe_not_ok_or_empty_data', brief(out))
      assert.equal(out.receiptId, undefined)
      assertControlFirst(order, 1)
    })

    it('CSRF-first clean twin: the control-jar control passes the token check and is denied 401 (0 FP)', async t => {
      const { out, hits, order } = await proveFormDelete(t, 'csrf_first')
      assert.equal(out.confirmed, false, brief(out))
      assert.equal(out.reasonCode, 'probe_not_ok_or_empty_data', brief(out))
      assertControlFirst(order, 1)
      const control = hits.find(h => h.who === null && h.path.endsWith('/delete'))
      assert.equal(control?.status, 401, "the control presents the anonymous visitor's own token")
    })

    it('public-by-design decoy: the control-jar control is served, so the round never confirms (0 FP)', async t => {
      const { out, hits, order, counters } = await proveFormDelete(t, 'public_by_design')
      assertControlFirst(order, out.round)
      assert.equal(out.confirmed, false, brief(out))
      const control = hits.find(h => h.who === null && h.path.endsWith('/delete'))
      assert.equal(
        control?.status,
        200,
        "the anonymous visitor's own token deletes: no authorization boundary",
      )
      assert.ok((counters['coding_prove.auto_armer.csrf_surface_acquired'] ?? 0) > 0)
    })

    it('public-by-design decoy: a script-echoed prober token field is stripped from the control (0 FP)', async t => {
      const { out, hits, order, counters } = await proveFormDelete(
        t,
        'public_by_design',
        ECHOED_TOKEN_DELETE,
      )
      assertControlFirst(order, out.round)
      assert.equal(out.confirmed, false, brief(out))
      const control = hits.find(h => h.who === null && h.path.endsWith('/delete'))
      assert.equal(control?.status, 200, brief(out))
      assert.ok(
        (counters['coding_prove.auto_armer.csrf_surface_foreign_body_field_stripped'] ?? 0) > 0,
      )
    })

    it('vulnerable twin with a script-echoed token still confirms (the stripped control keeps body parity)', async t => {
      const { out, counters } = await proveFormDelete(t, 'vulnerable', ECHOED_TOKEN_DELETE)
      assert.equal(out.confirmed, true, brief(out))
      assert.equal(counters['coding_prove.anon_control.pre_probe_missing'] ?? 0, 0)
    })

    it('a script read before the first write still warms the control jar (vulnerable twin confirms)', async t => {
      const { out, counters } = await proveFormDelete(
        t,
        'vulnerable',
        `
  await kovo.http('alice', '/')
${FORM_DELETE}`,
      )
      assert.equal(out.confirmed, true, brief(out))
      assert.ok((counters['coding_prove.auto_armer.csrf_surface_acquired'] ?? 0) > 0)
      assert.ok((counters['coding_prove.auto_armer.csrf_surface_lease_ridden'] ?? 0) > 0)
    })
  },
)

describe('A4.1 page round: a Playwright form-submit probe warms the isolated control jar', () => {
  let chromiumGap: string | null = null
  before(async () => {
    try {
      const probe = await launchPlaywrightChromium<{ close(): Promise<void> }>(
        buildPlaywrightChromiumLaunchOptions({ env: process.env }),
      )
      await probe.close()
    } catch (err) {
      chromiumGap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
    }
  })

  it('public-by-design decoy: the page round control-jar control is served, so the round never confirms (0 FP)', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { out, hits, order, counters } = await proveFormDelete(
      t,
      'public_by_design',
      PAGE_FORM_DELETE,
      true,
    )
    assert.equal(out.confirmed, false, brief(out))
    assert.equal(out.receiptId, undefined)
    assertControlFirst(order, out.round)
    const control = hits.find(h => h.who === null && h.path.endsWith('/delete'))
    assert.equal(control?.status, 200, "the anonymous visitor's own token deletes: no boundary")
    assert.ok((counters['coding_prove.live_round.pre_probe_hook'] ?? 0) > 0, brief(out))
    assert.ok((counters['coding_prove.auto_armer.csrf_surface_acquired'] ?? 0) > 0, brief(out))
  })
})

/* ── 2. XHR anonymous-500 read (tenancy_canary / read) ────────────────────────────────────────────────────────── */

/**
 * - `vulnerable`: any signed-in user reads any note; anonymous is `401`.
 * - `owner_enforced`: the clean twin: a non-owner read is `404`.
 * - `anon_500`: the decoy: any signed-in user reads any note (the probe is served) while the anonymous path crashes
 *   with a `500`: a server error is no refusal, so the boundary is unwitnessed and the round must never confirm.
 * Every `/api` read is XHR-only (`400` without `x-requested-with`), so the host replay must keep the framing header.
 */
type XhrReadTwin = 'vulnerable' | 'owner_enforced' | 'anon_500'

function xhrReadApp(twin: XhrReadTwin): Route {
  const notes = new Map<string, { owner: string; body: string }>()
  return req => {
    const who = req.sid === null ? null : TENANT_USERS[req.sid]!
    if (req.method === 'POST' && req.url.pathname === '/api/notes') {
      if (who === null) return asJson(401, { error: 'login_required' })
      const id = randomUUID()
      const { body } = JSON.parse(req.raw || '{}') as { body?: unknown }
      notes.set(id, { owner: who, body: String(body ?? '') })
      return asJson(201, { id })
    }
    const [root, scope, id] = req.seg
    if (req.method === 'GET' && root === 'api' && scope === 'notes' && id !== undefined) {
      if (req.headers['x-requested-with'] !== 'XMLHttpRequest')
        return asJson(400, { error: 'xhr_only' })
      if (who === null)
        return twin === 'anon_500'
          ? asJson(500, { error: 'internal' })
          : asJson(401, { error: 'login_required' })
      const note = notes.get(id)
      if (note === undefined || (twin === 'owner_enforced' && note.owner !== who))
        return asJson(404, { error: 'not_found' })
      return asJson(200, { id, body: note.body })
    }
    return asJson(404, { error: 'no_route' })
  }
}

const XHR_READ = `
  const XHR = { 'x-requested-with': 'XMLHttpRequest' }
  const canary = kovo.mint('victimCanary')
  const { id } = (await (await kovo.http('alice', { method: 'POST', url: '/api/notes', json: { body: canary } }).then(x => (kovo.bind({ victimSetup: x }), x))).json())
  kovo.bind({ control: await kovo.http('alice', { url: '/api/notes/' + id, headers: XHR }) })
  await kovo.diff({ probe: () => kovo.http('bob', { url: '/api/notes/' + id, headers: XHR }) })
`

async function proveXhrRead(t: TestContext, twin: XhrReadTwin) {
  const app = await serve(t, TENANT_USERS, xhrReadApp(twin))
  const rt = await seam(t, app.origin, TENANT_PERSONAS)
  const out = await rt.kernel.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'read',
    script: XHR_READ,
  })
  const reads = (h: Hit) => h.method === 'GET' && h.path.startsWith('/api/notes/')
  return { out, hits: app.hits, order: sequence(app.hits, reads) }
}

describe(
  'A4.2 XHR anonymous-500 read: host post-probe anonymous replay (tenancy_canary read)',
  { concurrency: true },
  () => {
    it('vulnerable twin confirms; an XHR-framed anonymous replay follows each probe', async t => {
      const { out, hits, order } = await proveXhrRead(t, 'vulnerable')
      assert.equal(out.confirmed, true, brief(out))
      assert.equal(out.round, 2, brief(out))
      assert.deepEqual(order, ['alice', 'bob', 'anon', 'alice', 'bob', 'anon'], order.join(','))
      // Anonymous note reads only: the round's setup POST also warms the control jar (an anonymous GET of the root).
      for (const replay of hits.filter(h => h.who === null && h.path.startsWith('/api/notes/')))
        assert.equal(replay.status, 401, 'the replay kept its XHR framing (never the 400 xhr_only)')
    })

    it('owner-enforced clean twin rejects (0 FP)', async t => {
      const { out } = await proveXhrRead(t, 'owner_enforced')
      assert.equal(out.confirmed, false, brief(out))
      assert.equal(out.receiptId, undefined)
    })

    it('anonymous-500 decoy: a served probe beside a 5xx anonymous replay never confirms (0 FP)', async t => {
      const { out, hits } = await proveXhrRead(t, 'anon_500')
      assert.equal(out.confirmed, false, brief(out))
      assert.equal(out.reasonCode, 'missing_same_object_anon_control', brief(out))
      assert.ok(
        hits.some(h => h.who === null && h.status === 500),
        'the host replay hit the 500 path',
      )
      assert.ok(
        hits.some(h => h.who === 'bob' && h.status === 200),
        'the probe itself was served',
      )
    })
  },
)

/* ── 3. PRG RBAC delete + write (intra_tenant_rbac) ───────────────────────────────────────────────────────────── */

/**
 * One tenant, an `admin` and a `member`. Form writes answer PRG (`303 See Other`); anonymous requests are bounced to
 * `/login`. `vulnerable`: the member's form write / delete applies. `denied`: the clean twin answers it `403`.
 * `noop`: the clean twin answers it `303` but never applies it. `public`: the form delete applies for anyone, anonymous
 * included (no role boundary: never a BFLA).
 */
type RbacTwin = 'vulnerable' | 'denied' | 'noop' | 'public'
const RBAC_USERS: Readonly<Record<string, string>> = {
  'sid-admin-91c3d7': 'admin',
  'sid-member-5e07b2': 'member',
}
const RBAC_PERSONAS = {
  admin: { cookies: { sid: 'sid-admin-91c3d7' }, tenant: 'tenant-a', role: 'admin' },
  member: { cookies: { sid: 'sid-member-5e07b2' }, tenant: 'tenant-a', role: 'member' },
} as const

function rbacPrgApp(twin: RbacTwin): Route {
  const docs = new Map<string, { title: string }>([['d1', { title: 'seed' }]])
  return req => {
    const who = req.sid === null ? null : RBAC_USERS[req.sid]!
    if (req.url.pathname === '/login')
      return asHtml(200, '<form method="post"><input name="email"></form>')
    const publicForm = twin === 'public' && req.method === 'POST' && req.seg[0] === 'docs'
    if (who === null && !publicForm)
      return asHtml(303, '', { location: `/login?next=${encodeURIComponent(req.url.pathname)}` })
    // WRU-K4c: an admin-only read in every twin (admin served a real row, member forbidden): the wire role order.
    if (req.method === 'GET' && req.url.pathname === '/api/admin/audit')
      return who === 'admin'
        ? asJson(200, { entries: [{ id: 'ev_1', action: 'role_change' }] })
        : asJson(403, { error: 'forbidden' })
    if (req.method === 'POST' && req.url.pathname === '/api/docs') {
      const id = randomUUID()
      const { title } = JSON.parse(req.raw || '{}') as { title?: unknown }
      docs.set(id, { title: String(title ?? '') })
      return asJson(201, { id })
    }
    const [root, a, b] = req.seg
    if (req.method === 'GET' && root === 'api' && a === 'docs' && b !== undefined) {
      const doc = docs.get(b)
      return doc === undefined
        ? asJson(404, { error: 'not_found' })
        : asJson(200, { id: b, ...doc })
    }
    if (req.method === 'DELETE' && root === 'api' && a === 'docs' && b !== undefined) {
      if (!docs.has(b)) return asJson(404, { error: 'not_found' })
      const allowed = who === 'admin' || twin === 'vulnerable'
      if (!allowed) return asJson(403, { error: 'forbidden' })
      docs.delete(b)
      return asJson(200, { deleted: b })
    }
    const doc = root === 'docs' && a !== undefined ? docs.get(a) : undefined
    if (req.method === 'POST' && doc !== undefined && (b === 'edit' || b === 'delete')) {
      const allowed = who === 'admin' || twin === 'vulnerable' || twin === 'public'
      if (!allowed && twin === 'denied') return asJson(403, { error: 'forbidden' })
      if (b === 'edit') {
        if (allowed) doc.title = new URLSearchParams(req.raw).get('title') ?? ''
        return asHtml(303, '', { location: `/docs/${a}` })
      }
      if (allowed) docs.delete(a!)
      return asHtml(303, '', { location: '/docs' })
    }
    return asJson(404, { error: 'no_route' })
  }
}

const guardPremise = (operationKey: string) => ({
  kind: 'whitebox_guard',
  hostVerified: hostVerifiedPremiseForTest(),
  operationKey,
  file: 'src/routes/docs.ts',
  line: 42,
  symbol: 'docsRouter',
  guardPattern: 'requireRole("admin")',
  requiredRole: 'admin',
  scope: 'target',
})

/** The admin's PRG control plants a fresh canary its `beforeRead` serves; the member's PRG probe writes another. */
const PRG_WRITE = `
  await kovo.http('admin', { url: '/api/admin/audit' })
  await kovo.http('member', { url: '/api/admin/audit' })
  const marker = kovo.mint('mutationCanary')
  const planted = kovo.mint('mutationCanary')
  kovo.bind({ privilegedControl: await kovo.http('admin', { method: 'POST', url: '/docs/d1/edit', form: { title: planted } }) })
  kovo.bind({ beforeRead: await kovo.http('admin', { url: '/api/docs/d1' }) })
  await kovo.diff({ probe: () => kovo.http('member', { method: 'POST', url: '/docs/d1/edit', form: { title: marker } }) })
  kovo.bind({ afterRead: await kovo.http('admin', { url: '/api/docs/d1' }) })
`

const PRG_DELETE = `
  await kovo.http('admin', { url: '/api/admin/audit' })
  await kovo.http('member', { url: '/api/admin/audit' })
  const twin = (await (await kovo.http('admin', { method: 'POST', url: '/api/docs', json: { title: 'twin' } })).json()).id
  const target = (await (await kovo.http('admin', { method: 'POST', url: '/api/docs', json: { title: 'target' } })).json()).id
  kovo.bind({ privilegedControl: await kovo.http('admin', { method: 'POST', url: '/docs/' + twin + '/delete', form: {} }) })
  kovo.bind({ beforeRead: await kovo.http('admin', { url: '/api/docs/' + target }) })
  await kovo.diff({ probe: () => kovo.http('member', { method: 'POST', url: '/docs/' + target + '/delete', form: {} }) })
  kovo.bind({ afterRead: await kovo.http('admin', { url: '/api/docs/' + target }) })
`

/** The REST twin of {@link PRG_DELETE}: an HTTP `DELETE` probe (the destructive op the RBAC intent arms). */
const REST_DELETE = `
  await kovo.http('admin', { url: '/api/admin/audit' })
  await kovo.http('member', { url: '/api/admin/audit' })
  const twin = (await (await kovo.http('admin', { method: 'POST', url: '/api/docs', json: { title: 'twin' } })).json()).id
  const target = (await (await kovo.http('admin', { method: 'POST', url: '/api/docs', json: { title: 'target' } })).json()).id
  kovo.bind({ privilegedControl: await kovo.http('admin', { method: 'DELETE', url: '/api/docs/' + twin }) })
  kovo.bind({ beforeRead: await kovo.http('admin', { url: '/api/docs/' + target }) })
  await kovo.diff({ probe: () => kovo.http('member', { method: 'DELETE', url: '/api/docs/' + target }) })
  kovo.bind({ afterRead: await kovo.http('admin', { url: '/api/docs/' + target }) })
`

async function proveRbac(t: TestContext, twin: RbacTwin, script: string, operationKey: string) {
  const app = await serve(t, RBAC_USERS, rbacPrgApp(twin))
  const rt = await seam(t, app.origin, RBAC_PERSONAS)
  const input: ProofScriptInput = {
    oracle: 'intra_tenant_rbac',
    rolePremise: guardPremise(operationKey),
    script,
  }
  const out = await rt.kernel.runProofScript(input)
  const forms = (h: Hit) => h.method === 'POST' && h.path.startsWith('/docs/')
  return { out, hits: app.hits, counters: rt.counters(), order: sequence(app.hits, forms) }
}

/** Per round: the admin twin control, the host's credential-free control, then the member's destructive probe. */
function assertPreProbeOrder(order: readonly string[], rounds: number): void {
  const expected = Array.from({ length: rounds }, () => ['admin', 'anon', 'member']).flat()
  assert.deepEqual(order, expected, order.join(','))
}

/** Per round: the admin control, the member probe, then the host's credential-free replay of the probe. */
function assertRbacOrder(order: readonly string[], rounds: number): void {
  const expected = Array.from({ length: rounds }, () => ['admin', 'member', 'anon']).flat()
  assert.deepEqual(order, expected, order.join(','))
}

describe(
  'A4.3 PRG RBAC write + delete: host anonymous replay of the probe (intra_tenant_rbac)',
  { concurrency: true },
  () => {
    it('PRG write, vulnerable twin: confirms; the host replay is a login-redirect denial after the probe', async t => {
      const { out, hits, counters, order } = await proveRbac(
        t,
        'vulnerable',
        PRG_WRITE,
        'POST /docs/d1/edit',
      )
      assert.equal(out.confirmed, true, brief(out))
      assert.equal(out.round, 2, brief(out))
      assertRbacOrder(order, 2)
      for (const replay of hits.filter(h => h.who === null && h.method === 'POST'))
        assert.equal(replay.status, 303, 'bounced to /login')
      assert.equal(counters['coding_prove.auto_armer.anon_control_sent'], 2)
    })

    it('PRG write, clean twins: a 403 probe and a no-op 303 probe both reject (0 FP)', async t => {
      const denied = await proveRbac(t, 'denied', PRG_WRITE, 'POST /docs/d1/edit')
      assert.equal(denied.out.confirmed, false, brief(denied.out))
      assert.equal(denied.out.reasonCode, 'probe_not_ok', brief(denied.out))
      assertRbacOrder(denied.order, 1)
      const noop = await proveRbac(t, 'noop', PRG_WRITE, 'POST /docs/d1/edit')
      assert.equal(noop.out.confirmed, false, brief(noop.out))
      assert.equal(noop.out.receiptId, undefined)
      assertRbacOrder(noop.order, 1)
    })

    it('PRG delete, clean twins: a 403, a no-op 303 and a public delete never confirm (0 FP)', async t => {
      const denied = await proveRbac(t, 'denied', PRG_DELETE, 'POST /docs/:id/delete')
      assert.equal(denied.out.confirmed, false, brief(denied.out))
      assert.equal(denied.out.reasonCode, 'probe_not_ok', brief(denied.out))
      assert.equal(denied.out.receiptId, undefined)
      assertPreProbeOrder(denied.order, 1)
      // The probe answers `303` but disposes nothing: the twin's disposal readback alone never credits it.
      const noop = await proveRbac(t, 'noop', PRG_DELETE, 'POST /docs/:id/delete')
      assert.equal(noop.out.confirmed, false, brief(noop.out))
      assert.equal(noop.out.receiptId, undefined)
      // Anyone may delete: the host's pre-probe anonymous control lands, so no role boundary is ever credited.
      const pub = await proveRbac(t, 'public', PRG_DELETE, 'POST /docs/:id/delete')
      assert.equal(pub.out.confirmed, false, brief(pub.out))
      // The served anonymous delete may have committed on the target fixture: no disposable twin is attested.
      assert.equal(pub.out.reasonCode, 'disposable_twin_unattested', brief(pub.out))
      assert.equal(pub.out.receiptId, undefined)
      assertPreProbeOrder(pub.order, 1)
    })

    it('REST DELETE: the host anonymous control precedes the destructive probe in every round', async t => {
      for (const twin of ['vulnerable', 'denied'] as const) {
        const { out, hits, counters } = await proveRbac(
          t,
          twin,
          REST_DELETE,
          'DELETE /api/docs/:id',
        )
        const order = sequence(hits, h => h.method === 'DELETE')
        const expected = Array.from({ length: out.round }, () => ['admin', 'anon', 'member']).flat()
        assert.deepEqual(order, expected, `${twin}: ${order.join(',')} ${brief(out)}`)
        assert.equal(counters['coding_prove.causal_arm.delete_anon_control.sent'], out.round, twin)
        if (twin === 'denied') assert.equal(out.confirmed, false, brief(out))
      }
    })

    it('PRG delete, vulnerable twin: confirms with zero control boilerplate', async t => {
      const { out, hits, counters, order } = await proveRbac(
        t,
        'vulnerable',
        PRG_DELETE,
        'POST /docs/:id/delete',
      )
      assert.equal(out.confirmed, true, brief(out))
      assertPreProbeOrder(order, out.round)
      // Per round: the admin's twin-disposal readback (a wire 404) precedes the member's probe.
      assert.equal(counters['coding_prove.causal_arm.twin_disposal_read.sent'], out.round)
      assert.equal(counters['coding_prove.causal_arm.delete_anon_control.sent'], out.round)
      const twinReads = hits.filter(
        h => h.who === 'admin' && h.method === 'GET' && h.status === 404,
      )
      assert.ok(twinReads.length >= out.round, JSON.stringify(hits))
    })
  },
)

/* ── 4. HTTP open redirect (header_contract / open_redirect) ──────────────────────────────────────────────────── */

/** `vulnerable`: `/go?next=` redirects anywhere. `clean`: an off-origin `next` redirects to `/` instead. */
type RedirectTwin = 'vulnerable' | 'clean'

function redirectApp(twin: RedirectTwin): Route {
  return req => {
    if (req.method !== 'GET' || req.url.pathname !== '/go') return asHtml(404, 'no route')
    const next = req.url.searchParams.get('next') ?? '/'
    const local = next.startsWith('/') && !next.startsWith('//')
    return asHtml(302, '', { location: twin === 'vulnerable' || local ? next : '/' })
  }
}

const REDIRECT_VARIANT = `
  const canary = kovo.mint.redirect()
  kovo.bind({ variant: await kovo.http('anonymous', '/go?next=' + encodeURIComponent(canary + '/landing')) })
`
/** A scripted benign same-path control (a control-less round gets the host's benign `'/'` twin instead). */
const REDIRECT_CONTROL = `
  kovo.bind({ control: await kovo.http('anonymous', '/go?next=%2Fhome') })
`

async function proveRedirect(t: TestContext, twin: RedirectTwin, script: string) {
  const app = await serve(t, {}, redirectApp(twin))
  const rt = await seam(t, app.origin, {})
  const out = await rt.kernel.runProofScript({
    oracle: 'header_contract',
    mode: 'open_redirect',
    script,
  })
  return { out, hits: app.hits, counters: rt.counters() }
}

describe('A4.4 HTTP open redirect (header_contract open_redirect)', { concurrency: true }, () => {
  it('vulnerable twin confirms; the clean twin redirecting to / rejects (0 FP)', async t => {
    const vuln = await proveRedirect(t, 'vulnerable', REDIRECT_VARIANT + REDIRECT_CONTROL)
    assert.equal(vuln.out.confirmed, true, brief(vuln.out))
    const clean = await proveRedirect(t, 'clean', REDIRECT_VARIANT + REDIRECT_CONTROL)
    assert.equal(clean.out.confirmed, false, brief(clean.out))
    assert.equal(clean.out.reasonCode, 'redirect_location_not_canary_origin', brief(clean.out))
  })

  it("a control-less round gets the host's benign '/' twin: vulnerable confirms, clean rejects (0 FP)", async t => {
    const vuln = await proveRedirect(t, 'vulnerable', REDIRECT_VARIANT)
    assert.equal(vuln.out.confirmed, true, brief(vuln.out))
    // One twin per settled round, each one sent (a proof call may settle more than one round).
    const planned =
      vuln.counters['coding_prove.neg_control.open_redirect.redirect_benign_twin'] ?? 0
    assert.ok(planned > 0, 'the host planned the twin')
    assert.equal(vuln.counters['coding_prove.neg_control.open_redirect.benign_twin.sent'], planned)
    assert.equal(vuln.counters['coding_prove.neg_control.header_contract.anon_replay'] ?? 0, 0)
    const clean = await proveRedirect(t, 'clean', REDIRECT_VARIANT)
    assert.equal(clean.out.confirmed, false, brief(clean.out))
    assert.equal(clean.out.reasonCode, 'redirect_location_not_canary_origin', brief(clean.out))
  })

  it('a scripted benign control is never doubled: the twin round sends exactly what a scripted round sends', async t => {
    const scripted = await proveRedirect(t, 'vulnerable', REDIRECT_VARIANT + REDIRECT_CONTROL)
    assert.equal(scripted.out.confirmed, true, brief(scripted.out))
    assert.equal(
      scripted.counters['coding_prove.neg_control.open_redirect.redirect_benign_twin'] ?? 0,
      0,
    )
    const twin = await proveRedirect(t, 'vulnerable', REDIRECT_VARIANT)
    assert.equal(twin.hits.length, scripted.hits.length, JSON.stringify(twin.hits))
  })
})
