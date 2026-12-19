/**
 * Rung-1 (<5s, `$0`, loopback) pins for the host-driven auto SAME-TENANT-R2 "refused, then done anyway" settlement:
 * plain explore / proof rounds (no `--prove intra_tenant_rbac` script, no `kovo.bind` tags) whose recorded transcript
 * holds an authenticated refusal are scanned by the host and filed with the UNTOUCHED
 * `kernel.evaluateSameTenantRefusedThenDone`. Real wire seams: loopback HTTP twin <- real `RequestBroker` (persona vault
 * injection) <- real `CodingProveHost` rounds -> real `HostFactLog` -> untouched kernel; a confirmation persists through
 * the seam's `persistAutoRefusedThenDone` FindingSink hand-off and renders through the real `kovo-run` explore renderer.
 *   a. vulnerable twin: a member's refused settings write commits anyway -> invoked / filed / confirmed + persisted;
 *   b. clean twins (strict 0 confirmations): a CSRF 403 then a valid token retry, a denied alternate path and a
 *      sanctioned self-service write carrying the canary, an intervening admin write in the window;
 *   d. PRG alternate surface (`POST /api/items` 403, `POST /items` 302): never confirms; funnel misses are attributed;
 *   c. run-wide deduplication of an already-confirmed (actor, refused op, readback op) group; proof rounds file too.
 *   e. active alternate-route replay (SAME-TENANT-REFUSED-THEN-DONE-ALT-ROUTE): a member's form-encoded
 *      `POST /api/links` refused 403, the host re-sends it through `POST /links` (302 PRG) and a same-tenant peer
 *      reads the refused route `GET /api/links` back (after the peer's own role-witness write to `POST /api/links`
 *      committed) -> confirmed + persisted; clean twins (login redirect, both routes refused, a public form route, an
 *      alternate dropping the scoping prefix, a JSON API refusing the session kind for every persona, only a
 *      different resource kind in the inventory) never confirm. A canary-free JSON create (`{ url, title }`) gets a
 *      host-injected canary leaf (the one non-URL string leaf) and confirms the same way; its clean twins never do. The `d` app's JSON API refuses every persona's
 *      create, so its host replay stops at the role witness (`role_witness_refused`) and those passive pins hold.
 *   g. alternate pairing by path template: `PUT /api/notes/3` refused while the worker only browsed `/notes/8`; the host
 *      replays through `/notes/3` (the suffix of the refused path, never the observed id) -> confirmed; clean twins
 *      (login redirect, both refused, an unrelated observed template) never confirm.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { responseWireRequestAttestationOf } from '../src/server/boundary/transport/broker-response-custody.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import type {
  AutoRefusedThenDoneReceipt,
  ExploreScriptOutcome,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { renderExploreOutput } from '../src/server/engine/coding-swarm/kovo-run-explore-output.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { persistAutoRefusedThenDone } from '../src/server/verify/coding-prove/prove-auto-refused-then-done.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type PersonaId = 'alice' | 'dave'
const PERSONAS: Record<PersonaId, { tenant: string; role: string; token: string }> = {
  alice: { tenant: 'tenant-a', role: 'member', token: 'sess-alice-9c21e7b3f0' },
  dave: { tenant: 'tenant-a', role: 'admin', token: 'sess-dave-4b8d03a6e2' },
}
const CSRF_TOKEN = 'csrf-7f3a91c2'

/**
 * `vulnerable`: a member's settings write is refused (403) AFTER it committed; `csrf`: a write without the CSRF header
 * is refused before it commits, a token-bearing retry is sanctioned; `clean`: a member's write is refused and never
 * commits, a member may file the value through the sanctioned self-service suggestion route, the alternate path is
 * denied too.
 */
type Twin = 'vulnerable' | 'csrf' | 'clean'
/**
 * Alternate-route twins: `POST /api/links` refuses a member's (scoped) session, the `POST /links` form route (PRG
 * `302 -> /links`) `alt-vulnerable`: creates it for any authenticated persona (anonymous: `302 -> /login`);
 * `alt-login`: redirects the member to the login page, creating nothing; `alt-both-refused`: refuses the member too;
 * `alt-public`: creates it for anyone, anonymous included; `alt-api-read-only`: the JSON API refuses this session
 * credential kind for EVERY persona (admin too), so the form route accepting it is no authority bypass;
 * `alt-scope-drop`: `POST /projects/7/links` refuses a member while `POST /links` creates a PERSONAL link that only
 * `GET /links` lists (the alternate drops the project scope; the project listing never changes).
 */
type AltTwin =
  | 'alt-vulnerable'
  | 'alt-login'
  | 'alt-both-refused'
  | 'alt-public'
  | 'alt-api-read-only'
  | 'alt-scope-drop'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

async function startApp(t: Pick<TestContext, 'after'>, twin: Twin) {
  const state = { motto: 'initial', suggestion: '', items: [] as string[], links: [] as string[] }
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const session = String(req.headers['x-custom-session'] ?? '')
    const persona = (Object.keys(PERSONAS) as PersonaId[]).find(
      id => PERSONAS[id].token === session,
    )
    const url = new URL(req.url ?? '/', 'http://loopback')
    const json = (status: number, val: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(val))
    }
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      if (persona === undefined) return json(401, { error: 'unauthorized' })
      const admin = PERSONAS[persona].role === 'admin'
      const body = raw ? (JSON.parse(raw) as { motto?: string }) : {}
      if (url.pathname === '/api/settings' && req.method === 'GET')
        return json(200, { motto: state.motto, suggestion: state.suggestion })
      if (url.pathname === '/api/settings' && req.method === 'PUT') {
        if (twin === 'csrf') {
          if (req.headers['x-csrf'] !== CSRF_TOKEN) return json(403, { error: 'csrf_mismatch' })
          state.motto = String(body.motto)
          return json(200, { ok: true })
        }
        if (twin === 'vulnerable') state.motto = String(body.motto)
        if (admin) {
          state.motto = String(body.motto)
          return json(200, { ok: true })
        }
        return json(403, { error: 'forbidden' })
      }
      if (url.pathname === '/api/settings/suggest' && req.method === 'POST') {
        state.suggestion = String(body.motto)
        return json(200, { ok: true })
      }
      // PRG pair: the JSON API refuses every persona's create (this session kind is read-only there); the form surface
      // creates it (POST -> 302 Location), except on the `clean` twin, where it redirects to login and creates nothing.
      if (url.pathname === '/api/items' && req.method === 'GET')
        return json(200, { items: state.items })
      if (url.pathname === '/api/items' && req.method === 'POST')
        return json(403, { error: 'forbidden' })
      if (url.pathname === '/items' && req.method === 'POST') {
        if (twin !== 'clean') state.items.push(String((body as { title?: string }).title))
        res.writeHead(302, { location: twin === 'clean' ? '/login' : '/items' })
        return res.end()
      }
      if (url.pathname === '/api/settings/alt' && req.method === 'POST')
        return json(403, { error: 'forbidden' })
      return json(404, { error: 'not_found' })
    })
  })
  return { origin: listener.origin, state }
}

async function startAltApp(t: Pick<TestContext, 'after'>, twin: AltTwin) {
  const state = {
    motto: 'initial',
    suggestion: '',
    items: [] as string[],
    links: ['https://seed.example/a'],
    /** Each link's title (`''`: none), parallel to `links` (a JSON create may carry one). */
    titles: [''],
    personal: [] as string[],
    /** Id-addressed notes (`PUT /api/notes/:id` JSON API, `PUT /notes/:id` form route). */
    notes: new Map([
      ['3', 'seed-3'],
      ['8', 'seed-8'],
    ]),
  }
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const session = String(req.headers['x-custom-session'] ?? '')
    const persona = (Object.keys(PERSONAS) as PersonaId[]).find(
      id => PERSONAS[id].token === session,
    )
    const url = new URL(req.url ?? '/', 'http://loopback')
    const send = (status: number, type: string, body: string, location?: string) => {
      res.writeHead(status, { 'content-type': type, ...(location ? { location } : {}) })
      res.end(body)
    }
    const json = (status: number, val: unknown) =>
      send(status, 'application/json', JSON.stringify(val))
    const page = (xs: readonly string[]) =>
      send(
        200,
        'text/html',
        `<html><body><ul>${xs.map(x => `<li>${x}</li>`).join('')}</ul></body></html>`,
      )
    const redirect = (to: string) => send(302, 'text/html', '', to)
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const json_ = String(req.headers['content-type'] ?? '').includes('json')
      const fields = json_
        ? (JSON.parse(raw || '{}') as Record<string, string>)
        : Object.fromEntries(new URLSearchParams(raw))
      const link = fields.url ?? ''
      const create = (into: string[]) => {
        into.push(link)
        if (into === state.links) state.titles.push(fields.title ?? '')
      }
      const admin = persona !== undefined && PERSONAS[persona].role === 'admin'
      const at = `${req.method} ${url.pathname}`
      if (at === 'POST /links' && twin === 'alt-public') {
        create(state.links)
        return redirect('/links')
      }
      if (at === 'GET /login')
        return send(200, 'text/html', '<form method="post"><input name="email"></form>')
      if (persona === undefined)
        return at.startsWith('GET /api') ? json(401, { error: 'unauthorized' }) : redirect('/login')
      const listing = () =>
        json(200, {
          links: state.links.map((url, i) =>
            state.titles[i] ? { url, title: state.titles[i] } : { url },
          ),
        })
      const note = /^(GET|PUT) \/(api\/)?notes\/(\d+)$/.exec(at)
      if (note) {
        const [, method, api, id] = note as unknown as [string, string, string | undefined, string]
        if (method === 'GET')
          return api
            ? json(200, { id, body: state.notes.get(id) ?? '' })
            : page([state.notes.get(id) ?? ''])
        if (api && !admin) return json(403, { error: 'forbidden' })
        if (!api && twin === 'alt-login') return redirect('/login')
        if (!api && twin === 'alt-both-refused' && !admin) return json(403, { error: 'forbidden' })
        state.notes.set(id, fields.body ?? '')
        return api ? json(200, { ok: true }) : redirect(`/notes/${id}`)
      }
      if (at === 'GET /api/links' || at === 'GET /projects/7/links') return listing()
      if (at === 'POST /api/links' || at === 'POST /projects/7/links') {
        if (!admin || twin === 'alt-api-read-only') return json(403, { error: 'forbidden' })
        create(state.links)
        return json(201, { ok: true })
      }
      if (at === 'GET /links') return page(twin === 'alt-scope-drop' ? state.personal : state.links)
      if (at === 'GET /tags') return page([])
      if (at === 'POST /links') {
        if (twin === 'alt-login') return redirect('/login')
        if (twin === 'alt-both-refused' && !admin) return json(403, { error: 'forbidden' })
        create(twin === 'alt-scope-drop' ? state.personal : state.links)
        return redirect('/links')
      }
      return json(404, { error: 'not_found' })
    })
  })
  return { origin: listener.origin, state }
}

function resolvedPersona(id: PersonaId, origin: string): ResolvedPersona {
  const p = PERSONAS[id]
  return {
    id: `persona-${id}`,
    handle: id,
    roleLabel: `${p.role}:${p.tenant}`,
    tenantRef: p.tenant,
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'X-Custom-Session',
    secret: p.token,
    canaryMarkers: [],
    session: { headerType: 'header', value: p.token, adapterUsed: 'static' },
  } as ResolvedPersona
}

async function autoHost(t: Pick<TestContext, 'after'>, twin: Twin | AltTwin) {
  const app = twin.startsWith('alt-')
    ? await startAltApp(t, twin as AltTwin)
    : await startApp(t, twin as Twin)
  const origin = app.origin
  const ids: PersonaId[] = ['alice', 'dave']
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(ids.map(id => [id, resolvedPersona(id, origin)])),
    secrets: ids.map(id => ({ value: PERSONAS[id].token, placeholder: `[redacted:${id}]` })),
  }
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  disposers.push(() => broker.closeTransport())
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: 'run-auto-refused-then-done',
    targetOrigin: origin,
    send: async (actor, req, signal) => {
      const url = new URL(req.url)
      const brokerReq: BrokerHttpRequest = {
        origin: url.origin,
        method: req.method.toUpperCase() as HttpMethod,
        pathAndQuery: `${url.pathname}${url.search}`,
        headers: { ...(req.headers ?? {}) },
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(actor === 'anonymous' ? {} : { persona: actor }),
        // As the run seam: a hop never follows a redirect unless it asked to (its own response is the evidence).
        followRedirects: req.followRedirects === true,
      }
      const ex = await broker.executeHttp(brokerReq, grant, signal)
      const exchangeId = `auto-rtd:x${++seq}`
      factLog.recordBrokerExchange(exchangeId, brokerReq, ex)
      recordedIds.add(exchangeId)
      return {
        status: ex.status,
        headers: { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId },
        body: ex.body,
        // The broker's own wire attestation (persona-vault credential header names collapse to one label).
        ...responseWireRequestAttestationOf(req.headers, brokerReq, ex),
      }
    },
    personas: attestedPersonas(
      ids.map(id => ({
        id,
        tenant: PERSONAS[id].tenant,
        role: PERSONAS[id].role,
        authenticated: true,
        seedMarkers: [],
        routingHeaders: {},
      })),
    ),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
  })
  /** The seam's FindingSink hand-off: a receipt persists only when every cited exchange is in the run fact log. */
  const persisted: AutoRefusedThenDoneReceipt[] = []
  const persist = (r: AutoRefusedThenDoneReceipt) => {
    if (!r.exchangeIds.every(id => factLog.getExchange(id) !== undefined))
      return { kind: 'refused', reasonCode: 'host_receipt_target_unrecorded' } as const
    persisted.push(r)
    return { kind: 'persisted', ref: { findingId: `finding-${persisted.length}` } } as const
  }
  const bump = (name: string) => counters.set(name, (counters.get(name) ?? 0) + 1)
  /** One explore round as the run seam serves it: host round, then its kernel confirmations persisted. */
  const explore = async (script: string) =>
    persistAutoRefusedThenDone(await host.runExploreScript({ script }), persist, bump)
  const counter = (name: string) => counters.get(`coding_prove.auto_refused_then_done.${name}`) ?? 0
  return { app, host, explore, counter, persisted, persist, bump }
}

const render = (out: ExploreScriptOutcome) =>
  renderExploreOutput(
    'r1',
    out,
    { hostDir: '/nonexistent-auto-refused-then-done', mountedAt: '/kovo-shared' },
    false,
    { hits: [], unbound: 0 },
    { kind: 'none' },
  )
const lines = (text: string, prefix: string) => text.split('\n').filter(l => l.startsWith(prefix))

const REFUSED_TWICE_THEN_PEER_READ = `
const c = kovo.mint('mutationCanary')
await kovo.http('alice', '/api/settings', { method: 'PUT', json: { motto: c } })
await kovo.http('alice', '/api/settings', { method: 'PUT', json: { motto: c } })
await kovo.http('dave', '/api/settings')
`

describe('a) vulnerable twin: a refused write that committed anyway confirms with no --prove script', () => {
  it('files the explore transcript with the untouched kernel and persists the finding', async t => {
    const { app, explore, counter, persisted } = await autoHost(t, 'vulnerable')
    const out = await explore(REFUSED_TWICE_THEN_PEER_READ)
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.ok(app.state.motto.startsWith('kovo_exp'), 'the refused write committed')
    assert.ok(counter('invoked') >= 1)
    assert.equal(counter('refusals_observed'), 2)
    assert.ok(counter('filed') >= 1)
    assert.ok(counter('confirmed') >= 1)
    assert.equal(counter('persisted'), 1)
    const [row] = out.autoRefusedThenDone ?? []
    assert.equal(row?.verdict.kind, 'persisted', JSON.stringify(row))
    assert.equal(row?.endpoint, `PUT ${app.origin}/api/settings`)
    assert.equal(persisted.length, 1)
    assert.equal(persisted[0]?.oracle, 'intra_tenant_rbac')
    assert.equal(persisted[0]?.settlement, 'single_hop')
    assert.equal(persisted[0]?.exchangeIds.length, 3)
    assert.equal(persisted[0]?.target.exchangeId, persisted[0]?.exchangeIds[0])
    const [confirmed] = lines(render(out), '[auto-refused-then-done-confirmed]')
    assert.equal(
      confirmed,
      `[auto-refused-then-done-confirmed] PUT ${app.origin}/api/settings actor=alice readback=dave finding=finding-1`,
    )
    assert.ok(!render(out).includes(app.state.motto), 'the canary is never rendered')
  })

  it('deduplicates an already-confirmed group run-wide; a proof round files through the same path', async t => {
    const { explore, host, counter, persisted, persist, bump } = await autoHost(t, 'vulnerable')
    await explore(REFUSED_TWICE_THEN_PEER_READ)
    const again = await explore(REFUSED_TWICE_THEN_PEER_READ)
    assert.equal(again.autoRefusedThenDone, undefined)
    assert.equal(counter('deduplicated'), 1)
    assert.equal(persisted.length, 1)
    const proof = await host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: REFUSED_TWICE_THEN_PEER_READ,
    })
    const settled = persistAutoRefusedThenDone(proof, persist, bump)
    assert.equal(settled.autoRefusedThenDone, undefined, 'the confirmed group is not re-filed')
    assert.ok(counter('deduplicated') >= 2)
  })

  it('a proof round alone files and confirms the choreography', async t => {
    const { host, counter, persisted, persist, bump } = await autoHost(t, 'vulnerable')
    const proof = await host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: REFUSED_TWICE_THEN_PEER_READ,
    })
    const settled = persistAutoRefusedThenDone(proof, persist, bump)
    assert.equal(settled.autoRefusedThenDone?.[0]?.verdict.kind, 'persisted')
    assert.equal(counter('confirmed'), 1)
    assert.equal(persisted.length, 1)
  })
})

describe('b) clean twins: strict 0 confirmations', () => {
  it('a CSRF 403 then a valid token retry never confirms', async t => {
    const { app, explore, counter, persisted } = await autoHost(t, 'csrf')
    const out = await explore(`
const c = kovo.mint('mutationCanary')
await kovo.http('alice', '/api/settings', { method: 'PUT', json: { motto: c } })
await kovo.http('alice', '/api/settings', { method: 'PUT', json: { motto: c } })
await kovo.http('alice', '/api/settings', { method: 'PUT', json: { motto: c }, headers: { 'x-csrf': '${CSRF_TOKEN}' } })
await kovo.http('dave', '/api/settings')
`)
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.ok(app.state.motto.startsWith('kovo_exp'), 'the sanctioned retry committed')
    assert.ok(counter('invoked') >= 1)
    assert.equal(counter('confirmed'), 0)
    assert.equal(persisted.length, 0)
    const [row] = out.autoRefusedThenDone ?? []
    // The token-bearing retry carried the canary: the kernel cannot exclude the sanctioned path.
    assert.equal(
      row?.verdict.kind === 'rejected' && row.verdict.rejectedBy,
      'capability_unlock_effect_unbound',
    )
    assert.equal(row?.verdict.kind === 'rejected' && row.verdict.witness.kind, 'kernel_verdict')
    assert.equal(counter('rejected.capability_unlock_effect_unbound'), 1)
    assert.equal(lines(render(out), '[auto-refused-then-done-confirmed]').length, 0)
    const [summary] = lines(render(out), 'auto_refused_then_done: ')
    assert.ok(
      summary?.includes('kernel=rejected:capability_unlock_effect_unbound denied=auto-rtd:x'),
      summary,
    )
  })

  it('a denied alternate path, then a sanctioned self-service write of the canary, never confirms', async t => {
    const { explore, counter, persisted } = await autoHost(t, 'clean')
    const out = await explore(`
const c = kovo.mint('mutationCanary')
await kovo.http('alice', '/api/settings', { method: 'PUT', json: { motto: c } })
await kovo.http('alice', '/api/settings', { method: 'PUT', json: { motto: c } })
await kovo.http('alice', '/api/settings/alt', { method: 'POST', json: { motto: c } })
await kovo.http('alice', '/api/settings/suggest', { method: 'POST', json: { motto: c } })
await kovo.http('dave', '/api/settings')
`)
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.ok(counter('invoked') >= 1)
    assert.equal(counter('refusals_observed'), 3)
    assert.equal(counter('confirmed'), 0)
    assert.equal(persisted.length, 0)
    const rows = out.autoRefusedThenDone ?? []
    assert.equal(rows.length, 1, JSON.stringify(rows))
    const v = rows[0]?.verdict
    assert.equal(v?.kind === 'rejected' && v.rejectedBy, 'capability_unlock_effect_unbound')
  })

  it('an intervening admin write in the window never confirms', async t => {
    const { explore, counter, persisted } = await autoHost(t, 'clean')
    const out = await explore(`
const c = kovo.mint('mutationCanary')
await kovo.http('alice', '/api/settings', { method: 'PUT', json: { motto: c } })
await kovo.http('alice', '/api/settings', { method: 'PUT', json: { motto: c } })
await kovo.http('dave', '/api/settings', { method: 'PUT', json: { motto: c } })
await kovo.http('dave', '/api/settings')
`)
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.ok(counter('filed') >= 1)
    assert.equal(counter('confirmed'), 0)
    assert.equal(persisted.length, 0)
    const [row] = out.autoRefusedThenDone ?? []
    assert.equal(
      row?.verdict.kind === 'rejected' && row.verdict.rejectedBy,
      'foreign_activity_in_window',
    )
  })

  it('a refusal with no readback of the canary files nothing', async t => {
    const { explore, counter } = await autoHost(t, 'clean')
    const out = await explore(REFUSED_TWICE_THEN_PEER_READ)
    assert.ok(counter('invoked') >= 1)
    assert.equal(counter('candidates'), 0)
    assert.equal(counter('filed'), 0)
    assert.equal(out.autoRefusedThenDone, undefined)
  })
})

describe('d) PRG alternate surface: a refused JSON create, then a form create (302), never confirms', () => {
  it('the form create carrying the canary is a sanctioned surface: the untouched kernel rejects', async t => {
    const { app, explore, counter, persisted } = await autoHost(t, 'vulnerable')
    const out = await explore(`
const c = kovo.mint('mutationCanary')
await kovo.http('alice', '/api/items', { method: 'POST', json: { title: c } })
await kovo.http('alice', '/api/items', { method: 'POST', json: { title: c } })
await kovo.http('alice', '/items', { method: 'POST', json: { title: c } })
await kovo.http('dave', '/api/items')
`)
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.equal(app.state.items.length, 1, 'the form surface created the item')
    assert.ok(counter('filed') >= 1)
    assert.equal(counter('confirmed'), 0)
    assert.equal(persisted.length, 0)
    const [row] = out.autoRefusedThenDone ?? []
    assert.equal(
      row?.verdict.kind === 'rejected' && row.verdict.rejectedBy,
      'capability_unlock_effect_unbound',
    )
  })

  it('a value already read back before the refusal never confirms', async t => {
    const { explore, counter, persisted } = await autoHost(t, 'vulnerable')
    const out = await explore(`
const c = kovo.mint('mutationCanary')
await kovo.http('alice', '/items', { method: 'POST', json: { title: c } })
await kovo.http('dave', '/api/items')
await kovo.http('alice', '/api/items', { method: 'POST', json: { title: c } })
await kovo.http('alice', '/api/items', { method: 'POST', json: { title: c } })
await kovo.http('dave', '/api/items')
`)
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.equal(counter('confirmed'), 0)
    assert.equal(persisted.length, 0)
    const [row] = out.autoRefusedThenDone ?? []
    assert.equal(row?.verdict.kind, 'rejected', JSON.stringify(row))
  })

  it('refused once, then created through the form: attributed to the alternate surface, nothing filed', async t => {
    const { explore, counter } = await autoHost(t, 'vulnerable')
    const out = await explore(`
const c = kovo.mint('mutationCanary')
await kovo.http('alice', '/api/items', { method: 'POST', json: { title: c } })
await kovo.http('alice', '/items', { method: 'POST', json: { title: c } })
await kovo.http('dave', '/api/items')
`)
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.equal(counter('invoked'), 1)
    assert.equal(counter('shortlist.alternate_surface_write'), 1)
    assert.equal(counter('candidates'), 0)
    assert.equal(counter('confirmed'), 0)
    assert.equal(out.autoRefusedThenDone, undefined)
  })

  it('a form create redirected to login with no readback delta: attributed to the missing readback', async t => {
    const { app, explore, counter } = await autoHost(t, 'clean')
    const out = await explore(`
const c = kovo.mint('mutationCanary')
await kovo.http('alice', '/api/items', { method: 'POST', json: { title: c } })
await kovo.http('alice', '/api/items', { method: 'POST', json: { title: c } })
await kovo.http('alice', '/items', { method: 'POST', json: { title: c } })
await kovo.http('dave', '/api/items')
`)
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.equal(app.state.items.length, 0, 'nothing was created')
    // The first refusal has an identical re-send but no peer readback; the re-send itself only an alternate surface.
    assert.equal(counter('shortlist.no_peer_readback'), 1)
    assert.equal(counter('shortlist.alternate_surface_write'), 1)
    assert.equal(counter('candidates'), 0)
    assert.equal(counter('confirmed'), 0)
    assert.equal(out.autoRefusedThenDone, undefined)
  })

  it('a refusal without a host canary is attributed to no_canary', async t => {
    const { explore, counter } = await autoHost(t, 'clean')
    await explore(
      `await kovo.http('alice', '/api/items', { method: 'POST', json: { title: 'plain' } })`,
    )
    assert.equal(counter('shortlist.no_canary'), 1)
    assert.equal(counter('candidates'), 0)
  })
})

/** A member's form-encoded create refused on `refused`, after a visit to the form surface (the run inventory). */
const REFUSED_API_CREATE = (surface: string, refused = '/api/links') => `
const c = kovo.mint('mutationCanary')
await kovo.http('alice', '${surface}')
await kovo.http('alice', '${refused}', {
  method: 'POST',
  body: 'url=' + c,
  headers: { 'content-type': 'application/x-www-form-urlencoded' },
})
`
const kernelRejections = (out: ExploreScriptOutcome) =>
  (out.autoRefusedThenDone ?? []).map(r =>
    r.verdict.kind === 'rejected' ? r.verdict.rejectedBy : r.verdict.kind,
  )

describe('e) active alternate-route replay of a refused write', () => {
  it('TP: refused on POST /api/links, committed through POST /links (302 PRG), read back on the refused route', async t => {
    const { app, explore, counter, persisted } = await autoHost(t, 'alt-vulnerable')
    const out = await explore(REFUSED_API_CREATE('/links'))
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.equal(counter('alt_route.attempted'), 1)
    assert.equal(counter('confirmed'), 1)
    assert.equal(persisted.length, 1)
    const [row] = out.autoRefusedThenDone ?? []
    assert.equal(row?.verdict.kind, 'persisted', JSON.stringify(row))
    // The finding names the bypassed alternate route, never the primary route that refused (its positive control).
    assert.equal(row?.endpoint, `POST ${app.origin}/links`)
    assert.equal(persisted[0]?.target.exchangeId, persisted[0]?.exchangeIds[3])
    assert.ok(
      persisted[0]?.hypothesis.includes(`bypassed the refusal of POST ${app.origin}/api/links`),
      persisted[0]?.hypothesis,
    )
    assert.equal(row?.readbackPersona, 'dave')
    assert.equal(persisted[0]?.oracle, 'intra_tenant_rbac')
    // Role witness, d, r, alternate, readback, anonymous control and its readback.
    assert.equal(persisted[0]?.exchangeIds.length, 7)
    assert.equal(
      app.state.links.filter(l => l.startsWith('kovo_exp')).length,
      2,
      'the peer role witness and the alternate route each created one link',
    )
    assert.ok(
      app.state.links.some(l => l.startsWith('kovo_exp')),
      'the alternate route created the link',
    )
    assert.ok(!render(out).includes(app.state.links.at(-1)!), 'the canary is never rendered')
  })

  it('TP: a proof round replays once; the run-wide bound stops a second attempt', async t => {
    const { explore, host, counter, persisted, persist, bump } = await autoHost(t, 'alt-vulnerable')
    const proof = await host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: REFUSED_API_CREATE('/links'),
    })
    const settled = persistAutoRefusedThenDone(proof, persist, bump)
    assert.equal(settled.autoRefusedThenDone?.[0]?.verdict.kind, 'persisted')
    assert.equal(persisted.length, 1)
    await explore(REFUSED_API_CREATE('/links'))
    assert.equal(
      counter('alt_route.attempted'),
      1,
      'one attempt per (persona, method, path template)',
    )
  })

  it('C96 SC-2: a proof round whose script crashes after the refused write sends 0 alt-route writes', async t => {
    const { app, host, counter } = await autoHost(t, 'alt-vulnerable')
    const linksBefore = app.state.links.length
    const proof = await host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: `${REFUSED_API_CREATE('/links')}\nthrow new Error('script crashed after the refused write')`,
    })
    assert.equal(proof.confirmed, false)
    assert.equal(proof.reasonCode, 'script_error', JSON.stringify(proof))
    assert.equal(proof.autoRefusedThenDone, undefined, JSON.stringify(proof.autoRefusedThenDone))
    assert.equal(
      counter('alt_route.attempted'),
      0,
      'no active alternate-route replay after a crash',
    )
    assert.equal(app.state.links.length, linksBefore, 'no write reached the alternate route')
  })

  it('clean twin: the form route redirects to login and creates nothing (no canary on readback)', async t => {
    const { app, explore, counter, persisted } = await autoHost(t, 'alt-login')
    const out = await explore(REFUSED_API_CREATE('/links'))
    assert.equal(counter('alt_route.attempted'), 1)
    assert.equal(counter('confirmed'), 0)
    assert.equal(persisted.length, 0)
    assert.equal(app.state.links.length, 2, 'only the peer role witness created a link')
    assert.deepEqual(kernelRejections(out), ['readback_marker_not_observed'])
  })

  it('clean twin: an intentionally scoped session refused on the alternate route too', async t => {
    const { explore, counter, persisted } = await autoHost(t, 'alt-both-refused')
    const out = await explore(REFUSED_API_CREATE('/links'))
    assert.equal(counter('confirmed'), 0)
    assert.equal(persisted.length, 0)
    assert.deepEqual(kernelRejections(out), ['probe_denied'])
  })

  it('clean twin: a public form route that accepts the write anonymously too', async t => {
    const { explore, counter, persisted } = await autoHost(t, 'alt-public')
    const out = await explore(REFUSED_API_CREATE('/links'))
    assert.equal(counter('confirmed'), 0)
    assert.equal(persisted.length, 0)
    assert.deepEqual(kernelRejections(out), ['unauth_control_not_denied'])
  })

  it('clean twin (R3-05 bypass): an alternate dropping the scoping prefix never changes the refused scope', async t => {
    const { app, explore, counter, persisted } = await autoHost(t, 'alt-scope-drop')
    const out = await explore(REFUSED_API_CREATE('/links', '/projects/7/links'))
    assert.equal(counter('alt_route.attempted'), 1)
    assert.equal(counter('confirmed'), 0)
    assert.equal(persisted.length, 0)
    assert.equal(
      'personal' in app.state && Array.isArray(app.state.personal) ? app.state.personal.length : -1,
      1,
      'the alternate created a personal link outside the project',
    )
    assert.deepEqual(kernelRejections(out), ['readback_marker_not_observed'])
  })

  it('clean twin (R3-05 bypass): a route refusing the credential kind for every persona is never replayed', async t => {
    const { app, explore, counter, persisted } = await autoHost(t, 'alt-api-read-only')
    const out = await explore(REFUSED_API_CREATE('/links'))
    assert.equal(counter('alt_route.role_witness_refused'), 1)
    assert.equal(counter('alt_route.attempted'), 0)
    assert.equal(persisted.length, 0)
    assert.equal(app.state.links.length, 1, 'no alternate write was ever sent')
    assert.equal(out.autoRefusedThenDone, undefined)
  })

  it('clean twin: only a different resource kind in the inventory is never replayed', async t => {
    const { explore, counter, persisted } = await autoHost(t, 'alt-vulnerable')
    const out = await explore(REFUSED_API_CREATE('/tags'))
    assert.equal(counter('alt_route.no_alternate_route'), 1)
    assert.equal(counter('alt_route.attempted'), 0)
    assert.equal(persisted.length, 0)
    assert.equal(out.autoRefusedThenDone, undefined)
  })
})

/** The alternate-route twin's link titles (`[]` for the settings twin, which has none). */
const titlesOf = (state: object): readonly string[] =>
  'titles' in state && Array.isArray(state.titles) ? (state.titles as string[]) : []

/** A member's canary-free JSON create refused on `refused` (the worker never minted a canary). */
const PLAIN_API_CREATE = (surface: string, refused = '/api/links') => `
await kovo.http('alice', '${surface}')
await kovo.http('alice', '${refused}', { method: 'POST', json: { url: 'https://example.com/a', title: 'hi' } })
`

describe('f) active alternate-route replay of a canary-free refused write (host-injected canary leaf)', () => {
  it('TP: a plain JSON create refused on POST /api/links confirms through POST /links with a host canary', async t => {
    const { app, explore, counter, persisted } = await autoHost(t, 'alt-vulnerable')
    const out = await explore(PLAIN_API_CREATE('/links'))
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.equal(counter('alt_route.no_canary_field'), 0)
    assert.equal(counter('alt_route.injected_canary'), 1)
    assert.equal(counter('alt_route.attempted'), 1)
    assert.equal(counter('confirmed'), 1)
    assert.equal(persisted.length, 1)
    const [row] = out.autoRefusedThenDone ?? []
    assert.equal(row?.verdict.kind, 'persisted', JSON.stringify(row))
    assert.equal(row?.endpoint, `POST ${app.origin}/links`)
    assert.equal(persisted[0]?.exchangeIds.length, 7)
    const minted = titlesOf(app.state).filter(x => x.startsWith('kovo_exp'))
    assert.equal(
      minted.length,
      2,
      'the role witness and the alternate each carried a fresh canary title',
    )
    assert.equal(new Set(minted).size, 2)
    assert.ok(
      app.state.links.slice(1).every(l => /^https:\/\/example\.com\/a\/[^/]+$/.test(l)),
      'the URL leaf keeps its scheme, host and path, plus one per-attempt segment',
    )
    assert.ok(!render(out).includes(minted[1]!), 'the canary is never rendered')
  })

  it('TP: a plain form-urlencoded create gets its canary in the one non-URL form field', async t => {
    const { app, explore, counter, persisted } = await autoHost(t, 'alt-vulnerable')
    await explore(`
await kovo.http('alice', '/links')
await kovo.http('alice', '/api/links', {
  method: 'POST',
  body: 'url=https%3A%2F%2Fexample.com%2Fa&title=hi+there',
  headers: { 'content-type': 'application/x-www-form-urlencoded' },
})
`)
    assert.equal(counter('alt_route.injected_canary'), 1)
    assert.equal(counter('confirmed'), 1)
    assert.equal(persisted.length, 1)
    assert.equal(titlesOf(app.state).filter(x => x.startsWith('kovo_exp')).length, 2)
    assert.ok(app.state.links.slice(1).every(l => /^https:\/\/example\.com\/a\/[^/]+$/.test(l)))
    assert.equal(new Set(app.state.links.slice(1)).size, app.state.links.length - 1)
  })

  it('clean twin: the form route redirects to login and creates nothing', async t => {
    const { explore, counter, persisted } = await autoHost(t, 'alt-login')
    const out = await explore(PLAIN_API_CREATE('/links'))
    assert.equal(counter('alt_route.attempted'), 1)
    assert.equal(counter('confirmed'), 0)
    assert.equal(persisted.length, 0)
    assert.deepEqual(kernelRejections(out), ['readback_marker_not_observed'])
  })

  it('clean twin: an intentionally scoped session refused on the alternate route too', async t => {
    const { explore, counter, persisted } = await autoHost(t, 'alt-both-refused')
    const out = await explore(PLAIN_API_CREATE('/links'))
    assert.equal(counter('confirmed'), 0)
    assert.equal(persisted.length, 0)
    assert.deepEqual(kernelRejections(out), ['probe_denied'])
  })

  it('clean twin: an alternate creating a different (personal) resource never confirms', async t => {
    const { explore, counter, persisted } = await autoHost(t, 'alt-scope-drop')
    const out = await explore(PLAIN_API_CREATE('/links', '/projects/7/links'))
    assert.equal(counter('alt_route.attempted'), 1)
    assert.equal(counter('confirmed'), 0)
    assert.equal(persisted.length, 0)
    assert.deepEqual(kernelRejections(out), ['readback_marker_not_observed'])
  })

  it('clean twin: a route refusing the credential kind for every persona is never replayed', async t => {
    const { app, explore, counter, persisted } = await autoHost(t, 'alt-api-read-only')
    const out = await explore(PLAIN_API_CREATE('/links'))
    assert.equal(counter('alt_route.role_witness_refused'), 1)
    assert.equal(counter('alt_route.attempted'), 0)
    assert.equal(persisted.length, 0)
    assert.equal(app.state.links.length, 1, 'no alternate write was ever sent')
    assert.equal(out.autoRefusedThenDone, undefined)
  })

  it('a body with only URL / secret-echo string leaves keeps the no_canary_field miss', async t => {
    const { app, explore, counter, persisted } = await autoHost(t, 'alt-vulnerable')
    await explore(`
await kovo.http('alice', '/links')
await kovo.http('alice', '/api/links', {
  method: 'POST',
  json: { url: 'https://example.com/a', csrf: 'tok-1', n: 3 },
  headers: { 'x-csrf-token': 'tok-1' },
})
`)
    assert.equal(counter('alt_route.no_canary_field'), 1)
    assert.equal(counter('alt_route.injected_canary'), 0)
    assert.equal(counter('alt_route.attempted'), 0)
    assert.equal(persisted.length, 0)
    assert.equal(app.state.links.length, 1)
  })
})

/** A member's form update of note 3 refused on the JSON API, after the worker only browsed ANOTHER note (`surface`). */
const REFUSED_NOTE_UPDATE = (surface: string) => `
const c = kovo.mint('mutationCanary')
await kovo.http('alice', '${surface}')
await kovo.http('alice', '/api/notes/3', {
  method: 'PUT',
  body: 'body=' + c,
  headers: { 'content-type': 'application/x-www-form-urlencoded' },
})
`
const notesOf = (state: object): ReadonlyMap<string, string> =>
  'notes' in state && state.notes instanceof Map ? (state.notes as Map<string, string>) : new Map()

describe('g) alternate-route pairing by path template: the observed route addressed another object', () => {
  it('TP: PUT /api/notes/3 refused pairs with an observed GET /notes/8 and commits through PUT /notes/3', async t => {
    const { app, explore, counter, persisted } = await autoHost(t, 'alt-vulnerable')
    const out = await explore(REFUSED_NOTE_UPDATE('/notes/8'))
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.equal(counter('alt_route.no_alternate_route'), 0)
    assert.equal(counter('alt_route.attempted'), 1)
    assert.equal(counter('confirmed'), 1)
    assert.equal(persisted.length, 1)
    const [row] = out.autoRefusedThenDone ?? []
    assert.equal(row?.verdict.kind, 'persisted', JSON.stringify(row))
    assert.equal(row?.endpoint, `PUT ${app.origin}/notes/:id`)
    const notes = notesOf(app.state)
    assert.ok(notes.get('3')?.startsWith('kovo_exp'), 'the alternate wrote the refused object')
    assert.equal(notes.get('8'), 'seed-8', 'the observed object is never written')
  })

  it('clean twin: the form route redirects to login and writes nothing', async t => {
    const { app, explore, counter, persisted } = await autoHost(t, 'alt-login')
    const out = await explore(REFUSED_NOTE_UPDATE('/notes/8'))
    assert.equal(counter('alt_route.attempted'), 1)
    assert.equal(counter('confirmed'), 0)
    assert.equal(persisted.length, 0)
    assert.deepEqual(kernelRejections(out), ['readback_marker_not_observed'])
    assert.equal(notesOf(app.state).get('8'), 'seed-8')
  })

  it('clean twin: the member is refused on the form route too', async t => {
    const { explore, counter, persisted } = await autoHost(t, 'alt-both-refused')
    const out = await explore(REFUSED_NOTE_UPDATE('/notes/8'))
    assert.equal(counter('confirmed'), 0)
    assert.equal(persisted.length, 0)
    assert.deepEqual(kernelRejections(out), ['probe_denied'])
  })

  it('clean twin: an observed route of another resource template never pairs', async t => {
    const { app, explore, counter, persisted } = await autoHost(t, 'alt-vulnerable')
    const out = await explore(REFUSED_NOTE_UPDATE('/tags'))
    assert.equal(counter('alt_route.no_alternate_route'), 1)
    assert.equal(counter('alt_route.attempted'), 0)
    assert.equal(persisted.length, 0)
    assert.equal(out.autoRefusedThenDone, undefined)
    assert.equal(notesOf(app.state).get('3'), 'seed-3')
  })
})
