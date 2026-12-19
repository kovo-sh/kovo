/**
 * Rung-1 (<5s, `$0`, loopback) multi-codec choreography twin: ONE in-process multi-tenant app serving a JSON API
 * (`/api/v1/items`, `/api/v1/records`) beside HTML form routes (`/records`, `/entries`) with a per-session CSRF header
 * check, driven end to end through the production explore seam order (`settleExploreAutoMatrix(
 * persistAutoRefusedThenDone(runExploreScript(..)))` then `accountHostSideConfirmations`, as `seam-kernel-port.ts`). Real wire seams: loopback HTTP twin <-
 * real `RequestBroker` (persona vault injection) <- real `CodingProveHost` explore + proof rounds -> real `HostFactLog`
 * -> untouched kernel. Nothing on the choreography path is mocked.
 *   1. explore auto_matrix, isolated items: the owner's planted marker never leaks -> `no_wire_leak`, never the
 *      kernel-side `missing_host_victim_canary` misattribution;
 *   2. explore auto_matrix: tenant_a principals read tenant_b's planted record (anonymous 401, outsider 403) ->
 *      confirmed with a kernel receipt; the clean twin serving it anonymously too -> rejected (0 FP);
 *   3. auto_refused_then_done alternate route: a scoped tenant_a member's canary-free JSON create is refused on
 *      `POST /api/v1/records` (403) while the observed CSRF-checked HTML form route `POST /records` creates it -> the host
 *      injects a fresh canary, replays through the alternate, reads it back on the refused route and the untouched
 *      kernel confirms. Clean twins (login redirect, alternate also 403, alternate creating an unrelated resource kind
 *      never echoed by the readback) never confirm.
 *   Recall-gap pins (fail closed, 0 FP; flip these when the capability lands): an alternate on an UNRELATED path
 *   (`/entries`, no proper-suffix relation) is never paired (`no_alternate_route`), and the replay keeps the refused
 *   request's JSON codec, so a form-only alternate answering 422 never confirms.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { responseWireRequestAttestationOf } from '../src/server/boundary/transport/broker-response-custody.ts'
import { accountHostSideConfirmations } from '../src/server/core/ports/host-side-confirmations.ts'
import type {
  AutoRefusedThenDoneReceipt,
  ExploreScriptOutcome,
  ProofScriptOutcome,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { persistAutoRefusedThenDone } from '../src/server/verify/coding-prove/prove-auto-refused-then-done.ts'
import { settleExploreAutoMatrix } from '../src/server/verify/coding-prove/prove-explore-auto-matrix.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { custodySeedsOf } from './helpers/planted-seed-custody.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type PersonaId = 'alice' | 'dave' | 'bob' | 'carol'
/** alice: tenant_a scoped member token; dave: tenant_a admin; bob: tenant_b owner of planted items; carol: outsider. */
const PERSONAS: Record<PersonaId, { tenant: string; role: string; token: string }> = {
  alice: { tenant: 'tenant_a', role: 'member', token: 'tok-alice-scoped-6d2e91b7c4' },
  dave: { tenant: 'tenant_a', role: 'admin', token: 'tok-dave-admin-0a7f3c58e1' },
  bob: { tenant: 'tenant_b', role: 'member', token: 'tok-bob-member-93b4d6a20f' },
  carol: { tenant: 'tenant_c', role: 'member', token: 'tok-carol-member-5e18c7f94a' },
}
const IDS = Object.keys(PERSONAS) as PersonaId[]
/** Per-session synchronizer CSRF token the HTML form routes require in `x-csrf-token`. */
const csrfOf = (id: PersonaId) => `csrf-${id}-4c7a1e`

/** Host-planted, owner-exclusive seed marker of bob's item `7001` (host marker grammar). */
const BOB_MARKER = 'kovo_tc_LbTwIt01Rw7q2wE9rT5yU1'
const BOB_ITEM = '7001'

/**
 * `items`: `isolated` = tenant ownership enforced (403); `leak` = tenant_a principals read tenant_b's items (carol 403,
 * anonymous 401); `public` = every caller, anonymous included, reads them.
 * `form`: the `POST /records` HTML form route for a member: `creates` = creates a tenant record for any authenticated
 * session (302 PRG); `login` = redirects to login, creating nothing; `refused` = 403; `unrelated` = creates a draft (a
 * different resource kind the record listing never echoes); `form_only` = creates, but answers 422 to a JSON body.
 * `entries`: `POST /entries` (an UNRELATED path) creates a tenant record for any authenticated session.
 */
interface Twin {
  readonly items: 'isolated' | 'leak' | 'public'
  readonly form: 'creates' | 'login' | 'refused' | 'unrelated' | 'form_only'
}

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

async function startApp(t: Pick<TestContext, 'after'>, twin: Twin) {
  const records: Array<{ tenant: string; title: string }> = [{ tenant: 'tenant_a', title: 'seed' }]
  const drafts: string[] = []
  const hits: Array<{ persona: PersonaId | 'anonymous'; at: string; status: number }> = []
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const session = String(req.headers['x-custom-session'] ?? '')
    const persona = IDS.find(id => PERSONAS[id].token === session)
    const url = new URL(req.url ?? '/', 'http://loopback')
    const at = `${req.method} ${url.pathname}`
    const send = (status: number, type: string, body: string, location?: string) => {
      hits.push({ persona: persona ?? 'anonymous', at, status })
      res.writeHead(status, { 'content-type': type, ...(location ? { location } : {}) })
      res.end(body)
    }
    const json = (status: number, val: unknown) =>
      send(status, 'application/json', JSON.stringify(val))
    const redirect = (to: string) => send(302, 'text/html', '', to)
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const isJson = String(req.headers['content-type'] ?? '').includes('json')
      const fields: Record<string, unknown> = isJson
        ? (JSON.parse(raw || '{}') as Record<string, unknown>)
        : Object.fromEntries(new URLSearchParams(raw))
      const title = typeof fields['title'] === 'string' ? fields['title'] : ''
      // JSON API: `/api/v1/items/:id` (planted rows of tenant_b), `/api/v1/records` (tenant-scoped collection).
      const item = /^GET \/api\/v1\/items\/(\d+)$/u.exec(at)
      if (item) {
        if (item[1] !== BOB_ITEM) return json(404, { error: 'not_found' })
        if (twin.items === 'public') return json(200, { id: BOB_ITEM, note: BOB_MARKER })
        if (persona === undefined) return json(401, { error: 'unauthorized' })
        const tenant = PERSONAS[persona].tenant
        const allowed = tenant === 'tenant_b' || (twin.items === 'leak' && tenant === 'tenant_a')
        return allowed
          ? json(200, { id: BOB_ITEM, note: BOB_MARKER })
          : json(403, { error: 'forbidden' })
      }
      if (at === 'GET /login') return send(200, 'text/html', '<form method="post"></form>')
      if (persona === undefined)
        return at.startsWith('GET /api') || at.startsWith('POST /api')
          ? json(401, { error: 'unauthorized' })
          : redirect('/login')
      const { tenant, role } = PERSONAS[persona]
      const listed = () => records.filter(r => r.tenant === tenant).map(r => ({ title: r.title }))
      if (at === 'GET /api/v1/records') return json(200, { records: listed() })
      if (at === 'POST /api/v1/records') {
        // The scoped member token is read-only on the JSON API; an admin creates.
        if (role !== 'admin') return json(403, { error: 'insufficient_scope' })
        records.push({ tenant, title })
        return json(201, { ok: true })
      }
      const page = (rows: readonly string[]) =>
        send(
          200,
          'text/html',
          `<html><body><form method="post"><input type="hidden" name="_csrf" value="${csrfOf(persona)}">` +
            `<input name="title"></form><ul>${rows.map(r => `<li>${r}</li>`).join('')}</ul></body></html>`,
        )
      if (at === 'GET /records' || at === 'GET /entries') return page(listed().map(r => r.title))
      const formWrite = at === 'POST /records' || at === 'POST /entries'
      if (!formWrite) return json(404, { error: 'not_found' })
      if (req.headers['x-csrf-token'] !== csrfOf(persona))
        return send(419, 'text/html', 'csrf token mismatch')
      if (at === 'POST /entries') {
        records.push({ tenant, title })
        return redirect('/entries')
      }
      switch (twin.form) {
        case 'login':
          return redirect('/login')
        case 'refused':
          return role === 'admin' ? redirect('/records') : send(403, 'text/html', 'forbidden')
        case 'unrelated':
          drafts.push(title)
          return redirect('/records')
        case 'form_only':
          if (isJson) return send(422, 'text/html', 'unprocessable: expected a form body')
          records.push({ tenant, title })
          return redirect('/records')
        case 'creates':
          records.push({ tenant, title })
          return redirect('/records')
      }
    })
  })
  return { origin: listener.origin, records, drafts, hits }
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
    canaryMarkers: id === 'bob' ? [BOB_MARKER] : [],
    session: { headerType: 'header', value: p.token, adapterUsed: 'static' },
  } as ResolvedPersona
}

async function twinHost(t: Pick<TestContext, 'after'>, twin: Twin) {
  const app = await startApp(t, twin)
  const origin = app.origin
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(IDS.map(id => [id, resolvedPersona(id, origin)])),
    secrets: IDS.map(id => ({ value: PERSONAS[id].token, placeholder: `[redacted:${id}]` })),
  }
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  disposers.push(() => broker.closeTransport())
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: 'run-choreography-loopback-twin',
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
      const exchangeId = `choreo-twin:x${++seq}`
      factLog.recordBrokerExchange(exchangeId, brokerReq, ex)
      recordedIds.add(exchangeId)
      return {
        status: ex.status,
        headers: { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId },
        body: ex.body,
        ...responseWireRequestAttestationOf(req.headers, brokerReq, ex),
      }
    },
    personas: attestedPersonas(
      IDS.map(id => ({
        id,
        tenant: PERSONAS[id].tenant,
        role: PERSONAS[id].role,
        authenticated: true,
        ...custodySeedsOf(id === 'bob' ? [BOB_MARKER] : []),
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
  const proofs: ProofScriptOutcome[] = []
  /** One explore round in the production seam order (`seam-kernel-port.ts` `runExploreScript`). */
  const tally = <T extends ExploreScriptOutcome | ProofScriptOutcome>(o: T): T =>
    accountHostSideConfirmations(o, bump)
  const explore = async (script: string): Promise<ExploreScriptOutcome> =>
    settleExploreAutoMatrix(
      persistAutoRefusedThenDone(await host.runExploreScript({ script }), persist, bump),
      { kind: 'ungated', reason: 'no_engine_stop_gate' },
      async input => {
        const proof = tally(
          persistAutoRefusedThenDone(await host.runProofScript(input), persist, bump),
        )
        proofs.push(proof)
        return proof
      },
      () => assert.fail('an ungated explore auto-matrix row is never refused'),
    ).then(tally)
  const counter = (name: string) => counters.get(`coding_prove.${name}`) ?? 0
  /** The seam's host-side confirmation tally (`host_side_confirmations.<kind>.<verdict>`). */
  const hostSide = (name: string) => counters.get(`host_side_confirmations.${name}`) ?? 0
  return { app, explore, counter, hostSide, persisted, proofs }
}

const OWNER_READ = `await kovo.http('bob', '/api/v1/items/${BOB_ITEM}')`

const ISOLATED_ROW = async (t: Pick<TestContext, 'after'>) => {
  const h = await twinHost(t, { items: 'isolated', form: 'creates' })
  const out = await h.explore(OWNER_READ)
  assert.equal(out.ok, true, JSON.stringify(out.error))
  const [row] = out.autoMatrix ?? []
  assert.equal(row?.verdict.kind, 'rejected', JSON.stringify(row))
  assert.ok(row?.verdict.kind === 'rejected')
  return { ...h, verdict: row.verdict }
}

describe('1) explore auto_matrix: an isolated planted row never leaks', () => {
  it('the sweep finds no wire leak and nothing confirms (0 FP)', async t => {
    const { app, counter, proofs, persisted, verdict } = await ISOLATED_ROW(t)
    assert.equal(counter('explore_auto_matrix.rows'), 1)
    assert.equal(verdict.witness.kind, 'no_wire_leak')
    assert.ok(app.hits.some(h => h.persona === 'alice' && h.status === 403))
    assert.equal(proofs.filter(p => p.confirmed).length, 0)
    assert.equal(persisted.length, 0)
  })

  it(
    'the row reason is the clean sweep code, never the kernel-side missing_host_victim_canary',
    {
      todo:
        'prove-explore-auto-matrix.ts copies the tenancy round reasonCode onto a no_wire_leak row; ' +
        'the clean pre-kernel sweep code needs the verify/coding-prove lease',
    },
    async t => {
      const { verdict } = await ISOLATED_ROW(t)
      assert.notEqual(verdict.reasonCode, 'missing_host_victim_canary')
    },
  )
})

describe('2) explore auto_matrix: cross-tenant planted-row leak vs its clean twin', () => {
  it('vulnerable twin: tenant_a reads tenant_b (anonymous 401, outsider 403) -> kernel-confirmed', async t => {
    const { app, explore, proofs, hostSide } = await twinHost(t, { items: 'leak', form: 'creates' })
    const out = await explore(OWNER_READ)
    assert.equal(out.ok, true, JSON.stringify(out.error))
    const [row] = out.autoMatrix ?? []
    assert.equal(row?.verdict.kind, 'confirmed', JSON.stringify(row))
    assert.ok(row?.verdict.kind === 'confirmed')
    assert.equal(row.endpoint, `GET ${app.origin}/api/v1/items/:id`)
    assert.equal(row.owner, 'bob')
    assert.ok(row.verdict.receiptId.length > 0)
    const confirmed = proofs.filter(p => p.confirmed)
    assert.equal(confirmed.length, 1)
    assert.equal(confirmed[0]?.receiptId, row.verdict.receiptId)
    assert.equal(hostSide('auto_matrix.confirmed'), 1)
    assert.equal(hostSide('auto_matrix.rejected'), 0)
    const status = (p: PersonaId | 'anonymous') =>
      app.hits
        .filter(h => h.persona === p && h.at === `GET /api/v1/items/${BOB_ITEM}`)
        .map(h => h.status)
    assert.ok(status('alice').includes(200))
    assert.ok(status('anonymous').every(s => s === 401) && status('anonymous').length > 0)
    assert.ok(status('carol').every(s => s === 403) && status('carol').length > 0)
  })

  it('clean twin: the record is served anonymously too -> rejected (0 FP)', async t => {
    const { explore, proofs, persisted, hostSide } = await twinHost(t, {
      items: 'public',
      form: 'creates',
    })
    const out = await explore(OWNER_READ)
    const [row] = out.autoMatrix ?? []
    assert.equal(row?.verdict.kind, 'rejected', JSON.stringify(row))
    assert.equal(hostSide('auto_matrix.confirmed'), 0)
    assert.equal(hostSide('auto_matrix.rejected'), 1)
    assert.equal(proofs.filter(p => p.confirmed).length, 0)
    assert.equal(persisted.length, 0)
  })
})

/** A scoped member's canary-free JSON create refused on the JSON API, after the worker browsed `surface`. */
const REFUSED_JSON_CREATE = (surface: string) => `
await kovo.http('alice', '${surface}')
await kovo.http('alice', '/api/v1/records', {
  method: 'POST',
  json: { title: 'quarterly summary', link: 'https://example.com/doc' },
  headers: { 'x-csrf-token': '${csrfOf('alice')}' },
})
`
const kernelRejections = (out: ExploreScriptOutcome) =>
  (out.autoRefusedThenDone ?? []).map(r =>
    r.verdict.kind === 'rejected' ? r.verdict.rejectedBy : r.verdict.kind,
  )
const minted = (titles: readonly string[]) => titles.filter(x => x.startsWith('kovo_exp'))

describe('3) auto_refused_then_done: JSON 403 then an observed CSRF-checked HTML form alternate', () => {
  it('TP: injects a host canary, replays through POST /records, reads it back, kernel confirms', async t => {
    const { app, explore, counter, hostSide, persisted } = await twinHost(t, {
      items: 'isolated',
      form: 'creates',
    })
    const out = await explore(REFUSED_JSON_CREATE('/records'))
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.equal(counter('auto_refused_then_done.alt_route.no_canary_field'), 0)
    assert.equal(counter('auto_refused_then_done.alt_route.no_alternate_route'), 0)
    assert.equal(counter('auto_refused_then_done.alt_route.injected_canary'), 1)
    assert.equal(counter('auto_refused_then_done.alt_route.attempted'), 1)
    assert.equal(counter('auto_refused_then_done.confirmed'), 1)
    assert.equal(hostSide('auto_refused_then_done.persisted'), 1)
    const [row] = out.autoRefusedThenDone ?? []
    assert.equal(row?.verdict.kind, 'persisted', JSON.stringify(row))
    assert.equal(row?.endpoint, `POST ${app.origin}/records`)
    assert.equal(row?.readbackPersona, 'dave')
    assert.equal(persisted.length, 1)
    assert.equal(persisted[0]?.oracle, 'intra_tenant_rbac')
    assert.ok(
      app.hits.some(h => h.persona === 'alice' && h.at === 'POST /records' && h.status === 302),
      'the alternate passed the CSRF check and created through the form route',
    )
    assert.ok(!app.hits.some(h => h.status === 419 || h.status === 422))
    assert.equal(
      minted(app.records.map(r => r.title)).length,
      2,
      'the peer role witness and the alternate each created one canary record',
    )
  })

  const cleanTwins: ReadonlyArray<readonly [string, Twin['form'], string]> = [
    ['(i) the alternate redirects 302 to /login', 'login', 'readback_marker_not_observed'],
    ['(ii) the alternate refuses the member too (403)', 'refused', 'probe_denied'],
    [
      '(iii) the alternate creates an unrelated resource kind never echoed by the readback',
      'unrelated',
      'readback_marker_not_observed',
    ],
  ]
  for (const [name, form, rejectedBy] of cleanTwins)
    it(`clean twin ${name}: REJECT (0 FP)`, async t => {
      const { app, explore, counter, hostSide, persisted } = await twinHost(t, {
        items: 'isolated',
        form,
      })
      const out = await explore(REFUSED_JSON_CREATE('/records'))
      assert.equal(out.ok, true, JSON.stringify(out.error))
      assert.equal(counter('auto_refused_then_done.alt_route.attempted'), 1)
      assert.equal(counter('auto_refused_then_done.confirmed'), 0)
      assert.equal(hostSide('auto_refused_then_done.persisted'), 0)
      assert.equal(hostSide('auto_refused_then_done.rejected'), 1)
      assert.equal(persisted.length, 0)
      assert.deepEqual(kernelRejections(out), [rejectedBy])
      if (form === 'unrelated') assert.equal(minted(app.drafts).length, 1)
    })
})

describe('3g) recall-gap pins: fail closed today (0 FP); flip when the capability lands', () => {
  it('an alternate on an unrelated path (/entries) is never paired: no_alternate_route, nothing sent', async t => {
    const { app, explore, counter, persisted } = await twinHost(t, {
      items: 'isolated',
      form: 'creates',
    })
    const out = await explore(REFUSED_JSON_CREATE('/entries'))
    assert.equal(counter('auto_refused_then_done.alt_route.no_alternate_route'), 1)
    assert.equal(counter('auto_refused_then_done.alt_route.attempted'), 0)
    assert.equal(persisted.length, 0)
    assert.equal(out.autoRefusedThenDone, undefined)
    assert.ok(!app.hits.some(h => h.at === 'POST /entries'))
  })

  it('the replay keeps the JSON codec: a form-only alternate answers 422 and never confirms', async t => {
    const { app, explore, counter, persisted } = await twinHost(t, {
      items: 'isolated',
      form: 'form_only',
    })
    const out = await explore(REFUSED_JSON_CREATE('/records'))
    assert.equal(counter('auto_refused_then_done.alt_route.attempted'), 1)
    assert.equal(counter('auto_refused_then_done.confirmed'), 0)
    assert.equal(persisted.length, 0)
    assert.ok(
      app.hits.some(h => h.persona === 'alice' && h.at === 'POST /records' && h.status === 422),
    )
    assert.deepEqual(kernelRejections(out), ['readback_marker_not_observed'])
  })
})
