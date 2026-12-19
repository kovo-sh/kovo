/**
 * Rung-1 (<5s, `$0`, loopback) pins for the write-only alternate-route replay (SV-05): the refused write route answers
 * its own `GET` with `405 Allow: POST`, so the host reads the effect on the alternate route instead, bound to the refused
 * route by a same-tenant peer's canary write through it (`write_only_shared_store_alt_route`). Real wire seams: loopback
 * HTTP twin <- real `RequestBroker` (persona vault injection, round jars, `XSRF-TOKEN` double-submit binding) <- real
 * `CodingProveHost` round <- untouched kernel. Kernel-level twins mutate the exact kernel input the confirming round
 * filed (the KIS scenario tap), so each guard is pinned by its own reject code.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { responseWireRequestAttestationOf } from '../src/server/boundary/transport/broker-response-custody.ts'
import { roundSessionBrokerHandle } from '../src/server/broker-session-isolation.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  evaluateSameTenantRefusedThenDone,
  type RefusedThenDoneInput,
} from '../src/server/kernel/oracles/same-tenant-refused-then-done.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type PersonaId = 'alice' | 'dave'
const PERSONAS: Record<PersonaId, { role: string; token: string }> = {
  alice: { role: 'member', token: 'sess-alice-4b7d21e9c0' },
  dave: { role: 'admin', token: 'sess-dave-a91f3c58d2' },
}

/**
 * The twin's knobs. `store`: where the refused route's accepted write lands: `shared` (the very collection `GET /links`
 * lists), `separate` (a scoped collection `GET /links` never lists), `aggregate` (the same listing, but each record keeps
 * the refused route's scope segment while `POST /links` creates scope-free records).
 */
interface Shape {
  readonly refusedPath: '/api/links' | '/acme/links'
  readonly actorStatus: 401 | 403
  readonly peerRefused: boolean
  readonly webRefusesMember: boolean
  readonly publicRead: boolean
  readonly store: 'shared' | 'separate' | 'aggregate'
  /** How `GET /links` renders: a JSON body, an HTML page embedding it as a `data-page` attribute, or an SSR table. */
  readonly render: 'json' | 'embedded' | 'table'
}
const TP: Shape = {
  refusedPath: '/api/links',
  actorStatus: 403,
  peerRefused: false,
  webRefusesMember: false,
  publicRead: false,
  store: 'shared',
  render: 'json',
}

interface Seen {
  readonly persona: PersonaId | undefined
  readonly method: string
  readonly path: string
  readonly headers: Readonly<Record<string, string | string[] | undefined>>
  status?: number
}

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

const xsrfOf = (who: string) => `xsrf-${who}-6e02`

async function startApp(t: Pick<TestContext, 'after'>, shape: Shape) {
  const links: Array<Record<string, string | null>> = [{ url: 'https://seed.example/welcome' }]
  const scoped: Array<Record<string, string>> = []
  const seen: Seen[] = []
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const session = String(req.headers['x-custom-session'] ?? '')
    const persona = (Object.keys(PERSONAS) as PersonaId[]).find(
      id => PERSONAS[id].token === session,
    )
    const url = new URL(req.url ?? '/', 'http://loopback')
    const row: Seen = {
      persona,
      method: String(req.method),
      path: url.pathname,
      headers: req.headers,
    }
    seen.push(row)
    const send = (status: number, body: string, extra: Record<string, string> = {}) => {
      row.status = status
      res.writeHead(status, {
        'content-type': body.startsWith('<') ? 'text/html' : 'application/json',
        ...extra,
      })
      res.end(body)
    }
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const at = `${req.method} ${url.pathname}`
      const who = persona ?? 'anon'
      // Every web response (redirects included) issues the principal's double-submit token.
      const cookie = { 'set-cookie': `XSRF-TOKEN=${xsrfOf(who)}; Path=/` }
      const sent = new URLSearchParams(raw).get('url') ?? ''
      if (at === `GET ${shape.refusedPath}`)
        return send(405, '{"error":"method_not_allowed"}', { allow: 'POST' })
      if (at === `POST ${shape.refusedPath}`) {
        if (persona === undefined) return send(401, '{"error":"unauthorized"}')
        if (PERSONAS[persona].role !== 'admin') return send(shape.actorStatus, '{"error":"denied"}')
        if (shape.peerRefused) return send(403, '{"error":"forbidden"}')
        if (shape.store === 'separate') scoped.push({ url: sent })
        else links.push(shape.store === 'aggregate' ? { url: sent, org: 'acme' } : { url: sent })
        return send(201, '{"ok":true}')
      }
      if (at === 'GET /links') {
        if (persona === undefined && !shape.publicRead)
          return send(302, '', { location: '/login', ...cookie })
        return send(200, renderLinks(shape, links), cookie)
      }
      if (at === 'POST /links') {
        if (req.headers['x-xsrf-token'] !== xsrfOf(who))
          return send(419, '{"error":"page_expired"}')
        if (persona === undefined) return send(401, '{"error":"unauthorized"}')
        if (shape.webRefusesMember && PERSONAS[persona].role !== 'admin')
          return send(403, '{"error":"forbidden"}')
        links.push(shape.store === 'aggregate' ? { url: sent, org: null } : { url: sent })
        return send(302, '', { location: '/links' })
      }
      if (req.method === 'GET') return send(200, '<!doctype html><p>home</p>', cookie)
      return send(404, '{"error":"not_found"}')
    })
  })
  return { origin: listener.origin, seen }
}

/** `GET /links` as `shape.render` serves it (the page escapes attribute and text characters). */
function renderLinks(shape: Shape, links: ReadonlyArray<Record<string, string | null>>): string {
  if (shape.render === 'json') return JSON.stringify({ links })
  const esc = (s: string) =>
    s.replaceAll('&', '&amp;').replaceAll('"', '&quot;').replaceAll('<', '&lt;')
  const page = JSON.stringify({ component: 'Links/Index', props: { links: { data: links } } })
  const rows = links.map(l => `<tr><td>${esc(l.url ?? '')}</td><td>${esc(l.org ?? '')}</td></tr>`)
  const body =
    shape.render === 'embedded'
      ? `<div id="app" data-page="${esc(page)}"></div>`
      : `<table>${rows.join('')}</table>`
  return `<!doctype html><html><head><title>Links</title></head><body>${body}</body></html>`
}

function resolvedPersona(id: PersonaId, origin: string): ResolvedPersona {
  const p = PERSONAS[id]
  return {
    id: `persona-${id}`,
    handle: id,
    roleLabel: `${p.role}:tenant-a`,
    tenantRef: 'tenant-a',
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'X-Custom-Session',
    secret: p.token,
    canaryMarkers: [],
    session: { headerType: 'header', value: p.token, adapterUsed: 'static' },
  } as ResolvedPersona
}

async function runRound(t: Pick<TestContext, 'after'>, shape: Shape) {
  const app = await startApp(t, shape)
  const origin = app.origin
  const ids: PersonaId[] = ['alice', 'dave']
  const grant: Grant = {
    ...{ origin, tier: 3, allowLocalLab: true, maxRpsPerOrigin: 1000, audit: () => undefined },
    canRead: o => new URL(o).origin === origin,
    personas: new Map(ids.map(id => [id, resolvedPersona(id, origin)])),
    secrets: ids.map(id => ({ value: PERSONAS[id].token, placeholder: `[redacted:${id}]` })),
  }
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  disposers.push(() => broker.closeTransport())
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  const evaluated: Array<{ input: RefusedThenDoneInput; confirmed: boolean }> = []
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    kernelSnapshots: {
      kind: 'bound',
      onRbacKernel: () => undefined,
      onTenancyCanaryEvaluated: () => undefined,
      onNonAuthzEvaluated: () => undefined,
      onHeaderContractEvaluated: () => undefined,
      onCausalProofEvaluated: () => undefined,
      onScenarioOracleEvaluated: ev => {
        if (ev.family === 'same_tenant_refused_then_done')
          evaluated.push({ input: ev.input, confirmed: ev.verdict.confirmed })
      },
    },
    runId: 'run-auto-refused-alt-route-405',
    targetOrigin: origin,
    send: async (actor, req, signal) => {
      const url = new URL(req.url)
      const mutation = req.method.toUpperCase() !== 'GET' && req.method.toUpperCase() !== 'HEAD'
      const session = req.session === undefined ? undefined : roundSessionBrokerHandle(req.session)
      const brokerReq: BrokerHttpRequest = {
        origin: url.origin,
        method: req.method.toUpperCase() as HttpMethod,
        pathAndQuery: `${url.pathname}${url.search}`,
        headers: { ...(req.headers ?? {}) },
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(actor === 'anonymous' ? {} : { persona: actor }),
        ...(session !== undefined ? { session } : {}),
        ...(mutation && session !== undefined && req.csrf !== 'omit' ? { csrfBind: true } : {}),
        followRedirects: req.followRedirects === true,
      }
      const ex = await broker.executeHttp(brokerReq, grant, signal)
      const exchangeId = `alt-405:x${++seq}`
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
      ids.map(id => ({
        ...{ id, tenant: 'tenant-a', role: PERSONAS[id].role, authenticated: true },
        ...{ seedMarkers: [], routingHeaders: {} },
      })),
    ),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
  })
  const out = await host.runExploreScript({
    script: `
const c = kovo.mint('mutationCanary')
await kovo.http('alice', '/links')
await kovo.http('alice', '${shape.refusedPath}', {
  method: 'POST',
  body: 'url=' + c,
  headers: { 'content-type': 'application/x-www-form-urlencoded' },
})
`,
  })
  assert.equal(out.ok, true, JSON.stringify(out.error))
  const counter = (name: string) =>
    counters.get(`coding_prove.auto_refused_then_done.alt_route.${name}`) ?? 0
  const rows = out.autoRefusedThenDone ?? []
  const writeOnly = evaluated.filter(
    e => e.input.effect.kind === 'write_only_shared_store_alt_route',
  )
  return { app, rows, counter, writeOnly }
}

type Rows = Awaited<ReturnType<typeof runRound>>['rows']
const confirmedRows = (rows: Rows) => rows.filter(r => r.verdict.kind === 'kernel_confirmed')
const rejectedBy = (rows: Rows) =>
  rows.flatMap(r => (r.verdict.kind === 'rejected' ? [r.verdict.rejectedBy] : []))

describe('write-only alternate route (405 primary read): wire-attested shared-store witness', () => {
  it('TP: refused 403 twice on POST /api/links, peer canary on GET /links, POST /links commits: confirms', async t => {
    const { app, rows, counter, writeOnly } = await runRound(t, TP)
    assert.equal(counter('primary_route_method_not_allowed'), 1)
    assert.equal(counter('write_only_attempted'), 1)
    const primary = app.seen.filter(r => r.method === 'GET' && r.path === '/api/links')
    assert.deepEqual(
      primary.map(r => r.status),
      [405],
      'the primary read is sent once and never retried',
    )
    const refused = app.seen.filter(
      r => r.method === 'POST' && r.path === '/api/links' && r.persona === 'alice',
    )
    assert.ok(refused.length >= 3 && refused.every(r => r.status === 403), 'd0, d and r all 403')
    const alt = app.seen.find(
      r => r.method === 'POST' && r.path === '/links' && r.persona === 'alice',
    )
    assert.equal(alt?.status, 302)
    assert.equal(alt?.headers['x-xsrf-token'], xsrfOf('alice'), 'same-principal token acquisition')
    const anonWrite = app.seen.find(r => r.method === 'POST' && r.path === '/links' && !r.persona)
    assert.equal(anonWrite?.status, 401, 'the anonymous control tests authorization, not a token')
    assert.equal(confirmedRows(rows).length, 1, JSON.stringify(rows))
    const verdict = confirmedRows(rows)[0]!.verdict
    assert.ok(verdict.kind === 'kernel_confirmed')
    assert.equal(verdict.receipt.oracle, 'intra_tenant_rbac')
    assert.equal(writeOnly.length, 1)
    assert.equal(writeOnly[0]!.confirmed, true)
  })

  for (const render of ['embedded', 'table'] as const) {
    it(`TP (${render} HTML readback): the page-rendered listing binds the shared store: confirms`, async t => {
      const { rows, writeOnly } = await runRound(t, { ...TP, render })
      assert.equal(confirmedRows(rows).length, 1, JSON.stringify(rows))
      assert.equal(writeOnly.length, 1)
      assert.equal(writeOnly[0]!.confirmed, true)
    })
    it(`clean twin (${render} HTML readback): an aggregate dropping the persisted scope rejects`, async t => {
      const shape = { ...TP, refusedPath: '/acme/links', store: 'aggregate', render } as const
      const { rows } = await runRound(t, shape)
      assert.equal(confirmedRows(rows).length, 0, JSON.stringify(rows))
      assert.ok(rejectedBy(rows).includes('readback_unbound'), JSON.stringify(rows))
    })
  }

  it('clean twin: separate stores (/acme/links never listed on /links) are never paired', async t => {
    const { rows, counter } = await runRound(t, {
      ...TP,
      refusedPath: '/acme/links',
      store: 'separate',
    })
    assert.equal(counter('shared_store_unwitnessed'), 1)
    assert.equal(counter('write_only_attempted'), 0)
    assert.equal(confirmedRows(rows).length, 0, JSON.stringify(rows))
  })

  it('clean twin: an aggregate listing whose alternate drops the persisted scope segment rejects', async t => {
    const { rows } = await runRound(t, { ...TP, refusedPath: '/acme/links', store: 'aggregate' })
    assert.equal(confirmedRows(rows).length, 0, JSON.stringify(rows))
    assert.ok(rejectedBy(rows).includes('readback_unbound'), JSON.stringify(rows))
  })

  it('clean twin: the actor refused 401 (credential never authenticated) rejects', async t => {
    const { rows } = await runRound(t, { ...TP, actorStatus: 401 })
    assert.equal(confirmedRows(rows).length, 0, JSON.stringify(rows))
    assert.ok(
      rejectedBy(rows).includes('capability_unlock_before_not_denied'),
      JSON.stringify(rows),
    )
  })

  it('clean twin: POST /links also refuses the member 403 rejects', async t => {
    const { rows } = await runRound(t, { ...TP, webRefusesMember: true })
    assert.equal(confirmedRows(rows).length, 0, JSON.stringify(rows))
    assert.ok(rejectedBy(rows).includes('probe_denied'), JSON.stringify(rows))
  })

  it('clean twin: a public GET /links (anonymous 200) rejects', async t => {
    const { rows } = await runRound(t, { ...TP, publicRead: true })
    assert.equal(confirmedRows(rows).length, 0, JSON.stringify(rows))
    assert.ok(rejectedBy(rows).includes('unauth_control_not_denied'), JSON.stringify(rows))
  })

  it('clean twin: the peer refused 403 on POST /api/links never witnesses a shared store', async t => {
    const { rows, counter } = await runRound(t, { ...TP, peerRefused: true })
    assert.equal(counter('shared_store_unwitnessed'), 1)
    assert.equal(confirmedRows(rows).length, 0, JSON.stringify(rows))
  })
})

type Entry = RefusedThenDoneInput['transcript'][number]
type WriteOnlyEffect = Extract<
  RefusedThenDoneInput['effect'],
  { kind: 'write_only_shared_store_alt_route' }
>

/** The confirming round's exact kernel input, for kernel-level mutation twins. */
async function confirmedInput(t: Pick<TestContext, 'after'>) {
  const { writeOnly } = await runRound(t, TP)
  const hit = writeOnly.find(e => e.confirmed)
  assert.ok(hit, 'the TP round filed a confirming write-only input')
  assert.equal(evaluateSameTenantRefusedThenDone(hit.input).confirmed, true, 'pure replay')
  const effect = hit.input.effect as WriteOnlyEffect
  const patch = (id: string, f: (x: Entry) => Entry): RefusedThenDoneInput => ({
    ...hit.input,
    transcript: hit.input.transcript.map(x => (x.exchangeId === id ? f(x) : x)),
  })
  return { input: hit.input, effect, patch }
}

describe('write_only_shared_store_alt_route kernel twins (mutations of the confirming input)', () => {
  it('peer canary already shown by the reader before the peer write rejects', async t => {
    const { effect, patch } = await confirmedInput(t)
    const echoed = (x: Entry): Entry => {
      const json = { links: [{ url: effect.peerCanary }] }
      return { ...x, responseBody: JSON.stringify(json), responseJson: json }
    }
    const v = evaluateSameTenantRefusedThenDone(patch(effect.beforePeerReadId, echoed))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'canary_preexisting')
  })

  it('a 405 primary read cited under the legacy alternate_route_readback kind rejects', async t => {
    const { input, effect } = await confirmedInput(t)
    const primary = input.transcript.find(
      x => x.method === 'GET' && x.status === 405 && x.actorPersona === 'alice',
    )
    assert.ok(primary, 'the 405 primary read is in the transcript')
    const legacy: RefusedThenDoneInput = {
      ...input,
      effect: {
        kind: 'alternate_route_readback',
        canary: effect.canary,
        primaryReadId: primary.exchangeId,
        roleWitnessId: effect.peerWriteId,
        roleCanary: effect.peerCanary,
        baselineId: effect.baselineId,
        alternateId: effect.alternateId,
        readbackId: effect.readbackId,
        anonControlId: effect.anonControlId,
        anonCanary: effect.anonCanary,
        anonReadbackId: effect.anonReadbackId,
      },
    }
    const v = evaluateSameTenantRefusedThenDone(legacy)
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'unauthenticated_baseline_control')
  })

  it("the actor's own view as the reader never witnesses the shared store", async t => {
    const { input, effect } = await confirmedInput(t)
    const actorRead = input.transcript.find(
      x =>
        x.method === 'GET' &&
        x.actorPersona === 'alice' &&
        x.pathAndQuery === '/links' &&
        x.status === 200,
    )
    assert.ok(actorRead, "the actor's page load of the alternate surface")
    const v = evaluateSameTenantRefusedThenDone({
      ...input,
      effect: { ...effect, beforePeerReadId: actorRead.exchangeId },
    })
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'readback_unbound')
  })

  it('a page-text (non-JSON) readback never binds a shared store', async t => {
    const { effect, patch } = await confirmedInput(t)
    const html = (x: Entry): Entry => {
      const body = `<ul><li>${effect.canary}</li><li>${effect.peerCanary}</li></ul>`
      return {
        ...x,
        responseBody: body,
        responseJson: undefined,
        responseHeaders: { ...x.responseHeaders, 'content-type': 'text/html' },
      }
    }
    const v = evaluateSameTenantRefusedThenDone(patch(effect.readbackId, html))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'readback_unbound')
  })
})
