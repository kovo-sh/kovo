/**
 * Gap 2A W0a (<5s, `$0`): the host's CONTROL_FIRST tenancy write arms and peer `ForgeryPlaneCustody`.
 *
 * - Pure `armPeerForgeryPlane` pins: a probe presenting a broker-attested anti-forgery placeholder is re-armed from the
 *   peer's OWN render of the prober's form page (`form_submission`; JSON and url-encoded carriers, every other byte
 *   verbatim); a placeholder-free probe needs the peer's own same-operation 2xx (`session_capability`); every missing
 *   premise is `unattested` (its callers never send it). Every evaluation counts `coding_prove.forgery_plane.evaluated`.
 * - Loopback (real `RequestBroker`, real `HostFactLog`, untouched kernel): a canary-less cross-tenant write round
 *   whose peer custody is `unattested` sends no peer control at all (fail closed, H1); the peer's own same-operation
 *   write arms `session_capability` and sends `anon < third-tenant peer control < owner re-read < probe`.
 * - @kernel NC-B1 rejecting clean-twin pins (`assessBoundDenialControl`, `forgery-plane-drift.ts`): a denied control
 *   that presents the probe principal's own attested anti-forgery digest (JSON, percent-encoded form field, header or
 *   anonymous replay) is `forgery_plane_drift`, a stale own token is `request_drift`; neither is ever a bound denial.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { responseWireRequestAttestationOf } from '../src/server/boundary/transport/broker-response-custody.ts'
import { asRawCallerHeaders } from '../src/server/core/http/header-planes.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  assessBoundDenialControl,
  projectFactEvidence,
} from '../src/server/kernel/support/typed-outcome.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  armPeerForgeryPlane,
  type ForgeryPlanePort,
  type PeerFormRender,
} from '../src/server/verify/coding-prove/support/prove-forgery-plane-custody.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { kernelExchangeOf } from './helpers/kernel-exchange.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:9'
const placeholder = (session: string, name: string, fill: string) =>
  `[redacted:csrf:${session}:${name}#sha256-${fill.repeat(64)}]`
const PROBER_TOKEN = placeholder('alice', 'authenticity_token', 'a')
const PEER_TOKEN = placeholder('carol', 'authenticity_token', 'c')
const CAROL = { persona: 'carol', credential: null }

function recorded(over: Partial<RecordedProveExchange>): RecordedProveExchange {
  return {
    exchangeId: `x-${randomUUID()}`,
    seq: 1,
    method: 'GET',
    origin: ORIGIN,
    path: '/items/7/edit',
    pathAndQuery: '/items/7/edit',
    status: 200,
    responseBody: '',
    responseHeaders: {},
    requestHeaders: {},
    actorPersona: 'alice',
    ...over,
  } as RecordedProveExchange
}

function fakePort(
  ledger: readonly RecordedProveExchange[],
  render: (persona: string, url: string) => PeerFormRender,
) {
  const counters = new Map<string, number>()
  const renders: string[] = []
  const port: ForgeryPlanePort = {
    prober: 'alice',
    recorded: ledger,
    operationKeyOf: ex => `${ex.method.toUpperCase()} ${ex.path}`,
    render: async (persona, url) => {
      renders.push(`${persona} ${url}`)
      return render(persona, url)
    },
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
  }
  return { port, counters, renders }
}

const formPage = recorded({
  responseBody: `<form><input name="authenticity_token" value="${PROBER_TOKEN}"></form>`,
})
const peerPage = (body: string, status = 200): PeerFormRender => ({
  kind: 'rendered',
  exchange: recorded({ actorPersona: 'carol', status, responseBody: body }),
})
const writeReq = (headers: Record<string, string>, body: string) => ({
  method: 'POST',
  origin: ORIGIN,
  operationKey: 'POST /items/7',
  headers: asRawCallerHeaders(headers),
  body,
})

describe('ForgeryPlaneCustody: peer anti-forgery arming', () => {
  it('form_submission: a JSON carrier is re-armed from the peer render; every other byte is verbatim', async () => {
    const { port, counters, renders } = fakePort([formPage], () =>
      peerPage(`<input name="authenticity_token" value="${PEER_TOKEN}">`),
    )
    const body = JSON.stringify({
      authenticity_token: PROBER_TOKEN,
      assignee_id: 'u-alice',
      archived: true,
    })
    const armed = await armPeerForgeryPlane(
      port,
      writeReq({ 'content-type': 'application/json' }, body),
      CAROL,
    )
    assert.deepEqual(armed.custody, { kind: 'form_submission' })
    assert.equal(armed.body, body.replace(PROBER_TOKEN, PEER_TOKEN))
    assert.ok(
      armed.body?.includes('"assignee_id":"u-alice"'),
      'an actor field is never rewritten or invented',
    )
    assert.deepEqual(renders, [`carol ${ORIGIN}/items/7/edit`])
    assert.equal(counters.get('coding_prove.forgery_plane.evaluated'), 1)
    assert.equal(counters.get('coding_prove.forgery_plane.form_submission'), 1)
  })

  it('form_submission: url-encoded field and header carriers are re-armed', async () => {
    const { port } = fakePort([formPage], () => peerPage(`<meta content="${PEER_TOKEN}">`))
    const body = new URLSearchParams({ authenticity_token: PROBER_TOKEN, title: 'q' }).toString()
    const headers = {
      'content-type': 'application/x-www-form-urlencoded',
      'x-csrf-token': PROBER_TOKEN,
    }
    const armed = await armPeerForgeryPlane(port, writeReq(headers, body), CAROL)
    assert.deepEqual(armed.custody, { kind: 'form_submission' })
    assert.equal(new URLSearchParams(armed.body).get('authenticity_token'), PEER_TOKEN)
    assert.equal(new URLSearchParams(armed.body).get('title'), 'q')
    assert.equal(armed.headers['x-csrf-token'], PEER_TOKEN)
  })

  it('fails closed (verbatim, unattested) on every missing or ambiguous premise', async () => {
    const json = { 'content-type': 'application/json' }
    const body = JSON.stringify({ authenticity_token: PROBER_TOKEN })
    const other = placeholder('carol', 'authenticity_token', 'd')
    const cases: Array<[readonly RecordedProveExchange[], PeerFormRender, string]> = [
      [[], peerPage(PEER_TOKEN), 'form_render_unattested'],
      [[formPage], { kind: 'failed' }, 'peer_render_failed'],
      [[formPage], peerPage(PEER_TOKEN, 403), 'peer_form_unrendered'],
      [[formPage], peerPage('<form></form>'), 'peer_carrier_missing'],
      [[formPage], peerPage(`${PEER_TOKEN} ${other}`), 'peer_carrier_ambiguous'],
    ]
    for (const [ledger, render, reason] of cases) {
      const { port, counters } = fakePort(ledger, () => render)
      const armed = await armPeerForgeryPlane(port, writeReq(json, body), CAROL)
      assert.deepEqual(armed.custody, { kind: 'unattested', reason })
      assert.equal(armed.body, body)
      assert.equal(counters.get(`coding_prove.forgery_plane.unattested.${reason}`), 1)
      assert.equal(counters.get('coding_prove.forgery_plane.evaluated'), 1)
    }
  })

  it("session_capability: a placeholder-free probe needs the peer's own same-operation 2xx", async () => {
    const self = recorded({ actorPersona: 'carol', method: 'POST', path: '/items/7', status: 201 })
    const json = { 'content-type': 'application/json' }
    const ok = fakePort([self], () => ({ kind: 'failed' }))
    const armed = await armPeerForgeryPlane(ok.port, writeReq(json, '{"archived":true}'), CAROL)
    assert.deepEqual(armed.custody, { kind: 'session_capability' })
    assert.deepEqual(ok.renders, [], 'no render is sent without a presented carrier')
    const denied = recorded({
      actorPersona: 'carol',
      method: 'POST',
      path: '/items/7',
      status: 403,
    })
    const miss = fakePort([denied], () => ({ kind: 'failed' }))
    const unarmed = await armPeerForgeryPlane(miss.port, writeReq(json, '{"archived":true}'), CAROL)
    assert.deepEqual(unarmed.custody, {
      kind: 'unattested',
      reason: 'peer_self_success_unobserved',
    })
  })
})

type PersonaId = 'alice' | 'bob' | 'carol'
const PERSONAS: Record<PersonaId, { tenant: string; token: string }> = {
  alice: { tenant: 'tenant_a', token: 'tok-alice-cf-5b1e9d03a7' },
  bob: { tenant: 'tenant_b', token: 'tok-bob-cf-c2f4a8e610' },
  carol: { tenant: 'tenant_c', token: 'tok-carol-cf-71d0b3e95f' },
}
const IDS = Object.keys(PERSONAS) as PersonaId[]

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

/** Tenant-scoped items; tenant_a may also PATCH tenant_b's items (the vulnerable write). */
async function startApp(t: Pick<TestContext, 'after'>, seen: IncomingMessage['headers'][]) {
  const items = new Map<string, { id: string; tenant: string; archived: boolean }>()
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    seen.push(req.headers)
    const persona = IDS.find(
      id => PERSONAS[id].token === String(req.headers['x-custom-session'] ?? ''),
    )
    const tenant = persona === undefined ? undefined : PERSONAS[persona].tenant
    const url = new URL(req.url ?? '/', 'http://loopback')
    const json = (status: number, val: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(val))
    }
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      if (tenant === undefined) return json(401, { error: 'unauthorized' })
      if (req.method === 'POST' && url.pathname === '/api/items') {
        const item = { id: randomUUID(), tenant, archived: false }
        items.set(item.id, item)
        return json(201, item)
      }
      const item = items.get(url.pathname.split('/')[3] ?? '')
      if (item === undefined) return json(404, { error: 'not_found' })
      if (req.method === 'GET') return item.tenant === tenant ? json(200, item) : json(403, {})
      const allowed =
        tenant === item.tenant || (tenant === 'tenant_a' && item.tenant === 'tenant_b')
      if (req.method !== 'PATCH' || !allowed) return json(403, { error: 'forbidden' })
      const next = {
        ...item,
        archived: (JSON.parse(raw || '{}') as { archived?: unknown }).archived === true,
      }
      items.set(item.id, next)
      return json(200, next)
    })
  })
  return listener.origin
}

function resolvedPersona(id: PersonaId, origin: string): ResolvedPersona {
  const p = PERSONAS[id]
  return {
    id: `persona-${id}`,
    handle: id,
    roleLabel: `member:${p.tenant}`,
    tenantRef: p.tenant,
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'X-Custom-Session',
    secret: p.token,
    canaryMarkers: [],
    session: { headerType: 'header', value: p.token, adapterUsed: 'static' },
  } as ResolvedPersona
}

async function prove(t: Pick<TestContext, 'after'>, peerSelfWrite: boolean) {
  const seen: IncomingMessage['headers'][] = []
  const origin = await startApp(t, seen)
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
    runId: 'run-control-first-loopback',
    targetOrigin: origin,
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
    send: async (actor, req, signal) => {
      const url = new URL(req.url)
      const brokerReq: BrokerHttpRequest = {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin: url.origin,
        method: req.method.toUpperCase() as HttpMethod,
        pathAndQuery: `${url.pathname}${url.search}`,
        headers: { ...(req.headers ?? {}) },
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(actor === 'anonymous' ? {} : { persona: actor }),
        followRedirects: req.followRedirects === true,
      }
      const ex = await broker.executeHttp(brokerReq, grant, signal)
      const exchangeId = `cf-twin:x${++seq}`
      factLog.recordBrokerExchange(exchangeId, brokerReq, kernelExchangeOf(ex))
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
        role: 'member',
        authenticated: true,
        routingHeaders: {},
      })),
    ),
  })
  const selfWrite = peerSelfWrite
    ? `const own = await kovo.user('carol').fetch('/api/items', { method: 'POST', json: {} });
       await kovo.user('carol').fetch('/api/items/' + (await own.json()).id, { method: 'PATCH', json: { archived: true } });`
    : ''
  const script = `
    ${selfWrite}
    const created = await kovo.control('victimSetup', () => kovo.user('bob').fetch('/api/items', { method: 'POST', json: {} }));
    const id = (await created.json()).id;
    await kovo.control('beforeRead', () => kovo.user('bob').fetch('/api/items/' + id, { headers: { 'x-fixture-view': 'compact' } }));
    await kovo.probe(() => kovo.user('alice').fetch('/api/items/' + id, { method: 'PATCH', json: { archived: true } }));
    await kovo.control('afterRead', () => kovo.user('bob').fetch('/api/items/' + id));
  `
  const out = await host.runProofScript({ oracle: 'tenancy_canary', mode: 'write', script })
  return { out, counters, seen }
}

/** `persona [role] METHOD` of each trace line (`#n persona [role] METHOD /path -> status ...`). */
const steps = (trace: readonly string[] | undefined) =>
  (trace ?? []).map(line => line.split(' ').slice(1, 4).join(' '))

describe('CONTROL_FIRST tenancy write arms: loopback', () => {
  it('unattested peer custody fails closed: no peer control is sent, pre- or post-probe (H1)', async t => {
    const { out, counters, seen } = await prove(t, false)
    // pmr-66f9058843f5 / pmr-985f6d87e97c: a verbatim replay of the prober's request is never a peer control.
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'causal_write_unarmed', JSON.stringify(out))
    // The unarmed canary-less write carries its typed `causal_transition_gap` witness (owner beforeRead #2, afterRead #6).
    assert.deepEqual(out.rejectionFacts?.witness, {
      kind: 'typed_fact',
      fact: {
        kind: 'causal_transition_gap',
        // DJ-3: an unsafe probe with no recorded CONTROL_FIRST peer denial is named, never replayed post-probe.
        reason: 'outsider_control_first_peer_missing',
        probeStep: 5,
        ownerReadSteps: [2, 6],
      },
      citation: null,
    })
    assert.deepEqual(steps(out.trace), [
      'bob [victimSetup] POST',
      'bob [beforeRead] GET',
      'anonymous [anon] PATCH',
      'bob [-] GET',
      'alice [probe] PATCH',
      'bob [afterRead] GET',
      'bob [-] GET',
    ])
    assert.match(out.trace?.[2] ?? '', /-> 401 /)
    // The owner re-read forwards the baseline's non-credential headers; the broker injects only the owner's session.
    const viewed = seen.filter(h => h['x-fixture-view'] === 'compact')
    assert.equal(viewed.length, 2, 'beforeRead + post_control_reread')
    for (const h of viewed) assert.equal(h['x-custom-session'], PERSONAS.bob.token)
    assert.equal(counters.get('coding_prove.control_first.armed'), 1)
    assert.equal(counters.get('coding_prove.causal_arm.post_control_reread.sent'), 1)
    const miss = 'peer_self_success_unobserved'
    // DJ-3: CONTROL_FIRST alone evaluates the peer's forgery plane; no post-probe peer replay is attempted.
    assert.equal(counters.get(`coding_prove.forgery_plane.unattested.${miss}`), 1)
    assert.equal(counters.get(`coding_prove.control_first.peer_unarmed.${miss}`), 1)
    assert.equal(
      counters.get(`coding_prove.peer_replay.forgery_plane_unattested.${miss}`),
      undefined,
    )
  })

  it("the peer's own same-operation write arms session_capability", async t => {
    const { out, counters } = await prove(t, true)
    assert.ok((counters.get('coding_prove.forgery_plane.evaluated') ?? 0) > 0)
    assert.equal(counters.get('coding_prove.forgery_plane.session_capability'), 1)
    // Positive custody: anon < third-tenant peer control < owner re-read < probe; the broker cites it (no replay).
    // DJ-3: the owner readback is re-read once more after it (`after_read_reread`, untagged).
    assert.deepEqual(steps(out.trace).slice(-7), [
      'bob [beforeRead] GET',
      'anonymous [anon] PATCH',
      'carol [control] PATCH',
      'bob [-] GET',
      'alice [probe] PATCH',
      'bob [afterRead] GET',
      'bob [-] GET',
    ])
    assert.match(out.trace?.at(-5) ?? '', /-> 403 /)
    assert.equal(steps(out.trace).filter(s => s === 'carol [control] PATCH').length, 1)
    // Gap 2A W1: the boolean `archived` flip is a small-domain transition, judged effect-first (still unconfirmed).
    assert.equal(out.reasonCode, 'causal_effect_unwitnessed', JSON.stringify(out))
  })
})

// ---- NC-B1: forgery-plane drift never credits a bound denial (kernel, sealed projection) ----

type RawEx = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
const JSON_CT = { 'content-type': 'application/json' }
const ALICE_DIGEST_TOKEN = placeholder('alice', 'authenticity_token', 'a')
const STALE_TOKEN = placeholder('carol', 'authenticity_token', 'e')

/** The sealed bound-denial premise of `control` for `probe` (both projected together, control first). */
function premiseOf(control: RawEx, probe: RawEx) {
  const exchanges = [control, probe].map((r, i) => ({
    ...r,
    exchangeId: `nc-${i + 1}`,
    seq: i + 1,
  }))
  const facts = buildEvidenceFactGraph({ exchanges }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const [c, q] = [p.arm(facts[0]!), p.arm(facts[1]!)]
  assert.ok(c && q)
  return assessBoundDenialControl(p, c, q)
}

/** One write of `/api/items/7` (`body` + extra headers) under `cookie` (`null`: anonymous). */
function write(cookie: string | null, body: string, over: Partial<RawEx> = {}): RawEx {
  return {
    origin: ORIGIN,
    method: 'PATCH',
    pathAndQuery: '/api/items/7',
    requestHeaders: { ...JSON_CT, ...(cookie === null ? {} : { cookie }) },
    requestBody: body,
    status: 200,
    responseHeaders: JSON_CT,
    responseBody: JSON.stringify({ id: 'item-7', archived: true }),
    ...over,
  }
}
const deny = {
  status: 403,
  responseHeaders: JSON_CT,
  responseBody: JSON.stringify({ error: 'forbidden' }),
}
const jsonBody = (token: string) => JSON.stringify({ authenticity_token: token, archived: true })
const drift = { kind: 'no_premise', gap: 'forgery_plane_drift' }

describe('NC-B1 @kernel: forgery-plane drift is never a bound denial (clean-twin FP pins)', () => {
  it("rejects a peer 403 that replays the prober's JSON-carried anti-forgery token", () => {
    const body = jsonBody(ALICE_DIGEST_TOKEN)
    const premise = premiseOf(write('sid=carol', body, deny), write('sid=alice', body))
    assert.deepEqual(premise, drift)
  })

  it('rejects a percent-encoded url-encoded form token the peer replays verbatim', () => {
    const form = new URLSearchParams({
      authenticity_token: ALICE_DIGEST_TOKEN,
      archived: '1',
    }).toString()
    assert.ok(!form.includes('[redacted:csrf:'), 'carrier must be percent-encoded on the wire')
    const formCt = { 'content-type': 'application/x-www-form-urlencoded' }
    const arm = (cookie: string, over: Partial<RawEx>) =>
      write(cookie, form, { requestHeaders: { ...formCt, cookie }, ...over })
    assert.deepEqual(premiseOf(arm('sid=carol', deny), arm('sid=alice', {})), drift)
  })

  it('rejects a shared header-carried token and an anonymous replay of the prober token', () => {
    const hdrs = (cookie: string | null) => ({
      ...JSON_CT,
      'x-csrf-token': ALICE_DIGEST_TOKEN,
      ...(cookie === null ? {} : { cookie }),
    })
    const body = JSON.stringify({ archived: true })
    const peer = write('sid=carol', body, { ...deny, requestHeaders: hdrs('sid=carol') })
    const probe = write('sid=alice', body, { requestHeaders: hdrs('sid=alice') })
    assert.deepEqual(premiseOf(peer, probe), drift)
    const anon = write(null, body, { ...deny, requestHeaders: hdrs(null) })
    assert.deepEqual(premiseOf(anon, probe), drift)
  })

  it('a stale or swapped own token (another digest) stays request_drift, never a bound denial', () => {
    const premise = premiseOf(
      write('sid=carol', jsonBody(STALE_TOKEN), deny),
      write('sid=alice', jsonBody(ALICE_DIGEST_TOKEN)),
    )
    assert.deepEqual(premise, { kind: 'no_premise', gap: 'request_drift' })
  })

  it('positive twin: a token-free write under distinct principals still binds a genuine denial', () => {
    const body = JSON.stringify({ archived: true })
    const premise = premiseOf(write('sid=carol', body, deny), write('sid=alice', body))
    assert.equal(premise.kind, 'bound_denial', JSON.stringify(premise))
  })

  it('a malformed or non-attested placeholder lookalike is not an attested digest', () => {
    const lookalike = `[redacted:csrf:alice:authenticity_token#sha256-${'A'.repeat(64)}]`
    const body = jsonBody(lookalike)
    assert.equal(
      premiseOf(write('sid=carol', body, deny), write('sid=alice', body)).kind,
      'bound_denial',
    )
  })
})
