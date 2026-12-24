/**
 * pmr-aef68a1add9b (<5s, `$0`): a canary-less tenancy `delete` round has ONE pre-probe anonymous control.
 *
 * The pre-probe broker (`delete_anon_control`, `prove-pre-probe-arms.ts`) and the CONTROL_FIRST broker
 * (`prove-control-first-arms.ts`) both run on the same probe hop. When the round holds a victim custody premise (here a
 * persona's host-attested `seedMarkers`) AND a third-tenant peer control is armed, both scopes overlap: the
 * CONTROL_FIRST broker must adopt the pre-probe broker's exchange (same arm, same demand key), never send a second
 * unauthenticated destructive replay under its own code.
 *
 * Loopback: real `RequestBroker`, real `HostFactLog`, untouched kernel.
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
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

type PersonaId = 'alice' | 'bob' | 'carol'
const PERSONAS: Record<PersonaId, { tenant: string; token: string }> = {
  alice: { tenant: 'tenant_a', token: 'tok-alice-cfd-4e0a91c7b2' },
  bob: { tenant: 'tenant_b', token: 'tok-bob-cfd-93d1f6a05e' },
  carol: { tenant: 'tenant_c', token: 'tok-carol-cfd-0b7c2e48d1' },
}
const IDS = Object.keys(PERSONAS) as PersonaId[]

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

/** Tenant-scoped items; tenant_a may also DELETE tenant_b's items (the vulnerable delete). */
async function startApp(t: Pick<TestContext, 'after'>) {
  const items = new Map<string, { id: string; tenant: string }>()
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const persona = IDS.find(
      id => PERSONAS[id].token === String(req.headers['x-custom-session'] ?? ''),
    )
    const tenant = persona === undefined ? undefined : PERSONAS[persona].tenant
    const url = new URL(req.url ?? '/', 'http://loopback')
    const json = (status: number, val: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(val))
    }
    req.resume()
    req.on('end', () => {
      if (tenant === undefined) return json(401, { error: 'unauthorized' })
      if (req.method === 'POST' && url.pathname === '/api/items') {
        const item = { id: randomUUID(), tenant }
        items.set(item.id, item)
        return json(201, item)
      }
      const item = items.get(url.pathname.split('/')[3] ?? '')
      if (item === undefined) return json(404, { error: 'not_found' })
      if (req.method === 'GET') return item.tenant === tenant ? json(200, item) : json(403, {})
      const allowed =
        tenant === item.tenant || (tenant === 'tenant_a' && item.tenant === 'tenant_b')
      if (req.method !== 'DELETE' || !allowed) return json(403, { error: 'forbidden' })
      items.delete(item.id)
      return json(200, { deleted: item.id })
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

async function proveDelete(t: Pick<TestContext, 'after'>) {
  const origin = await startApp(t)
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: true,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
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
    runId: 'run-control-first-delete-loopback',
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
      const exchangeId = `cfd-twin:x${++seq}`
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
        role: 'member',
        authenticated: true,
        routingHeaders: {},
        // A typed victim custody premise (grant seed) that arms the pre-probe `delete_anon_control`.
        ...(id === 'bob' ? { seedMarkers: ['seed-marker-cfd-bob'] } : {}),
      })),
    ),
  })
  // carol's own same-operation delete arms her peer forgery-plane custody (`session_capability`).
  const script = `
    const own = await kovo.http('carol', { method: 'POST', url: '/api/items', json: {} });
    await kovo.http('carol', { method: 'DELETE', url: '/api/items/' + (await own.json()).id });
    const created = await kovo.http('bob', { method: 'POST', url: '/api/items', json: {} }); kovo.bind({ victimSetup: created });
    const id = (await created.json()).id;
    kovo.bind({ beforeRead: await kovo.http('bob', { method: 'GET', url: '/api/items/' + id }) });
    await kovo.diff({ probe: () => kovo.http('alice', { method: 'DELETE', url: '/api/items/' + id }) });
    kovo.bind({ afterRead: await kovo.http('bob', { method: 'GET', url: '/api/items/' + id }) });
  `
  const out = await host.runProofScript({ oracle: 'tenancy_canary', mode: 'delete', script })
  return { out, counters }
}

const steps = (trace: readonly string[] | undefined) =>
  (trace ?? []).map(line => line.split(' ').slice(1, 4).join(' '))

describe('CONTROL_FIRST delete round: one anonymous control owner (pmr-aef68a1add9b)', () => {
  it('adopts the pre-probe delete_anon_control instead of sending a second anonymous DELETE', async t => {
    const { out, counters } = await proveDelete(t)
    const trace = steps(out.trace)
    assert.equal(counters.get('coding_prove.control_first.armed'), 1, JSON.stringify(out.trace))
    assert.equal(
      trace.filter(s => s === 'anonymous [anon] DELETE').length,
      1,
      `exactly one anonymous destructive replay: ${JSON.stringify(out.trace)}`,
    )
    assert.equal(counters.get('coding_prove.causal_arm.delete_anon_control.sent'), 1)
    assert.equal(counters.get('coding_prove.causal_arm.delete_anon_control.adopted'), 1)
    assert.equal(counters.get('coding_prove.causal_arm.control_first_anon.sent'), undefined)
    // The single anonymous control still precedes the third-tenant peer control and the probe.
    const anon = trace.indexOf('anonymous [anon] DELETE')
    assert.ok(anon < trace.indexOf('carol [control] DELETE'), JSON.stringify(out.trace))
    assert.ok(anon < trace.indexOf('alice [probe] DELETE'), JSON.stringify(out.trace))
  })
})
