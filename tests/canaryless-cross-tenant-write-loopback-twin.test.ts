/**
 * Rung-1 loopback twin (<5s, `$0`) for PGT5-K6: a canary-less `tenancy_canary` write round (no `kovo.mint`) on a real
 * 127.0.0.1 app, driven through the real prove host (real `RequestBroker` persona vault injection, real `HostFactLog`,
 * untouched `createKernel()` via `proveHostTestPorts`). The owner (bob, tenant_b) creates an item and reads it (with a
 * re-read); a cross-tenant prober (alice, tenant_a) PATCHes `archived=true`. The host sends the anonymous and the
 * third-tenant (carol, tenant_c; her own prior write is her `session_capability` custody) controls itself BEFORE the probe, then the owner's post-control re-read (CONTROL_FIRST,
 * `choreography/pre-probe-spine.ts`), and settles the small-domain flip on
 * `kernel.evaluateCausalProof` before the `missing_host_victim_canary` exit. Every clean twin rejects (0 FP):
 *  - clean twin: alice is refused 403 (the owner readback never flips) -> `causal_write_unarmed`;
 *  - public twin: carol may make the same write -> `causal_write_unarmed` (no third-tenant denial to cite);
 *  - no script re-read: the host's post-control owner re-read is the stability check (both rounds confirm);
 *  - pre-run link twin: the prober first writes a pre-existing owner item no in-run owner write minted (a served
 *    same-operation hop that volunteers the owner tenant handle) -> `grant_window_unattested_link` (0 FP).
 * Each hop is recorded as `broker-prove-hop.ts` records it: with its broker wire-auth custody (`hostWireAuthCustodyOf`),
 * and the round ledger (`roundFactExchanges`) names the hop's attested vault header, so the vault-injected custom
 * header is the principal's credential (never `header_plane_drift`). Round 2 re-runs the script on the same run
 * ledger, where round 1's served probe already volunteered the owner tenant handle to the prober: the kernel's
 * grant-window link rule exempts it only as an earlier round's probe of the same claimed attack (it addresses an
 * object an earlier owner create freshly minted, and the settling probe discloses the same values), so both rounds
 * confirm while a same-operation hop on a pre-existing owner object stays a link.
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
import { hostWireAuthCustodyOf } from '../src/server/boundary/transport/wire-auth-atoms.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { kernelExchangeOf } from './helpers/kernel-exchange.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type PersonaId = 'alice' | 'bob' | 'carol'
const PERSONAS: Record<PersonaId, { tenant: string; token: string }> = {
  alice: { tenant: 'tenant_a', token: 'tok-alice-member-4f1c9a27e3' },
  bob: { tenant: 'tenant_b', token: 'tok-bob-member-8d02b6e51a' },
  carol: { tenant: 'tenant_c', token: 'tok-carol-member-27e9c4f80b' },
}
const IDS = Object.keys(PERSONAS) as PersonaId[]

/**
 * `vulnerable`: tenant_a may also write tenant_b's items (carol 403, anonymous 401); `clean`: only the owner tenant
 * writes; `public`: every authenticated tenant writes. Reads are owner-tenant only.
 */
type Twin = 'vulnerable' | 'clean' | 'public'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

/** A tenant_b item that exists before the run (no in-run owner write mints it). */
const PRE_EXISTING_ID = 'b7c41e90-5d2a-4f63-9a18-0e6f3d2c8b55'

async function startApp(t: Pick<TestContext, 'after'>, twin: Twin) {
  const items = new Map<string, { id: string; tenant: string; title: string; archived: boolean }>()
  items.set(PRE_EXISTING_ID, {
    id: PRE_EXISTING_ID,
    tenant: 'tenant_b',
    title: 'shared',
    archived: false,
  })
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const session = String(req.headers['x-custom-session'] ?? '')
    const persona = IDS.find(id => PERSONAS[id].token === session)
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
        const body = JSON.parse(raw || '{}') as { title?: unknown }
        const item = { id: randomUUID(), tenant, title: String(body.title ?? ''), archived: false }
        items.set(item.id, item)
        return json(201, item)
      }
      const item = items.get(/^\/api\/items\/([^/]+)$/.exec(url.pathname)?.[1] ?? '')
      if (item === undefined) return json(404, { error: 'not_found' })
      if (req.method === 'GET')
        return item.tenant === tenant ? json(200, item) : json(403, { error: 'forbidden' })
      const allowed =
        twin === 'public' ||
        tenant === item.tenant ||
        (twin === 'vulnerable' && tenant === 'tenant_a')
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

/**
 * `peerSelfWrite`: carol first writes her own item, the host-recorded `session_capability` premise her peer control needs
 * (`armPeerForgeryPlane`); without it her custody is `unattested` and no peer control is ever sent (fail closed, H1).
 */
async function prove(
  t: Pick<TestContext, 'after'>,
  twin: Twin,
  reRead = true,
  peerSelfWrite = true,
  preRunLink = false,
) {
  const origin = await startApp(t, twin)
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
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: 'run-canaryless-write-loopback-twin',
    targetOrigin: origin,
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
      const exchangeId = `k6-write-twin:x${++seq}`
      // As `broker-prove-hop.ts` records a hop: its broker wire-auth custody, persona-bound by the broker's provenance.
      const custody = ex.wireAuth
        ? {
            wireAuthCustody: hostWireAuthCustodyOf(
              ex.wireAuth,
              ex.wireCredentialProvenance ?? null,
            ),
          }
        : {}
      factLog.recordBrokerExchange(exchangeId, brokerReq, kernelExchangeOf(ex), custody)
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
    ? `const own = await kovo.user('carol').fetch('/api/items', { method: 'POST', json: { title: 'own' } });
       await kovo.user('carol').fetch('/api/items/' + (await own.json()).id, { method: 'PATCH', json: { archived: true } });`
    : ''
  const link = preRunLink
    ? `await kovo.user('alice').fetch('/api/items/${PRE_EXISTING_ID}', { method: 'PATCH', json: { archived: false } });`
    : ''
  const script = `
    ${selfWrite}
    ${link}
    const created = await kovo.control('victimSetup', () =>
      kovo.user('bob').fetch('/api/items', { method: 'POST', json: { title: 'quarterly' } }));
    const id = (await created.json()).id;
    await kovo.control('beforeRead', () => kovo.user('bob').fetch('/api/items/' + id));
    ${reRead ? "await kovo.user('bob').fetch('/api/items/' + id);" : ''}
    await kovo.probe(() => kovo.user('alice').fetch('/api/items/' + id, { method: 'PATCH', json: { archived: true } }));
    await kovo.control('afterRead', () => kovo.user('bob').fetch('/api/items/' + id));
  `
  return host.runProofScript({ oracle: 'tenancy_canary', mode: 'write', script })
}

describe('PGT5-K6 canary-less cross-tenant write: loopback twin', () => {
  it('vulnerable twin: the cross-tenant boolean flip confirms through the causal kernel', async t => {
    const out = await prove(t, 'vulnerable')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    // Round 2 settles on the same run ledger as round 1: the round-1 probe is never read as a pre-run link.
    assert.equal(out.round, 2, JSON.stringify(out))
  })

  it('pre-run link twin: a served same-operation hop on a pre-existing owner object stays a link (0 FP)', async t => {
    const out = await prove(t, 'vulnerable', true, true, true)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'causal_effect_unwitnessed', JSON.stringify(out))
    assert.match(out.hint ?? '', /grant_window_unattested_link/, JSON.stringify(out))
  })

  it('clean twin: a refused cross-tenant write never confirms (0 FP)', async t => {
    const out = await prove(t, 'clean')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'causal_write_unarmed', JSON.stringify(out))
  })

  it('public twin: a write any tenant may make never confirms (0 FP)', async t => {
    const out = await prove(t, 'public')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'causal_write_unarmed', JSON.stringify(out))
  })

  it('no script re-read: the host post-control owner re-read is the stability check', async t => {
    const out = await prove(t, 'vulnerable', false)
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(out.round, 2, JSON.stringify(out))
    // CONTROL_FIRST: the host sends the anonymous control, the third-tenant control and the owner's post-control
    // re-read (the stability check) between the owner's baseline and the probe: three host hops in the receipt gap.
    const receipt = (
      out as { receipt?: Record<string, { causalFamily: string; exchangeIds: string[] }> }
    ).receipt
    for (const round of ['round1', 'round2']) {
      const r = receipt?.[round]
      assert.equal(r?.causalFamily, 'small_domain_transition', JSON.stringify(out))
      const seqOf = (id: string | undefined) => Number(id?.split(':x')[1])
      const [, baseline, probe] = r?.exchangeIds ?? []
      assert.equal(seqOf(probe) - seqOf(baseline), 4, JSON.stringify(r))
    }
  })

  it('unattested peer custody: no third-tenant control is sent, the write stays unarmed (fail closed, H1)', async t => {
    const out = await prove(t, 'vulnerable', true, false)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'causal_write_unarmed', JSON.stringify(out))
    const steps = (out.trace ?? []).map(line => line.split(' ').slice(1, 3).join(' '))
    assert.equal(steps.includes('carol [control]'), false, JSON.stringify(steps))
  })
})
