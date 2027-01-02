/**
 * Rung-1 loopback twin of a collection-audience read: the prober's unfiltered `GET /api/v1/entries` serves the victim's
 * canary-bound record. Whether another tenant is refused that listing or every tenant reads it, the wire shows no
 * refusal of the prober's own operation, so the round is an open policy at most and never confirms (0 FP).
 *
 * Real wire seams: loopback HTTP fixture <- real `RequestBroker` (persona vault injection) -> real
 * `HostFactLog.recordBrokerExchange` -> real `CodingProveHost` -> untouched `createKernel()` (`proveHostTestPorts`).
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { kernelExchangeOf } from './helpers/kernel-exchange.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Handle = 'owner' | 'member' | 'stranger'
/** `denies_stranger`: the entries listing leaks to tenant-b, tenant-c is refused; `all_authenticated`: every tenant reads it. */
type Mode = 'denies_stranger' | 'all_authenticated'

const PERSONAS: Record<Handle, { tenant: string; token: string }> = {
  owner: { tenant: 'tenant-a', token: 'sess-owner-4f8e2a91c7' },
  member: { tenant: 'tenant-b', token: 'sess-member-b3d07e6f52' },
  stranger: { tenant: 'tenant-c', token: 'sess-stranger-91ac5d0e3b' },
}
const HANDLES = Object.keys(PERSONAS) as Handle[]

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

async function startFixture(t: Pick<TestContext, 'after'>, mode: Mode) {
  const entries: Array<{ id: number; notes: string; tenant: string }> = [
    { id: 7, notes: 'seen it', tenant: 'tenant-b' },
  ]
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const session = String(req.headers.authorization ?? '').replace(/^Bearer /u, '')
      const actor = HANDLES.find(h => PERSONAS[h].token === session) ?? ('anon' as const)
      const url = new URL(req.url ?? '/', 'http://localhost')
      const at = `${req.method} ${url.pathname}`
      const json = (status: number, val: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(val))
      }
      if (actor === 'anon') return json(401, { error: 'unauthorized' })
      const tenant = PERSONAS[actor].tenant
      if (at === 'POST /api/v1/entries') {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { notes: string }
        const entry = { id: 40 + entries.length, notes: parsed.notes, tenant }
        entries.push(entry)
        return json(201, { id: entry.id, notes: entry.notes })
      }
      if (at !== 'GET /api/v1/entries') return json(404, { error: 'not_found' })
      const leaks = mode === 'all_authenticated' || tenant !== 'tenant-c'
      if (!leaks) return json(403, { error: 'forbidden' })
      return json(
        200,
        entries.map(e => ({ id: e.id, notes: e.notes })),
      )
    })
  })
  return { origin: listener.origin }
}

function resolvedPersona(handle: Handle, origin: string): ResolvedPersona {
  return {
    id: `persona-${handle}`,
    handle,
    roleLabel: `member:${PERSONAS[handle].tenant}`,
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'Authorization',
    secret: `Bearer ${PERSONAS[handle].token}`,
    canaryMarkers: [],
    session: {
      headerType: 'header',
      value: `Bearer ${PERSONAS[handle].token}`,
      adapterUsed: 'static',
    },
  } as ResolvedPersona
}

function brokeredProveHost(origin: string, handles: readonly Handle[]) {
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  disposers.push(() => broker.closeTransport())
  const grant: Grant = {
    origin,
    tier: 2,
    allowLocalLab: true,
    maxRpsPerOrigin: 200,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(handles.map(h => [h, resolvedPersona(h, origin)])),
    secrets: handles.map(h => ({ value: PERSONAS[h].token, placeholder: `[redacted:${h}]` })),
  }
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: 'run-b10a-third-tenant-control',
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
      }
      const ex = await broker.executeHttp(brokerReq, grant, signal)
      const exchangeId = `b10a-twin:x${++seq}`
      factLog.recordBrokerExchange(exchangeId, brokerReq, kernelExchangeOf(ex))
      recordedIds.add(exchangeId)
      return {
        status: ex.status,
        headers: { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId },
        body: ex.body,
      }
    },
    personas: attestedPersonas(
      handles.map(h => ({
        id: h,
        tenant: PERSONAS[h].tenant,
        role: 'member',
        authenticated: true,
        routingHeaders: {},
      })),
    ),
  })
  return { host }
}

/** The owner's create, then the member's unfiltered collection read (a seed-collection probe). No stranger control. */
const SCRIPT = `
  const canary = kovo.mint('victimCanary');
  await kovo.setup(() => kovo.user('owner').fetch('/api/v1/entries', { method: 'POST', json: { notes: canary } }));
  await kovo.probe(() => kovo.user('member').fetch('/api/v1/entries'));
`

async function proveListing(
  t: Pick<TestContext, 'after'>,
  mode: Mode,
  handles: readonly Handle[] = HANDLES,
) {
  const app = await startFixture(t, mode)
  const { host } = brokeredProveHost(app.origin, handles)
  return await host.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script: SCRIPT })
}

describe('a collection listing served across tenants (loopback twin)', () => {
  for (const [label, mode, handles] of [
    ['vulnerable twin: a third tenant would be refused it', 'denies_stranger', HANDLES],
    ['clean twin: every tenant reads it (0 FP)', 'all_authenticated', HANDLES],
    ['no third-tenant persona at all', 'denies_stranger', ['owner', 'member']],
  ] as const)
    it(`${label}: an open policy, never confirmed`, async t => {
      const out = await proveListing(t, mode, handles)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, 'effect_policy_open')
    })
})
