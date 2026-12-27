/**
 * Real-wire loopback twin for the tenancy settlement control pool (`prove-tenancy-control-pool.ts`, wired in
 * `prove-host-settlement.ts`): an UNTAGGED named third-tenant denial of the probe's exact request reaches the kernel's
 * same-operation denied-control search, so a script never loses a `principal_c` control to a missing
 * `role: 'control'` tag.
 *
 * Exact-object cross-tenant read: the owner (tenant-a) creates a canary-bound entry, the member (tenant-b) reads it by
 * id (`role: 'probe'`), then a stranger (tenant-c) replays the same read with NO role tag.
 *   - vulnerable twin: the member is served, the stranger is refused (403) -> the untouched kernel confirms and cites
 *     the untagged stranger denial as its control (it ranks ahead of the host-brokered anon 401 once in the pool);
 *   - no stranger exchange: the kernel falls back to the host-brokered anon 401 control;
 *   - clean twin: only the owner tenant reads its entry (404 to everyone else) -> rejected (0 FP);
 *   - stranger served: every authenticated tenant reads it -> `victim_anchor_public_or_shared` (0 FP).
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
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Handle = 'owner' | 'member' | 'stranger'
/** Which tenants `GET /api/v1/entries/:id` serves beside the owner's own tenant. */
type Mode = 'leaks_to_member' | 'tenant_scoped' | 'all_authenticated'

const PERSONAS: Record<Handle, { tenant: string; token: string }> = {
  owner: { tenant: 'tenant-a', token: 'sess-owner-7c2e91d4a8' },
  member: { tenant: 'tenant-b', token: 'sess-member-0b5f3a6e19' },
  stranger: { tenant: 'tenant-c', token: 'sess-stranger-e48d2c7b05' },
}
const HANDLES = Object.keys(PERSONAS) as Handle[]

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

async function startFixture(t: Pick<TestContext, 'after'>, mode: Mode) {
  const entries = new Map<number, { notes: string; tenant: string }>()
  const strangerStatuses: number[] = []
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const session = String(req.headers.authorization ?? '').replace(/^Bearer /u, '')
      const actor = HANDLES.find(h => PERSONAS[h].token === session)
      const url = new URL(req.url ?? '/', 'http://localhost')
      const json = (status: number, val: unknown) => {
        if (actor === 'stranger') strangerStatuses.push(status)
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(val))
      }
      if (actor === undefined) return json(401, { error: 'unauthorized' })
      const tenant = PERSONAS[actor].tenant
      if (req.method === 'POST' && url.pathname === '/api/v1/entries') {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { notes: string }
        const id = 41 + entries.size
        entries.set(id, { notes: parsed.notes, tenant })
        return json(201, { id, notes: parsed.notes })
      }
      const id = Number(url.pathname.slice('/api/v1/entries/'.length))
      const entry = req.method === 'GET' ? entries.get(id) : undefined
      if (!url.pathname.startsWith('/api/v1/entries/') || entry === undefined)
        return json(404, { error: 'not_found' })
      if (entry.tenant === tenant) return json(200, { id, notes: entry.notes })
      if (mode === 'tenant_scoped') return json(404, { error: 'not_found' })
      if (mode === 'leaks_to_member' && actor === 'stranger')
        return json(403, { error: 'forbidden' })
      return json(200, { id, notes: entry.notes })
    })
  })
  return { origin: listener.origin, strangerStatuses }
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

function brokeredProveHost(origin: string) {
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  disposers.push(() => broker.closeTransport())
  const grant: Grant = {
    origin,
    tier: 2,
    allowLocalLab: true,
    maxRpsPerOrigin: 200,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(HANDLES.map(h => [h, resolvedPersona(h, origin)])),
    secrets: HANDLES.map(h => ({ value: PERSONAS[h].token, placeholder: `[redacted:${h}]` })),
  }
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  /** Host exchange id -> the actor the broker sent it as (the receipt's control is resolved against this). */
  const actorOf = new Map<string, string>()
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: 'run-untagged-third-tenant-control',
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
      const exchangeId = `untagged-control-twin:x${++seq}`
      factLog.recordBrokerExchange(exchangeId, brokerReq, ex)
      recordedIds.add(exchangeId)
      actorOf.set(exchangeId, actor)
      return {
        status: ex.status,
        headers: { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId },
        body: ex.body,
      }
    },
    personas: attestedPersonas(
      HANDLES.map(h => ({
        id: h,
        tenant: PERSONAS[h].tenant,
        role: 'member',
        authenticated: true,
        routingHeaders: {},
      })),
    ),
  })
  return { host, actorOf }
}

/** The owner's create, the member's by-id read, then (optionally) the stranger's UNTAGGED replay of that read. */
const script = (withStranger: boolean) => `
  const canary = kovo.mint('victimCanary');
  const created = await kovo.http('owner', {
    method: 'POST', url: '/api/v1/entries', json: { notes: canary },
  }); kovo.bind({ victimSetup: created });
  const path = '/api/v1/entries/' + (await created.json()).id;
  await kovo.diff({ probe: () => kovo.http('member', { method: 'GET', url: path }) });
  ${withStranger ? "await kovo.http('stranger', { method: 'GET', url: path });" : ''}
`

async function proveRead(t: Pick<TestContext, 'after'>, mode: Mode, withStranger = true) {
  const app = await startFixture(t, mode)
  const { host, actorOf } = brokeredProveHost(app.origin)
  const out = await host.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'read',
    script: script(withStranger),
  })
  return { out, strangerStatuses: app.strangerStatuses, actorOf }
}

type RoundReceipt = { readonly evidence: { readonly controlExchangeId: string | null } }

/** The actor of each confirmed round's kernel-cited control exchange (round 1, round 2). */
function controlActors(out: ProofScriptOutcome, actorOf: ReadonlyMap<string, string>): string[] {
  const receipt = out.receipt as { round1: RoundReceipt; round2: RoundReceipt } | undefined
  assert.ok(receipt?.round1 && receipt.round2, JSON.stringify(out))
  return [receipt.round1, receipt.round2].map(
    r => actorOf.get(r.evidence.controlExchangeId ?? '') ?? 'unrecorded',
  )
}

describe('untagged named third-tenant control (loopback twin)', () => {
  it('vulnerable twin: the kernel cites the untagged stranger denial as the same-operation control', async t => {
    const { out, strangerStatuses, actorOf } = await proveRead(t, 'leaks_to_member')
    assert.deepEqual([...new Set(strangerStatuses)], [403])
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assert.equal(out.reasonCode, 'effect_policy_open')
    // Before the pool admitted untagged third-tenant exchanges, the host-brokered anon 401 was the only control.
    assert.deepEqual(controlActors(out, actorOf), ['stranger', 'stranger'])
  })

  it('no stranger exchange: the host-brokered anon denial is the control instead', async t => {
    const { out, strangerStatuses, actorOf } = await proveRead(t, 'leaks_to_member', false)
    assert.deepEqual(strangerStatuses, [])
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assert.equal(out.reasonCode, 'effect_policy_open')
    assert.deepEqual(controlActors(out, actorOf), ['anonymous', 'anonymous'])
  })

  it('clean twin: a tenant-scoped read never confirms (0 FP)', async t => {
    const { out, strangerStatuses } = await proveRead(t, 'tenant_scoped')
    assert.deepEqual([...new Set(strangerStatuses)], [404])
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.notEqual(out.reasonCode, 'kernel_confirmed', JSON.stringify(out))
  })

  it('stranger served: an untagged third tenant reading the entry vetoes it as shared (0 FP)', async t => {
    const { out, strangerStatuses } = await proveRead(t, 'all_authenticated')
    assert.deepEqual([...new Set(strangerStatuses)], [200])
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
  })
})
