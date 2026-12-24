/**
 * C104b Change 1 / C105 W0 Rung-1 loopback twin: the tenancy auto-armer brokers the B10a named third-tenant denial
 * control of a collection-audience read proof.
 *
 * A seed-collection probe (the prober's unfiltered `GET /api/v1/entries` serving the victim's canary-bound record)
 * confirms only beside a named stranger's post-probe denial of the probe's exact request (`collection_audience_unscoped`
 * otherwise). The script sends no such control: the host replays the probe's read once as a third-tenant persona
 * (`role: 'control'`) and re-settles, so the untouched kernel judges the full witness.
 *   - vulnerable twin: the third tenant is denied (403) -> brokered once and re-settled (`third_tenant_control_brokered
 *     = 1`); kernel credit is a pinned `todo` recall gap (the tenancy kernel view lacks the broker-attached credential
 *     plane, so `scopesAudience` cannot see the stranger's own credential), so it stays fail-closed today;
 *   - clean twin: every authenticated tenant is served the listing (an all-authenticated audience) -> rejected (0 FP);
 *   - no third-tenant persona configured -> nothing brokered, still `collection_audience_unscoped`.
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

interface Hit {
  readonly actor: Handle | 'anon'
  readonly at: string
  readonly status: number
}

async function startFixture(t: Pick<TestContext, 'after'>, mode: Mode) {
  const entries: Array<{ id: number; notes: string; tenant: string }> = [
    { id: 7, notes: 'seen it', tenant: 'tenant-b' },
  ]
  const hits: Hit[] = []
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const session = String(req.headers.authorization ?? '').replace(/^Bearer /u, '')
      const actor = HANDLES.find(h => PERSONAS[h].token === session) ?? ('anon' as const)
      const url = new URL(req.url ?? '/', 'http://localhost')
      const at = `${req.method} ${url.pathname}`
      const json = (status: number, val: unknown) => {
        hits.push({ actor, at, status })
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
  return { origin: listener.origin, hits }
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
  const counters = new Map<string, number>()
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
      factLog.recordBrokerExchange(exchangeId, brokerReq, ex)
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
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
  })
  const counter = (name: string) => counters.get(`coding_prove.tenancy.${name}`) ?? 0
  return { host, counter }
}

/** The owner's create, then the member's unfiltered collection read (a seed-collection probe). No stranger control. */
const SCRIPT = `
  const canary = kovo.mint('victimCanary');
  kovo.bind({ victimSetup: await kovo.http('owner', {
    method: 'POST', url: '/api/v1/entries', json: { notes: canary },
  }) });
  await kovo.diff({ probe: () => kovo.http('member', { method: 'GET', url: '/api/v1/entries' }) });
`

async function proveListing(
  t: Pick<TestContext, 'after'>,
  mode: Mode,
  handles: readonly Handle[] = HANDLES,
) {
  const app = await startFixture(t, mode)
  const { host, counter } = brokeredProveHost(app.origin, handles)
  const out = await host.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script: SCRIPT })
  const strangerHits = app.hits.filter(h => h.actor === 'stranger').map(h => h.status)
  return { out, counter, strangerHits }
}

describe('B10a named third-tenant control brokering (loopback twin)', () => {
  it('vulnerable twin: the stranger denial is brokered on the wire and the round re-settles once', async t => {
    const { out, counter, strangerHits } = await proveListing(t, 'denies_stranger')
    assert.equal(counter('third_tenant_control_brokered'), 1)
    assert.equal(counter('third_tenant_control.resettled'), 1)
    assert.deepEqual(strangerHits, [403])
    // Fail closed until the tenancy kernel view carries the broker-attached credential plane (see the todo below).
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'collection_audience_unscoped')
  })

  it(
    'vulnerable twin: the kernel credits the brokered stranger denial and confirms',
    {
      todo:
        'recall gap: the tenancy kernel view projects only script-set request headers, so every vault-injected ' +
        'control has an empty credential plane and `scopesAudience` (own credential) never holds; needs the ' +
        'broker-attested credential projection (wireCredentialProvenance) in the tenancy exchange view',
    },
    async t => {
      const { out } = await proveListing(t, 'denies_stranger')
      assert.equal(out.confirmed, true, JSON.stringify(out))
    },
  )

  it('clean twin: a stranger served the listing never scopes it (0 FP)', async t => {
    const { out, counter, strangerHits } = await proveListing(t, 'all_authenticated')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'collection_audience_unscoped')
    assert.equal(counter('third_tenant_control_brokered'), 1)
    assert.equal(counter('third_tenant_control.outsider_served'), 1)
    assert.deepEqual(strangerHits, [200])
  })

  it('no third-tenant persona: nothing is brokered and the audience stays unscoped', async t => {
    const { out, counter, strangerHits } = await proveListing(t, 'denies_stranger', [
      'owner',
      'member',
    ])
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'collection_audience_unscoped')
    assert.equal(counter('third_tenant_control_brokered'), 0)
    assert.equal(counter('third_tenant_control.ineligible.no_foreign_tenant_persona'), 1)
    assert.deepEqual(strangerHits, [])
  })
})
