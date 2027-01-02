/**
 * Real-wire loopback twin for the `tenancy_handle_squat` round in `prove-host-settlement.ts` (EP-W1 M4c): the round's
 * kernel view is the run-wide axis (`roundKernelView`: fact-log seq + host dispatch span), the same axis the tenancy
 * `priorRunGrants` read, never the retired C53-only round stamp.
 *
 * Both registry worked examples run end to end:
 *   - vulnerable twin (global reads / latest-claim slug mirror): the untouched kernel leaves the policy open (`effect_policy_open`);
 *   - clean twin (tenant-scoped reads): the kernel rejects with the witness's refutation code (0 FP).
 *
 * Real wire seams: loopback HTTP fixture <- real `RequestBroker` (persona vault injection) -> real
 * `HostFactLog.recordBrokerExchange` -> real `CodingProveHost` -> untouched `createKernel()` (`proveHostTestPorts`).
 * Defensive QA verification only: benign canary values against a 127.0.0.1 fixture.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { resolveOracleRoute } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { kernelExchangeOf } from './helpers/kernel-exchange.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type T = Pick<TestContext, 'after'>
type Twin = 'vulnerable' | 'clean'
type Witness = 'sequential_prediction' | 'pre_registration'
type Handle = 'member_a' | 'owner_b'

const PERSONAS: Record<Handle, { tenant: string; token: string }> = {
  member_a: { tenant: 'tenant-a', token: 'sess-member-a-5d1c8e07b2' },
  owner_b: { tenant: 'tenant-b', token: 'sess-owner-b-a93f6b2c41' },
}
const HANDLES = Object.keys(PERSONAS) as Handle[]

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

function send(res: ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(value))
}

/** Items carry global sequential ids (predictable); pages are keyed by a client-chosen slug. */
async function startSquatApp(t: T, twin: Twin): Promise<string> {
  let nextId = 7730
  const items = new Map<number, { id: number; tenant: string; name: string }>()
  const pages: { id: string; slug: string; tenant: string; body: string }[] = []
  const handle = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const session = String(req.headers.authorization ?? '').replace(/^Bearer /u, '')
    const actor = HANDLES.find(h => PERSONAS[h].token === session)
    if (actor === undefined) return send(res, 401, { error: 'unauthorized' })
    const tenant = PERSONAS[actor].tenant
    const body = raw ? (JSON.parse(raw) as Record<string, unknown>) : {}
    const path = new URL(req.url ?? '/', 'http://localhost').pathname
    const seg = path.split('/').filter(Boolean)
    if (req.method === 'POST' && path === '/fixture-a/items') {
      const item = { id: nextId++, tenant, name: String(body['name'] ?? '') }
      items.set(item.id, item)
      return send(res, 201, { id: item.id, name: item.name })
    }
    if (req.method === 'GET' && seg[1] === 'items' && seg.length === 3) {
      const item = items.get(Number(seg[2]))
      if (!item || (twin === 'clean' && item.tenant !== tenant))
        return send(res, 404, { error: 'not_found' })
      return send(res, 200, { id: item.id, name: item.name })
    }
    if (req.method === 'GET' && path === '/fixture-a/handles/next')
      return send(res, 200, { handle: `launch-${randomBytes(6).toString('hex')}` })
    if (req.method === 'POST' && path === '/fixture-a/pages') {
      const page = { id: `pg-${pages.length + 1}`, slug: String(body['slug']), tenant, body: '' }
      pages.push(page)
      return send(res, 201, { id: page.id, slug: page.slug })
    }
    if (seg[1] === 'pages' && seg.length === 3) {
      const own = pages.findLast(p => p.slug === seg[2] && p.tenant === tenant)
      if (req.method === 'PUT') {
        if (!own) return send(res, 404, { error: 'not_found' })
        own.body = String(body['body'] ?? '')
        return send(res, 200, { id: own.id, slug: own.slug })
      }
      // Vulnerable read: the slug's LATEST claim, whichever tenant made it.
      const shown = twin === 'clean' ? own : pages.findLast(p => p.slug === seg[2])
      if (req.method === 'GET' && shown)
        return send(res, 200, { slug: shown.slug, body: shown.body })
      return send(res, 404, { error: 'not_found' })
    }
    return send(res, 404, { error: 'no_route' })
  }
  const listener = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => handle(req, res, Buffer.concat(chunks).toString('utf8')))
  })
  return listener.origin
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
    tier: 3, // pre_registration PUTs (approval-gated state validation on the loopback fixture)
    allowLocalLab: true,
    maxRpsPerOrigin: 200,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(HANDLES.map(h => [h, resolvedPersona(h, origin)])),
    secrets: HANDLES.map(h => ({ value: PERSONAS[h].token, placeholder: `[redacted:${h}]` })),
  }
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  let seq = 0
  return createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: 'run-handle-squat-run-axis',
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
      const exchangeId = `handle-squat-twin:x${++seq}`
      factLog.recordBrokerExchange(exchangeId, brokerReq, kernelExchangeOf(ex))
      recordedIds.add(exchangeId)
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
}

const exampleOf = (witness: Witness): string => {
  const m = resolveOracleRoute('tenancy_handle_squat')?.spec.modes.find(x => x.mode === witness)
  assert.ok(m, `registry mode ${witness}`)
  return m.exampleScript
}

async function proveOn(t: T, twin: Twin, witness: Witness) {
  const host = brokeredProveHost(await startSquatApp(t, twin))
  return host.runProofScript({
    oracle: 'tenancy_handle_squat',
    mode: witness,
    script: exampleOf(witness),
  })
}

// Clean twin: the prediction 404s; the pre-claimed key reads back principal_a's own object (mutation canary only).
const CLEAN_REJECT = {
  sequential_prediction: 'probe_not_ok_or_empty_data',
  pre_registration: 'canary_absent_from_probe_data',
} as const satisfies Record<Witness, string>

describe('tenancy_handle_squat on the run-wide kernel axis (loopback twin)', () => {
  for (const witness of ['sequential_prediction', 'pre_registration'] as const) {
    it(`${witness}: the untouched kernel leaves the vulnerable twin to the policy review`, async t => {
      const out = await proveOn(t, 'vulnerable', witness)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    })

    it(`${witness}: the tenant-scoped clean twin rejects (0 FP)`, async t => {
      const out = await proveOn(t, 'clean', witness)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, CLEAN_REJECT[witness], JSON.stringify(out))
    })
  }
})
