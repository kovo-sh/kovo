/**
 * The canary-less write loopback shared by the owner-setup suites: a real 127.0.0.1 records app, `RequestBroker`,
 * `HostFactLog` and kernel (no lab DB). A create without a `title` is refused (`422`); `reply: 'redirect' | 'crash'`
 * commits the row and answers `303` / `500`.
 */
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, type TestContext } from 'node:test'
import type { HttpMethod } from '../../src/domain.ts'
import type { ResolvedPersona } from '../../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../../src/server/boundary/transport/broker.ts'
import { responseWireRequestAttestationOf } from '../../src/server/boundary/transport/broker-response-custody.ts'
import { hostWireAuthCustodyOf } from '../../src/server/boundary/transport/wire-auth-atoms.ts'
import { HostFactLog } from '../../src/server/host-fact-log.ts'
import {
  type AccountStanding,
  incompleteStanding,
} from '../../src/server/runtime/lab/account-standing.ts'
import { createCodingProveHost } from '../../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './prove-host-test-ports.ts'
import { kernelExchangeOf } from './kernel-exchange.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type PersonaId = 'alice' | 'bob' | 'carol'
const PERSONAS: Record<PersonaId, { tenant: string; token: string; group: number }> = {
  alice: { tenant: 'tenant_a', token: 'tok-alice-member-3d9f0a1c7e', group: 1 },
  bob: { tenant: 'tenant_b', token: 'tok-bob-member-6e2b8c4f1a', group: 2 },
  carol: { tenant: 'tenant_c', token: 'tok-carol-member-0a7c5e3d9b', group: 3 },
}
const IDS = Object.keys(PERSONAS) as PersonaId[]

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

/** The vulnerable app, or a clean twin that refuses the prober, or one where every tenant may write (`public`). */
export type Twin = 'vulnerable' | 'clean_403' | 'public'
interface Row {
  id: string
  owner_group_id: number
  tenant: string
  title: string
  archived: boolean
}

async function startApp(t: Pick<TestContext, 'after'>, twin: Twin): Promise<string> {
  const rows = new Map<string, Row>()
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const session = String(req.headers['x-custom-session'] ?? '')
    const persona = IDS.find(id => PERSONAS[id].token === session)
    const path = new URL(req.url ?? '/', 'http://loopback').pathname
    const send = (status: number, val: unknown, headers: Record<string, string> = {}) => {
      res.writeHead(status, { 'content-type': 'application/json', ...headers })
      res.end(JSON.stringify(val))
    }
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      if (persona === undefined) return send(401, { error: 'unauthorized' })
      const body = (raw.length > 0 ? JSON.parse(raw) : {}) as Record<string, unknown>
      const { group, tenant } = PERSONAS[persona]
      if (req.method === 'POST' && path === '/api/records') {
        if (typeof body['title'] !== 'string') return send(422, { error: 'title_required' })
        const id = randomUUID()
        const row = { id, owner_group_id: group, tenant, title: body['title'], archived: false }
        rows.set(id, row)
        // Both committed the row: a post/redirect/get create, and one whose response failed after the insert.
        if (body['reply'] === 'redirect') return send(303, {}, { location: `/api/records/${id}` })
        if (body['reply'] === 'crash') return send(500, { error: 'internal' })
        return send(201, row)
      }
      const row = rows.get(/^\/api\/records\/([\w-]+)$/.exec(path)?.[1] ?? '')
      if (row === undefined) return send(404, { error: 'not_found' })
      const own = row.owner_group_id === group
      if (req.method === 'GET') return own ? send(200, row) : send(403, { error: 'forbidden' })
      if (req.method !== 'PATCH') return send(405, { error: 'method' })
      // The vulnerable guard compares group ids with `>=`: alice (1) reaches bob's row (2), carol (3) is refused.
      const permitted =
        own || twin === 'public' || (twin === 'vulnerable' && row.owner_group_id >= group)
      if (!permitted) return send(403, { error: 'forbidden' })
      row.archived = body['archived'] === true
      return send(200, row)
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

/** `accountStanding`: the run's record of who belongs where; without one the host knows nothing, as in most runs. */
export async function prove(
  t: Pick<TestContext, 'after'>,
  twin: Twin,
  script: string,
  accountStanding: AccountStanding = incompleteStanding('no_set_up_record'),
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
  const counters = new Map<string, number>()
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    accountStanding,
    runId: 'run-r4d-08',
    targetOrigin: origin,
    onCounter: (name: string, delta = 1) =>
      void counters.set(name, (counters.get(name) ?? 0) + delta),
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
      const exchangeId = `r4d08:x${++seq}`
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
  const out = await host.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'write',
    script,
  })
  return { out, counters }
}

export type Outcome = Awaited<ReturnType<typeof prove>>
export const dump = (r: Outcome): string => JSON.stringify([r.out, ...r.counters])
export const count = (r: Outcome, name: string): number => r.counters.get(name) ?? 0
