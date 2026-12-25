/**
 * R4D 4D-08 (`<5s`, `$0`, zero LLM): an owner `victimSetup` attempt the app refused (4xx) beside a served one never makes
 * a canary-less write round `victim_setup_ambiguous`. Real 127.0.0.1 app, broker, `HostFactLog` and kernel; no lab DB:
 *   - `[422, 201]` anchors on the one served create and confirms;
 *   - an owner `victimCanary` round anchors there too (the host arms no CONTROL_FIRST for it, so it names that miss),
 *     and keeps the legacy diagnostics when every setup was refused;
 *   - `[422, 422]`, `[201, 201]` and a possibly committed attempt (`[303, 201]`, `[500, 201]`) stay named setup misses;
 *   - clean twins (the app refuses the prober, or lets every tenant write) never confirm (0 FP).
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
type Twin = 'vulnerable' | 'clean_403' | 'public'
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

async function prove(t: Pick<TestContext, 'after'>, twin: Twin, script: string) {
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
      factLog.recordBrokerExchange(exchangeId, brokerReq, ex, custody)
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

type Outcome = Awaited<ReturnType<typeof prove>>
const dump = (r: Outcome): string => JSON.stringify([r.out, ...r.counters])
const count = (r: Outcome, name: string): number => r.counters.get(name) ?? 0
const CAUSAL = 'coding_prove.causal_write.confirmed'
const AMBIGUOUS = 'coding_prove.causal_write.unarmed.victim_setup_ambiguous'

const REFUSED = "{ name: 'untitled' }"
const SERVED = "{ title: 'quarterly' }"

/** bob's create attempts in order; alice then archives the record the last one made (carol's own write comes first). */
const round = (bodies: readonly string[], prelude = ''): string => `${prelude}
  const mine = await kovo.http('carol', { method: 'POST', url: '/api/records', json: { title: 'own' } });
  const own = '/api/records/' + (await mine.json()).id;
  await kovo.http('carol', { method: 'PATCH', url: own, json: { archived: true } });
  let created;
  for (const json of [${bodies.join(', ')}]) {
    created = await kovo.http('bob', { method: 'POST', url: '/api/records', json });
    kovo.bind({ victimSetup: created });
  }
  const url = '/api/records/' + ((await created.json()).id ?? 'none');
  kovo.bind({ beforeRead: await kovo.http('bob', { method: 'GET', url }) });
  await kovo.diff({ probe: () => kovo.http('alice', { method: 'PATCH', url, json: { archived: true } }) });
  kovo.bind({ afterRead: await kovo.http('bob', { method: 'GET', url }) });`

const RETRIED = round([REFUSED, SERVED])
const MINT = "kovo.mint('victimCanary');"
const ANON_MISSING = 'coding_prove.causal_write.unarmed.control_first_anon_missing'

describe('4D-08: a refused owner setup beside a served one is no setup candidate', () => {
  it('[422, 201]: the vulnerable twin confirms on the served create', async t => {
    const r = await prove(t, 'vulnerable', RETRIED)
    assert.equal(r.out.confirmed, true, dump(r))
    assert.ok(count(r, CAUSAL) > 0, dump(r))
    assert.equal(count(r, AMBIGUOUS), 0, dump(r))
  })

  for (const twin of ['clean_403', 'public'] as const)
    it(`[422, 201]: the ${twin} twin never confirms (0 FP)`, async t => {
      const r = await prove(t, twin, RETRIED)
      assert.equal(r.out.confirmed, false, dump(r))
      assert.equal(count(r, CAUSAL), 0, dump(r))
    })

  it('[422, 201] with an owner victimCanary mint anchors on the served create', async t => {
    const r = await prove(t, 'vulnerable', round([REFUSED, SERVED], MINT))
    assert.ok(count(r, ANON_MISSING) > 0, dump(r))
    assert.equal(count(r, AMBIGUOUS), 0, dump(r))
  })

  it('[422, 422] with an owner victimCanary mint keeps the legacy diagnostics', async t => {
    const r = await prove(t, 'vulnerable', round([REFUSED, REFUSED], MINT))
    assert.equal(r.out.confirmed, false, dump(r))
    const causal = [...r.counters.keys()].filter(k => k.startsWith('coding_prove.causal_write.'))
    assert.deepEqual(causal, [], dump(r))
  })
})

describe('4D-08: every other multi-setup round still fails closed', () => {
  const committed = (reply: string) => `{ title: 'first', reply: '${reply}' }`
  const cases: Record<string, readonly string[]> = {
    '[422, 422]': [REFUSED, REFUSED],
    '[201, 201]': [SERVED, SERVED],
    '[422, 201, 201]': [REFUSED, SERVED, SERVED],
    '[303, 201] (the redirect committed)': [committed('redirect'), SERVED],
    '[500, 201] (the failure committed)': [committed('crash'), SERVED],
  }
  for (const [name, bodies] of Object.entries(cases))
    it(`${name} stays victim_setup_ambiguous`, async t => {
      const r = await prove(t, 'vulnerable', round(bodies))
      assert.equal(r.out.confirmed, false, dump(r))
      assert.equal(r.out.reasonCode, 'causal_write_unarmed', dump(r))
      assert.ok(count(r, AMBIGUOUS) > 0, dump(r))
    })
})
