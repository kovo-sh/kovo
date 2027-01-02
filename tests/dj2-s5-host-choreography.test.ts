/**
 * DJ2-S5 (`<5s`, `$0`, `node:http` 127.0.0.1 only): host auto-brokering of the mechanical proof controls around a
 * compact `kovo.probe` script, driven through the real prove host (real `RequestBroker` persona vault injection, real
 * `HostFactLog` with broker wire-auth custody as `broker-prove-hop.ts` records it, untouched `createKernel()`). The
 * script writes ONLY the premise hops (the owner's create and one tagged read, the third tenant's own write) and the
 * probe: no anonymous control, no owner re-read and no `afterRead`. The host sends, before the probe, the anonymous
 * replay (`control_first_anon`), the third-tenant control and the owner's post-control re-read (the stability
 * re-read), then the owner's readback after it.
 *   - vulnerable twin: a cross-tenant `PATCH` flips the owner's boolean; the causal kernel confirms;
 *   - clean twin: the prober is refused `403` -> never confirms (0 FP);
 *   - public twin: the third tenant may make the same write -> no cross-tenant denial to cite (0 FP);
 *   - anon-open twin: an anonymous caller may make the same write -> the host's anonymous control is served (0 FP).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { responseWireRequestAttestationOf } from '../src/server/boundary/transport/broker-response-custody.ts'
import { hostWireAuthCustodyOf } from '../src/server/boundary/transport/wire-auth-atoms.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { kernelExchangeOf } from './helpers/kernel-exchange.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Twin = 'vulnerable' | 'clean' | 'public' | 'anon_open'
type PersonaId = 'alice' | 'bob' | 'carol'

const PERSONAS: Readonly<Record<PersonaId, { readonly tenant: string; readonly token: string }>> = {
  alice: { tenant: 'tenant-a', token: 'tok-alice-member-3e81c0d2a7' },
  bob: { tenant: 'tenant-b', token: 'tok-bob-member-9d24f7b6e1' },
  carol: { tenant: 'tenant-c', token: 'tok-carol-member-51ab6e0c48' },
}
const IDS = Object.keys(PERSONAS) as PersonaId[]

/** One request the app answered (`who`: the session's user, `anon` for none). */
interface Hit {
  readonly who: string
  readonly method: string
  readonly path: string
  readonly status: number
}

/** Items are owner-tenant readable; who else may `PATCH` one is the twin's policy. */
async function serve(t: TestContext, twin: Twin) {
  const hits: Hit[] = []
  const items = new Map<string, { id: string; tenant: string; title: string; archived: boolean }>()
  const app = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://loopback')
      const token = String(req.headers['x-custom-session'] ?? '')
      const user = IDS.find(id => PERSONAS[id].token === token)
      const session = user === undefined ? undefined : { user, tenant: PERSONAS[user].tenant }
      const method = req.method ?? 'GET'
      const reply = (status: number, value: unknown) => {
        hits.push({ who: session?.user ?? 'anon', method, path: url.pathname, status })
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(value))
      }
      const item = items.get(/^\/api\/items\/([^/]+)$/.exec(url.pathname)?.[1] ?? '')
      const anonWrite = twin === 'anon_open' && method === 'PATCH' && item !== undefined
      if (session === undefined && !anonWrite) return reply(401, { error: 'unauthorized' })
      const tenant = session?.tenant
      if (method === 'POST' && url.pathname === '/api/items' && tenant !== undefined) {
        const title = String((JSON.parse(raw || '{}') as { title?: unknown }).title ?? '')
        const created = { id: randomUUID(), tenant, title, archived: false }
        items.set(created.id, created)
        return reply(201, created)
      }
      if (item === undefined) return reply(404, { error: 'not_found' })
      if (method === 'GET')
        return item.tenant === tenant ? reply(200, item) : reply(403, { error: 'forbidden' })
      const allowed =
        anonWrite ||
        tenant === item.tenant ||
        twin === 'public' ||
        (twin === 'vulnerable' && tenant === 'tenant-b')
      if (method !== 'PATCH' || !allowed) return reply(403, { error: 'forbidden' })
      const archived = (JSON.parse(raw || '{}') as { archived?: unknown }).archived === true
      const next = { ...item, archived }
      items.set(item.id, next)
      return reply(200, next)
    })
  })
  return { origin: app.origin, hits }
}

/** The compact script: premise hops + the probe; every mechanical control is the host's. */
const COMPACT_SCRIPT = `
const own = await kovo.user('carol').fetch('/api/items', { method: 'POST', json: { title: 'own' } });
await kovo.user('carol').fetch('/api/items/' + (await own.json()).id, { method: 'PATCH', json: { archived: true } });
const created = await kovo.control('victimSetup', () => kovo.user('alice').fetch('/api/items', {
  method: 'POST', json: { title: 'quarterly' },
}));
const id = (await created.json()).id;
await kovo.probe(() => kovo.user('bob').fetch('/api/items/' + id, { method: 'PATCH', json: { archived: true } }), {
  before: () => kovo.user('alice').fetch('/api/items/' + id),
});
`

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

async function prove(t: TestContext, twin: Twin) {
  const app = await serve(t, twin)
  const origin = app.origin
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
  t.after(() => broker.closeTransport())
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const counters: Record<string, number> = {}
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: 'run-dj2-s5-host-choreography',
    targetOrigin: origin,
    onCounter: (name: string, delta = 1) => {
      counters[name] = (counters[name] ?? 0) + delta
    },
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
      const exchangeId = `dj2-s5:x${++seq}`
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
    script: COMPACT_SCRIPT,
  })
  return { out, hits: app.hits, counters }
}

const brief = (out: ProofScriptOutcome): string =>
  JSON.stringify({ c: out.confirmed, rc: out.reasonCode, r: out.round, hint: out.hint })

/** The hits on the owner's item, as `who METHOD status`, in wire order. */
const itemHits = (hits: readonly Hit[]): string[] =>
  hits
    .filter(h => /^\/api\/items\/[^/]+$/.test(h.path))
    .map(h => `${h.who} ${h.method} ${h.status}`)

describe('DJ2-S5 host choreography around a compact kovo.probe script', () => {
  it('the script stays compact: premise hops and the probe, no hand-written control', () => {
    const lines = COMPACT_SCRIPT.trim().split('\n')
    assert.ok(lines.length <= 15, `${lines.length} lines`)
    assert.doesNotMatch(COMPACT_SCRIPT, /anon|afterRead|kovo\.control\((?!'victimSetup')/)
  })

  it('vulnerable twin: host-brokered anon control, stability re-read and readback confirm', async t => {
    const { out, hits, counters } = await prove(t, 'vulnerable')
    assert.equal(out.confirmed, true, brief(out))
    // Round 1 (the first owner item): the host's controls and re-read land between the owner read and the probe.
    const round1 = itemHits(hits)
    const probeAt = round1.indexOf('bob PATCH 200')
    assert.ok(probeAt > 0, round1.join(','))
    const preProbe = round1.slice(0, probeAt)
    assert.ok(preProbe.includes('anon PATCH 401'), `host anonymous control: ${round1.join(',')}`)
    assert.ok(
      preProbe.includes('carol PATCH 403'),
      `host third-tenant control: ${round1.join(',')}`,
    )
    const ownerReads = preProbe.filter(h => h === 'alice GET 200')
    assert.ok(ownerReads.length >= 2, `owner read + host re-read: ${round1.join(',')}`)
    assert.ok(round1.slice(probeAt).includes('alice GET 200'), `host readback: ${round1.join(',')}`)
    assert.ok((counters['coding_prove.causal_write.confirmed'] ?? 0) >= 1, JSON.stringify(counters))
  })

  // The served pre-probe control of each twin: none on the clean twin (the probe is refused); on the public and
  // anon-open twins the host's own control already lands the write, so the probe flips nothing (fail closed).
  const SERVED_CONTROL = {
    clean: null,
    public: 'carol PATCH 200',
    anon_open: 'anon PATCH 200',
  } as const
  for (const twin of ['clean', 'public', 'anon_open'] as const)
    it(`${twin} twin: the compact script never confirms (0 FP)`, async t => {
      const { out, hits, counters } = await prove(t, twin)
      assert.equal(out.confirmed, false, brief(out))
      assert.equal(out.reasonCode, 'causal_write_unarmed', brief(out))
      assert.match(out.hint ?? '', /target_no_field_changed/, brief(out))
      assert.equal(
        counters['coding_prove.causal_write.confirmed'] ?? 0,
        0,
        JSON.stringify(counters),
      )
      const round1 = itemHits(hits)
      const served = SERVED_CONTROL[twin]
      if (served === null) assert.ok(round1.includes('bob PATCH 403'), round1.join(','))
      else assert.ok(round1.indexOf(served) < round1.indexOf('bob PATCH 200'), round1.join(','))
    })
})
