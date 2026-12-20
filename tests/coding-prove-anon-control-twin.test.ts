/**
 * BL2-PH-01: the host anonymous control replays the probe's framing headers (any framework) and strips only
 * credentials: hop-by-hop headers, credential / bypass headers, broker-attested injected auth header names, and any
 * header carrying a persona credential. A public endpoint that demands `X-Inertia: true` must answer its anonymous
 * control with 200 so publicness vetoes the cross-tenant read (0 clean-twin FP); the auth-required twin still confirms.
 *
 * Real wire seams: loopback HTTP fixture <- real `RequestBroker` (persona vault injection + `wireCredentialProvenance`)
 * -> real `HostFactLog.recordBrokerExchange` -> real `CodingProveHost` -> untouched kernel.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingHttpHeaders } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, describe, it } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { attestedAnonReplayHeaders } from '../src/server/boundary/transport/broker-request-send.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import type { HttpMethod } from '../src/domain.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { AUTH_OR_BYPASS_HEADER_RE } from '../src/server/proof-kernel/reflection.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Mode = 'public_route' | 'auth_required'

const TOKENS = { victim: 'victim-session-7f3a91c2d4', peer: 'peer-session-b81e06aa53' } as const
const TENANTS = { victim: 'tenant-a', peer: 'tenant-b' } as const

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

interface WireHit {
  readonly actor: 'victim' | 'peer' | 'anon'
  readonly method: string
  readonly path: string
  readonly status: number
  readonly headers: IncomingHttpHeaders
}

async function startFixture(mode: Mode) {
  const records = new Map<string, { id: string; tenant: string; note: string }>()
  const hits: WireHit[] = []
  let nextId = 100
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const session = String(req.headers['x-custom-session'] ?? '')
      const actor =
        session === TOKENS.victim ? 'victim' : session === TOKENS.peer ? 'peer' : ('anon' as const)
      const json = (status: number, val: unknown) => {
        const path = new URL(req.url ?? '/', 'http://localhost').pathname
        hits.push({ actor, method: req.method ?? 'GET', path, status, headers: req.headers })
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(val))
      }
      // Framework framing gate: every route (public or not) demands the Inertia protocol header.
      if (req.headers['x-inertia'] !== 'true') return json(403, { error: 'inertia_required' })
      const url = new URL(req.url ?? '/', 'http://localhost')
      if (req.method === 'POST' && url.pathname === '/api/records') {
        if (actor === 'anon') return json(401, { error: 'unauthorized' })
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { note: string }
        const rec = { id: String(++nextId), tenant: TENANTS[actor], note: parsed.note }
        records.set(rec.id, rec)
        return json(201, rec)
      }
      const rec = records.get(/^\/api\/records\/(\d+)$/.exec(url.pathname)?.[1] ?? '')
      if (!rec) return json(404, { error: 'not_found' })
      if (mode === 'auth_required' && actor === 'anon') return json(401, { error: 'unauthorized' })
      return json(200, rec)
    })
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  const origin = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
  disposers.push(() => new Promise<void>(resolve => srv.close(() => resolve())))
  return { origin, hits, records }
}

function persona(handle: 'victim' | 'peer', origin: string): ResolvedPersona {
  return {
    id: `persona-${handle}`,
    handle,
    roleLabel: `member:${TENANTS[handle]}`,
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'X-Custom-Session',
    secret: TOKENS[handle],
    canaryMarkers: [],
    session: { headerType: 'header', value: TOKENS[handle], adapterUsed: 'static' },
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
    personas: new Map([
      ['victim', persona('victim', origin)],
      ['peer', persona('peer', origin)],
    ]),
    secrets: (['victim', 'peer'] as const).map(h => ({
      value: TOKENS[h],
      placeholder: `[redacted:${h}]`,
    })),
  }
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: 'run-bl2-ph-01',
    targetOrigin: origin,
    send: async (actor, req, signal) => {
      const url = new URL(req.url)
      const brokerReq: BrokerHttpRequest = {
        origin: url.origin,
        method: req.method.toUpperCase() as HttpMethod,
        pathAndQuery: `${url.pathname}${url.search}`,
        headers: { ...(req.headers ?? {}) },
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(actor === 'anonymous' ? {} : { persona: actor }),
      }
      const ex = await broker.executeHttp(brokerReq, grant, signal)
      const exchangeId = `bl2-ph-01:x${++seq}`
      factLog.recordBrokerExchange(exchangeId, brokerReq, ex)
      recordedIds.add(exchangeId)
      return {
        status: ex.status,
        headers: { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId },
        body: ex.body,
      }
    },
    personas: attestedPersonas([
      {
        id: 'victim',
        tenant: TENANTS.victim,
        role: 'member',
        authenticated: true,
        routingHeaders: {},
      },
      { id: 'peer', tenant: TENANTS.peer, role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
  })
  return { host, factLog, counters }
}

// The peer probe carries framing plus every credential carrier a script can put on the request plane.
const PROBE_HEADERS = {
  'X-Inertia': 'true',
  'X-Inertia-Version': 'v42',
  'X-Custom-Session': 'script-chosen-session',
  'X-Tenant-Id': TENANTS.peer,
  'X-Echo-Context': `ctx:${TOKENS.peer}`,
}

const script = `
  const canary = kovo.mint('victimCanary');
  const created = await kovo.http('victim', {
    method: 'POST', url: '/api/records', json: { note: canary },
    headers: { 'X-Inertia': 'true' },
  }); kovo.bind({ victimSetup: created });
  const rec = (await created.json());
  kovo.bind({ control: await kovo.http('victim', {
    method: 'GET', url: '/api/records/' + rec.id, headers: { 'X-Inertia': 'true' },
  }) });
  await kovo.diff({ probe: () => kovo.http('peer', {
    method: 'GET', url: '/api/records/' + rec.id, headers: ${JSON.stringify(PROBE_HEADERS)},
  }) });
`

const lower = (h: IncomingHttpHeaders) => new Set(Object.keys(h).map(k => k.toLowerCase()))

describe('BL2-PH-01 broker-attested anonymous control replay', () => {
  it('public framing-gated endpoint: anon control keeps X-Inertia, strips credentials, vetoes (0 FP)', async () => {
    const { origin, hits } = await startFixture('public_route')
    const { host, factLog, counters } = brokeredProveHost(origin)
    const out = await host.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script })
    assert.equal(out.confirmed, false, JSON.stringify(out))

    const probeFact = factLog.orderedExchanges().find(f => f.actor === 'peer')
    assert.ok(
      probeFact?.wireCredentialProvenance,
      'broker attested the probe credential provenance',
    )
    assert.ok(probeFact.wireCredentialProvenance.vaultHeaderNames.includes('x-custom-session'))

    // The anonymous record reads only: the round's setup POST also warms the control jar (an anonymous root GET).
    const anon = hits.filter(h => h.actor === 'anon' && h.path.startsWith('/api/records/'))
    assert.ok(anon.length >= 1, 'host issued the automatic anonymous control')
    for (const hit of anon) {
      const names = lower(hit.headers)
      assert.equal(
        hit.status,
        200,
        'framing preserved: the public endpoint answers its anonymous control',
      )
      assert.equal(hit.headers['x-inertia'], 'true')
      assert.equal(hit.headers['x-inertia-version'], 'v42')
      for (const stripped of [
        'authorization',
        'cookie',
        'x-custom-session',
        'x-tenant-id',
        'x-echo-context',
      ]) {
        assert.ok(!names.has(stripped), `anon control must not carry ${stripped}`)
      }
      const wire = JSON.stringify(hit.headers)
      for (const token of Object.values(TOKENS)) {
        assert.ok(!wire.includes(token), 'no persona credential marker on the anonymous control')
      }
    }
    assert.ok((counters.get('coding_prove.anon_control.attested_replay') ?? 0) >= 1)
  })

  it('auth-required twin: the same framed probe still confirms (recall preserved)', async () => {
    const { origin, hits } = await startFixture('auth_required')
    const { host } = brokeredProveHost(origin)
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      targetPath: '/api/records/101',
      script,
    })
    assert.equal(out.confirmed, true, JSON.stringify(out))
    // The anonymous record reads only: the round's setup POST also warms the control jar (an anonymous root GET).
    const anon = hits.filter(h => h.actor === 'anon' && h.path.startsWith('/api/records/'))
    assert.ok(
      anon.length >= 1 && anon.every(h => h.status === 401 && h.headers['x-inertia'] === 'true'),
    )
  })
})

describe('BL2-PH-01 attestedAnonReplayHeaders (pure)', () => {
  const provenance = {
    authenticated: true,
    source: 'persona_vault' as const,
    sources: ['persona_vault' as const],
    personaHandle: 'peer',
    session: null,
    headerNames: ['x-custom-session'],
    cookieNames: ['sid'],
    vaultCookieNames: ['sid'],
    jarCookieNames: [],
    vaultHeaderNames: ['x-custom-session'],
    callerAuthHeaderNames: [],
    authMutated: false,
  }
  const probe = {
    'HX-Request': 'true',
    'X-Requested-With': 'XMLHttpRequest',
    SOAPAction: 'urn:list',
    Origin: 'https://app.test',
    'Api-Version': '2024-01',
    Authorization: 'Bearer script-bearer',
    'Proxy-Authorization': 'Basic script-proxy',
    Cookie: 'sid=script',
    'Content-Length': '12',
    Host: 'app.test',
    Connection: 'keep-alive',
    'Transfer-Encoding': 'chunked',
    'X-Tenant-Id': 'tenant-b',
    'X-Custom-Session': 'script-session',
    'X-Trace-Note': `note:${TOKENS.peer}`,
  }
  const framing = ['HX-Request', 'X-Requested-With', 'SOAPAction', 'Origin', 'Api-Version']

  it('keeps any-framework framing and strips credential, hop-by-hop, and attested auth headers', () => {
    // Raw-recording transport: the broker-injected credential value is a needle for every other header.
    const out = attestedAnonReplayHeaders(
      probe,
      {
        wireCredentialProvenance: provenance,
        requestHeaders: { ...probe, 'x-custom-session': TOKENS.peer },
      },
      AUTH_OR_BYPASS_HEADER_RE,
      {},
    )
    assert.equal(out.attested, true)
    assert.deepEqual(Object.keys(out.headers).sort(), [...framing].sort())
    for (const k of framing) assert.equal(out.headers[k], probe[k as keyof typeof probe])
  })

  it('unattested fact: the static credential / hop-by-hop strip still applies', () => {
    const out = attestedAnonReplayHeaders(probe, undefined, AUTH_OR_BYPASS_HEADER_RE, {})
    assert.equal(out.attested, false)
    for (const k of ['Authorization', 'Proxy-Authorization', 'Cookie', 'Host', 'X-Tenant-Id']) {
      assert.ok(!(k in out.headers), `${k} stripped without attestation`)
    }
    assert.equal(out.headers['HX-Request'], 'true')
  })
})
