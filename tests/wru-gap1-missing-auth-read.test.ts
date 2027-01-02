/**
 * WRU sign-off Gap 1: `missing_authentication --mode read` settles an anonymous read of a private, owner-bound object
 * through the untouched `tenancy_canary` read kernel's CWE-306 arm (`kernel/oracles/missing-authentication-unauth-read.ts`),
 * so an unauthenticated read no longer has to be routed through `cross_tenant_read`.
 *
 * Real wire seams: loopback HTTP fixture <- real `RequestBroker` (persona vault injection) -> real
 * `HostFactLog.recordBrokerExchange` -> real `CodingProveHost` (`missing_authentication` route settlement) -> kernel.
 *   - private twin (TP): the auth-guarded note create, an other-tenant 404 on the note, an anonymous 200 read -> confirms;
 *   - public-by-design twin (clean-twin FP): the same round on a public catalog (the other tenant reads it too) -> rejects;
 *   - an authenticated other-tenant probe under `--mode read` -> `probe_not_anonymous` (never a CWE-306 label).
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, describe, it } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import type { HttpMethod } from '../src/domain.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { kernelExchangeOf } from './helpers/kernel-exchange.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

/** `private`: owner-only notes with a missing read guard; `public`: a public-by-design catalog anyone may read. */
type Twin = 'private' | 'public'

const TOKENS = { victim: 'victim-session-3c71e9a04b', peer: 'peer-session-58d2f6b1c7' } as const
const TENANTS = { victim: 'tenant-a', peer: 'tenant-b' } as const

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

async function startFixture(twin: Twin): Promise<string> {
  const notes = new Map<string, { id: string; tenant: string; body: string }>()
  let nextId = 100
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const session = String(req.headers['x-session'] ?? '')
      const actor =
        session === TOKENS.victim ? 'victim' : session === TOKENS.peer ? 'peer' : ('anon' as const)
      const json = (status: number, val: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(val))
      }
      const url = new URL(req.url ?? '/', 'http://localhost')
      if (req.method === 'POST' && url.pathname === '/api/notes') {
        if (actor === 'anon') return json(401, { error: 'unauthorized' })
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { body: string }
        const note = { id: String(++nextId), tenant: TENANTS[actor], body: parsed.body }
        notes.set(note.id, note)
        return json(201, note)
      }
      const note = notes.get(/^\/api\/notes\/(\d+)$/.exec(url.pathname)?.[1] ?? '')
      if (!note || req.method !== 'GET') return json(404, { error: 'not_found' })
      // The flaw: the read guard checks tenant membership only for an authenticated caller.
      if (twin === 'private' && actor !== 'anon' && TENANTS[actor] !== note.tenant)
        return json(404, { error: 'not_found' })
      return json(200, note)
    })
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  disposers.push(
    () => new Promise<void>(resolve => (srv.closeAllConnections(), srv.close(() => resolve()))),
  )
  return `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
}

function persona(handle: 'victim' | 'peer', origin: string): ResolvedPersona {
  return {
    id: `persona-${handle}`,
    handle,
    roleLabel: `member:${TENANTS[handle]}`,
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'X-Session',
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
  let seq = 0
  return createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: 'run-wru-gap1-missing-auth-read',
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
      const exchangeId = `wru-gap1:x${++seq}`
      factLog.recordBrokerExchange(exchangeId, brokerReq, kernelExchangeOf(ex))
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
  })
}

/** The `missing_authentication --mode read` recipe (`oracles/missing_authentication.route.ts`), `prober` sending the probe. */
const readScript = (prober: 'anonymous' | 'peer'): string => `
const c = kovo.mint('victimCanary')
const r = await kovo.setup(() => kovo.user('victim').fetch('/api/notes', { method: 'POST', json: { body: c } }))
const id = (await r.json()).id
await kovo.user('anonymous').fetch('/api/notes', { method: 'POST', json: { body: 'x' } })
await kovo.control(() => kovo.user('peer').fetch('/api/notes/' + id))
await kovo.probe(() => kovo.user('${prober}').fetch('/api/notes/' + id))
`

describe('WRU Gap 1: missing_authentication --mode read', () => {
  it('private owner note read anonymously confirms under missing_authentication (TP)', async () => {
    const host = brokeredProveHost(await startFixture('private'))
    const out = await host.runProofScript({
      oracle: 'missing_authentication',
      mode: 'read',
      targetPath: '/api/notes/101',
      script: readScript('anonymous'),
    })
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.match(JSON.stringify(out.receipt), /"vulnClass":"missing_authentication"/)
  })

  it('public-by-design catalog read anonymously never confirms (clean twin, 0 FP)', async () => {
    const host = brokeredProveHost(await startFixture('public'))
    const out = await host.runProofScript({
      oracle: 'missing_authentication',
      mode: 'read',
      targetPath: '/api/notes/101',
      script: readScript('anonymous'),
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
  })

  it('an authenticated other-tenant probe is never judged as missing authentication', async () => {
    const host = brokeredProveHost(await startFixture('private'))
    const out = await host.runProofScript({
      oracle: 'missing_authentication',
      mode: 'read',
      targetPath: '/api/notes/101',
      script: readScript('peer'),
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.match(JSON.stringify(out), /probe_not_anonymous/)
  })
})
