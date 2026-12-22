/**
 * Real-wire loopback harness for universal `kovo-run --prove` rounds: a 127.0.0.1 JSON fixture <- real `RequestBroker`
 * (persona vault header injection) -> production hop recorder (`recordBrokerProveHop`) -> real `CodingProveHost` -> untouched
 * kernel (`proveHostTestPorts`). Hermetic, `$0`; every listener and broker is disposed by the test that opened it.
 */
import type { IncomingMessage, ServerResponse } from 'node:http'
import type { TestContext } from 'node:test'
import type { HttpMethod } from '../../src/domain.ts'
import type { ResolvedPersona } from '../../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../../src/server/boundary/transport/broker.ts'
import { HostFactLog } from '../../src/server/host-fact-log.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../../src/server/verify/coding-prove/prove-host.ts'
import { bindRecordedEvidence } from '../../src/server/verify/coding-prove/prove-host-ports.ts'
import { recordBrokerProveHop } from '../../src/server/verify/replay/broker-prove-hop.ts'
import { listenDisposable } from './disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './prove-host-test-ports.ts'

type T = Pick<TestContext, 'after'>

/** One configured persona of a loopback run (its session token rides `X-Fixture-Session`). */
export interface LoopbackPersona {
  readonly handle: string
  readonly tenant: string
  readonly role: string
  readonly token: string
}

/** One parsed fixture request: the session's persona handle (`null`: anonymous), method, URL and JSON body. */
export interface FixtureRequest {
  readonly actor: string | null
  readonly method: string
  readonly url: URL
  readonly json: Record<string, unknown>
}

export type FixtureReply = readonly [status: number, body: unknown]

/** Serve `route` on a disposable 127.0.0.1 listener; its JSON reply answers every request. */
export async function startJsonFixture(
  t: T,
  personas: readonly LoopbackPersona[],
  route: (req: FixtureRequest) => FixtureReply,
): Promise<string> {
  const handle = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const session = String(req.headers['x-fixture-session'] ?? '')
    const actor = personas.find(p => p.token === session)?.handle ?? null
    const json = raw ? (JSON.parse(raw) as Record<string, unknown>) : {}
    const url = new URL(req.url ?? '/', 'http://localhost')
    const [status, body] = route({ actor, method: req.method ?? 'GET', url, json })
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(body))
  }
  const listener = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => handle(req, res, Buffer.concat(chunks).toString('utf8')))
  })
  return listener.origin
}

function resolvedPersona(p: LoopbackPersona, origin: string): ResolvedPersona {
  return {
    id: `persona-${p.handle}`,
    handle: p.handle,
    roleLabel: `${p.role}:${p.tenant}`,
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'X-Fixture-Session',
    secret: p.token,
    canaryMarkers: [],
    session: { headerType: 'header', value: p.token, adapterUsed: 'static' },
  } as ResolvedPersona
}

/** The loopback run's attested persona declarations (the prove host's / seam kernel port's `personas`). */
export const loopbackPersonaInfos = (personas: readonly LoopbackPersona[]) =>
  attestedPersonas(
    personas.map(p => ({
      id: p.handle,
      tenant: p.tenant,
      role: p.role,
      authenticated: true,
      routingHeaders: {},
    })),
  )

/**
 * The brokered loopback transport: a real `RequestBroker` (persona header injection) whose every hop the production
 * hop recorder (`recordBrokerProveHop`) seals into `factLog`. A real seam kernel port binds it as its `proveSend`.
 */
export function loopbackBrokerSend(
  t: T,
  origin: string,
  personas: readonly LoopbackPersona[],
  factLog: HostFactLog,
): CodingProveHostOptions['send'] {
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  t.after(() => broker.closeTransport())
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 200,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(personas.map(p => [p.handle, resolvedPersona(p, origin)])),
    secrets: personas.map(p => ({ value: p.token, placeholder: `[redacted:${p.handle}]` })),
  }
  let seq = 0
  return async (actor, req, signal) => {
    const url = new URL(req.url)
    const brokerReq: BrokerHttpRequest = {
      hopCustody: 'host_choreography',
      origin: url.origin,
      method: req.method.toUpperCase() as HttpMethod,
      pathAndQuery: `${url.pathname}${url.search}`,
      headers: { ...(req.headers ?? {}) },
      ...(req.body !== undefined ? { body: req.body } : {}),
      ...(actor === 'anonymous' ? {} : { persona: actor }),
    }
    // The production hop recorder (`broker-prove-hop.ts`): host clock stamp, wire-auth + credential custody.
    const startedAt = Date.now()
    const response = await broker.executeHttp(brokerReq, grant, signal)
    return recordBrokerProveHop({
      factLog,
      exchangeId: `universal-loopback:x${++seq}`,
      scriptRequest: req,
      brokerRequest: brokerReq,
      response,
      raw: null,
      grant,
      actorTenant: personas.find(p => p.handle === actor)?.tenant ?? null,
      startedAt,
    })
  }
}

/** A real `CodingProveHost` over the brokered loopback origin, counting every host counter. */
export function loopbackProveHost(t: T, origin: string, personas: readonly LoopbackPersona[]) {
  const factLog = new HostFactLog()
  const recording = bindRecordedEvidence(factLog, loopbackBrokerSend(t, origin, personas, factLog))
  const counters = new Map<string, number>()
  const host = createCodingProveHost({
    ...proveHostTestPorts(recording.evidence),
    runId: 'run-universal-prove-loopback',
    targetOrigin: origin,
    send: recording.send,
    personas: loopbackPersonaInfos(personas),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
  })
  return { host, counters, factLog }
}
