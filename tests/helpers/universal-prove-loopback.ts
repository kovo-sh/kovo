/**
 * Real-wire loopback harness for universal `kovo-run --prove` rounds: a 127.0.0.1 JSON fixture <- real `RequestBroker`
 * (persona vault header injection) -> production hop recorder (`sendBrokerProveHop`) -> real `CodingProveHost` -> untouched
 * kernel (`proveHostTestPorts`). Hermetic, `$0`; every listener and broker is disposed by the test that opened it.
 */
import assert from 'node:assert/strict'
import type { IncomingHttpHeaders, IncomingMessage, ServerResponse } from 'node:http'
import type { TestContext } from 'node:test'
import { brokerBodyFields } from '../../src/server/boundary/transport/broker-wire-body.ts'
import { roundSessionBrokerHandle } from '../../src/server/broker-session-isolation.ts'
import type { HttpMethod } from '../../src/domain.ts'
import type { PersonaPlantedRow } from '../../src/domain/persona.ts'
import type { ResolvedPersona } from '../../src/server/boundary/custody/vault.ts'
import type { RequestBroker } from '../../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../../src/server/boundary/transport/broker.ts'
import { HostFactLog } from '../../src/server/host-fact-log.ts'
import { seamKernelSnapshotPort } from '../../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import type {
  ProofScriptInput,
  ProofScriptOutcome,
} from '../../src/server/core/ports/kovo-scan-runtime.ts'
import type { KernelInputSnapshotInsert } from '../../src/server/store.ts'
import {
  type CodingProveHost,
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../../src/server/verify/coding-prove/prove-host.ts'
import { bindRecordedEvidence } from '../../src/server/verify/coding-prove/prove-host-ports.ts'
import type { ProveWebsocketPort } from '../../src/server/verify/coding-prove/prove-host-port-seams.ts'
import type { WireRow } from '../../src/server/verify/leads/run-wire-rows.ts'
import { sendBrokerProveHop } from '../../src/server/verify/replay/broker-prove-hop.ts'
import {
  readKernelInputSnapshot,
  type KernelInputSnapshotV1,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import { listenDisposable } from './disposable.ts'
import { recordingWsSend } from './recording-ws-send.ts'
import { attestedPersonas, proveHostTestPorts } from './prove-host-test-ports.ts'
import { SealedRunBroker } from './sealed-run-broker.ts'
import { withKisReadBack } from './kis-read-back.ts'
import { createTestExecutionSeam } from './seam-test-factory.ts'

type T = Pick<TestContext, 'after'>

/** The run id of every loopback prove host and its KIS sink (a target's lab egress preamble binds callbacks to it). */
export const LOOPBACK_RUN_ID = 'run-universal-prove-loopback'

/** The cookie a `signIn: 'cookie'` persona's session token rides. */
export const FIXTURE_SESSION_COOKIE = 'fixture_session'

/** One configured persona of a loopback run (its session token rides `X-Fixture-Session` unless it signs in by cookie). */
export interface LoopbackPersona {
  readonly handle: string
  readonly tenant: string
  readonly role: string
  readonly token: string
  /** The operator's typed privilege the grant attests on every hop (absent: a role label only, unattested). */
  readonly privilege?: ResolvedPersona['privilege']
  /** `cookie`: a page viewer, since a browser attaches only cookies to a document it loads. */
  readonly signIn?: 'cookie'
  /** The rows a lab DB plant seeded for the persona (absent: none). */
  readonly seedRows?: readonly PersonaPlantedRow[]
  /** The planted markers the grant attests for the persona (absent: none). */
  readonly seedMarkers?: readonly string[]
}

/** One parsed fixture request: the session's persona handle (`null`: anonymous), method, URL, headers and JSON body. */
export interface FixtureRequest {
  readonly actor: string | null
  readonly method: string
  readonly url: URL
  readonly headers: IncomingHttpHeaders
  readonly json: Record<string, unknown>
}

/** One JSON reply; `headers` (e.g. a Post/Redirect/Get `location`) ride beside the JSON content type. */
export type FixtureReply = readonly [
  status: number,
  body: unknown,
  headers?: Readonly<Record<string, string>>,
]

/**
 * Serve `route` on a disposable 127.0.0.1 listener; its JSON reply answers every request (`'drop_connection'`: the
 * socket is destroyed unanswered, as a reset does).
 */
export async function startJsonFixture(
  t: T,
  personas: readonly LoopbackPersona[],
  route: (req: FixtureRequest) => FixtureReply | 'drop_connection',
): Promise<string> {
  const handle = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const session = String(req.headers['x-fixture-session'] ?? '')
    const actor = personas.find(p => p.token === session)?.handle ?? null
    const json = raw ? (JSON.parse(raw) as Record<string, unknown>) : {}
    const url = new URL(req.url ?? '/', 'http://localhost')
    const reply = route({ actor, method: req.method ?? 'GET', url, headers: req.headers, json })
    if (reply === 'drop_connection') return void req.socket.destroy()
    const [status, body, headers = {}] = reply
    res.writeHead(status, { 'content-type': 'application/json', ...headers })
    res.end(JSON.stringify(body))
  }
  const listener = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => handle(req, res, Buffer.concat(chunks).toString('utf8')))
  })
  return listener.origin
}

function resolvedPersona(
  p: LoopbackPersona,
  origin: string,
  also: readonly string[] = [],
): ResolvedPersona {
  return {
    id: `persona-${p.handle}`,
    handle: p.handle,
    roleLabel: `${p.role}:${p.tenant}`,
    tenantRef: p.tenant,
    privilege: p.privilege ?? null,
    originAllowlist: [origin, ...also],
    canaryMarkers: [],
    ...(p.signIn === 'cookie'
      ? {
          authKind: 'cookie',
          headerName: 'Cookie',
          secret: `${FIXTURE_SESSION_COOKIE}=${p.token}`,
        }
      : {
          authKind: 'header',
          headerName: 'X-Fixture-Session',
          secret: p.token,
          session: { headerType: 'header', value: p.token, adapterUsed: 'static' },
        }),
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
      ...(p.seedRows === undefined ? {} : { seedRows: p.seedRows }),
      ...(p.seedMarkers === undefined ? {} : { seedMarkers: p.seedMarkers }),
    })),
  )

/** A real `RequestBroker` resolving every host to 127.0.0.1, closed after the test. */
function loopbackBroker(t: T): RequestBroker {
  const broker = new SealedRunBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  t.after(() => broker.closeTransport())
  return broker
}

/**
 * The loopback run's local-lab grant: the persona vault (header injection) and its redacted session secrets; `also`
 * names the approved origins beside the target.
 */
function loopbackGrant(
  origin: string,
  personas: readonly LoopbackPersona[],
  also: readonly string[] = [],
): Grant {
  const approved = new Set([origin, ...also])
  return {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 200,
    canRead: o => approved.has(new URL(o).origin),
    audit: () => undefined,
    personas: new Map(personas.map(p => [p.handle, resolvedPersona(p, origin, also)])),
    secrets: sessionSecrets(personas),
  }
}

const sessionSecrets = (personas: readonly LoopbackPersona[]) =>
  personas.map(p => ({ value: p.token, placeholder: `[redacted:${p.handle}]` }))

/**
 * The brokered loopback `kovo.ws` transport: the same real broker grant (persona vault headers on the upgrade) over the
 * real RFC 6455 client, each conversation recorded into `factLog` by the production `sendRecordedWsConversation`.
 */
function loopbackWsSend(
  t: T,
  origin: string,
  personas: readonly LoopbackPersona[],
  factLog: HostFactLog,
  hopSpacing: LoopbackProveHostPorts['hopSpacing'],
): ProveWebsocketPort {
  const broker = loopbackBroker(t)
  const grant = loopbackGrant(origin, personas)
  const actors = Object.fromEntries(personas.map(p => [p.handle, { tenant: p.tenant }]))
  const send = recordingWsSend(
    factLog,
    (_persona, req) =>
      broker.probeWebsocket(
        { ...req, custody: { kind: 'grant' } },
        grant,
        AbortSignal.timeout(5_000),
      ),
    actors,
    sessionSecrets(personas),
  )
  return { kind: 'bound', send: hopSpacing === 'distinct_ms' ? inALaterMs(send) : send }
}

type HostStamps = ReturnType<
  NonNullable<Parameters<NonNullable<CodingProveHostOptions['send']>>[3]>
>

/** A run fact log that keeps each hop's path as it was sent and the prove host's own stamps on it, as the live seam does. */
class StampedFactLog extends HostFactLog {
  private readonly sent = new Map<string, readonly [pathAndQuery: string, HostStamps | undefined]>()

  stamp(exchangeId: string, pathAndQuery: string, stamps: HostStamps | undefined): void {
    this.sent.set(exchangeId, [pathAndQuery, stamps])
  }

  override recordExchange(
    input: Parameters<HostFactLog['recordExchange']>[0],
  ): ReturnType<HostFactLog['recordExchange']> {
    const sent = this.sent.get(input.exchangeId ?? '')
    if (sent === undefined) return super.recordExchange(input)
    const [pathAndQuery, stamps] = sent
    return super.recordExchange({ ...stamps, ...input, pathAndQuery })
  }
}

/**
 * The brokered loopback transport: a real `RequestBroker` (persona header injection) whose every hop the production
 * hop recorder (`sendBrokerProveHop`) seals into `factLog`. A real seam kernel port binds it as its `proveSend`.
 */
export function loopbackBrokerSend(
  t: T,
  origin: string,
  personas: readonly LoopbackPersona[],
  factLog: HostFactLog,
  redirects: 'followed' | 'recorded' = 'followed',
  also: readonly string[] = [],
  sessions: 'live' | 'frozen_at_first_hop' = 'live',
): CodingProveHostOptions['send'] {
  const broker = loopbackBroker(t)
  const grant = loopbackGrant(origin, personas, also)
  let seq = 0
  return async (actor, req, signal, custody) => {
    const url = new URL(req.url)
    const brokerReq: BrokerHttpRequest = {
      hopCustody: 'host_choreography',
      ...(sessions === 'frozen_at_first_hop' ? { runId: LOOPBACK_RUN_ID } : {}),
      egress: { plane: 'script_http', roundId: null },
      origin: url.origin,
      method: req.method.toUpperCase() as HttpMethod,
      pathAndQuery: `${url.pathname}${url.search}`,
      headers: { ...(req.headers ?? {}) },
      ...brokerBodyFields(req),
      ...(actor === 'anonymous' ? {} : { persona: actor }),
      ...(req.session ? { session: roundSessionBrokerHandle(req.session) } : {}),
      ...(redirects === 'recorded' ? { followRedirects: false } : {}),
      ...(req.forkDial ? { forkDial: req.forkDial } : {}),
      ...(req.rawRateLimitProbe ? { rawRateLimitProbe: true } : {}),
      ...(req.disableAutoReauth ? { disableAutoReauth: true } : {}),
    }
    // The production hop recorder (`broker-prove-hop.ts`): host clock stamp, wire-auth + credential custody.
    return await sendBrokerProveHop({
      factLog,
      exchangeIdOf: () => {
        const exchangeId = `universal-loopback:x${++seq}`
        if (factLog instanceof StampedFactLog) {
          const { origin, method, pathAndQuery } = brokerReq
          const hop = { exchangeId, origin, method, pathAndQuery }
          factLog.stamp(exchangeId, pathAndQuery, custody?.(hop))
        }
        return exchangeId
      },
      scriptRequest: req,
      brokerRequest: brokerReq,
      execute: armed => broker.executeHttp(armed, grant, signal),
      grant,
      actorTenant: personas.find(p => p.handle === actor)?.tenant ?? null,
      onRecordedUnadmitted: () => undefined,
      onWireBodyRecorded: () => undefined,
    })
  }
}

/** The prove host seam ports a loopback test may bind beyond the canonical test ports. */
export interface LoopbackProveHostPorts {
  /** The production kernel unless bound (e.g. the same kernel with its evaluations counted). */
  readonly kernel?: CodingProveHostOptions['kernel']
  /** `unavailable` unless bound (e.g. `loopbackKisCapture(...).port`, the live KIS taps). */
  readonly kernelSnapshots?: CodingProveHostOptions['kernelSnapshots']
  /** `unavailable` unless bound (e.g. a real `CanaryBroker` through `bindBrokerOobCustody`). */
  readonly oobCustody?: CodingProveHostOptions['oobCustody']
  /**
   * `unavailable` unless bound; built over the run's brokered send, so a visit driver seals each page load it makes as a
   * real brokered hop of the run fact log.
   */
  readonly browserPort?: (
    send: CodingProveHostOptions['send'],
  ) => CodingProveHostOptions['browserPort']
  /** The run's approved origins; the target's one unless given. */
  readonly allowedOrigins?: CodingProveHostOptions['allowedOrigins']
  /** `unavailable` unless bound: the lab fork universe `kovo.fork` checks out (its hops ride the real broker fork dial). */
  readonly forkUniverse?: CodingProveHostOptions['forkUniverse']
  /** `unavailable` unless bound: the original lab's log reader (`kovo.targetLogs`). */
  readonly targetLogs?: CodingProveHostOptions['targetLogs']
  /** `unavailable` unless bound: the sentinel write dir the live lab mounts (`kovo.mint('fsSentinel')`). */
  readonly fsSentinels?: CodingProveHostOptions['fsSentinels']
  /** `unavailable` unless bound: the lab's capture planes, its physical sensor journal and the observer that fences it. */
  readonly planeCaptures?: CodingProveHostOptions['planeCaptures']
  /** `unavailable` unless bound: the lab DB snapshot port the round's DB brackets read. */
  readonly dbSnapshots?: CodingProveHostOptions['dbSnapshots']
  /** `unavailable` unless bound (`createRoleWitnessPort` over a real `LiveRoleDenialLedger`): the RBAC witness broker's. */
  readonly getRoleDenialWitnesses?: CodingProveHostOptions['getRoleDenialWitnesses']
  /** `unavailable` unless bound: the live lab's DB statement journals a SQL containment probe brackets. */
  readonly statementJournal?: CodingProveHostOptions['statementJournal']
  /** `loopback_broker`: `kovo.ws` rides {@link loopbackWsSend}; `unavailable` otherwise. */
  readonly sendWebsocket?: 'loopback_broker'
  /** The live runtime unless bound (`virtualHostRuntime`): the host's round and settlement clocks. */
  readonly runtime?: CodingProveHostOptions['runtime']
  /** `recorded`: a proof hop keeps its own `3xx`, as `seam-runtime-bridge.ts` sends it; else the broker follows it. */
  readonly redirects?: 'followed' | 'recorded'
  /** `frozen_at_first_hop`: the broker keeps the run's own `S_0` vault, so a fork round's sessions attest it whole. */
  readonly sessions?: 'live' | 'frozen_at_first_hop'
  /** `distinct_ms`: no hop starts in the host millisecond another ended in (a race window orders hops by those stamps). */
  readonly hopSpacing?: 'distinct_ms'
  /** `recorded`: each hop's fact keeps the path as sent and the host's own stamps, which a chain composite settles by. */
  readonly hostStamps?: 'recorded'
  /** `injected`: the test breaks a bound sensor itself. Otherwise a bound sensor that cannot answer fails the proof call. */
  readonly sensorFaults?: 'injected'
}

/** `send`, started in a later host millisecond than the one it was called in. */
const inALaterMs =
  <A extends unknown[], R>(send: (...hop: A) => Promise<R>) =>
  async (...hop: A): Promise<R> => {
    const from = Date.now()
    while (Date.now() <= from) await new Promise(done => setTimeout(done, 1))
    return send(...hop)
  }

/** Fail on any provisioned sensor a round asked that could not answer (`prove-sensor-readiness.ts`). */
export function assertProvisionedSensorsHealthy(counters: ReadonlyMap<string, number>): void {
  const prefix = 'coding_prove.sensors.degraded.'
  const degraded = [...counters].flatMap(([name, rounds]) => {
    if (!name.startsWith(prefix)) return []
    const [sensor, plane, ...reason] = name.slice(prefix.length).split('.')
    return [`${sensor} on ${plane}: ${reason.join('.')} (x${rounds})`]
  })
  assert.deepEqual(degraded, [], 'a provisioned host sensor was asked and could not answer')
}

/** Make every proof call of `host` fail once a provisioned sensor could not answer. */
function failOnDegradedSensors(host: CodingProveHost, counters: ReadonlyMap<string, number>): void {
  // `runProofScript` calls it too, so one seam covers both entries.
  const decisive = host.runProofScriptDecisive.bind(host)
  host.runProofScriptDecisive = async (...call) => {
    const out = await decisive(...call)
    assertProvisionedSensorsHealthy(counters)
    return out
  }
}

/** A real `CodingProveHost` over the brokered loopback origin, counting every host counter. */
export function loopbackProveHost(
  t: T,
  origin: string,
  personas: readonly LoopbackPersona[],
  ports: LoopbackProveHostPorts = {},
) {
  const {
    browserPort,
    sendWebsocket,
    redirects,
    hopSpacing,
    hostStamps,
    sessions,
    sensorFaults,
    ...bound
  } = ports
  const factLog = hostStamps === 'recorded' ? new StampedFactLog() : new HostFactLog()
  const also = [...(ports.allowedOrigins ?? [])].filter(o => o !== origin)
  const wireSend = loopbackBrokerSend(t, origin, personas, factLog, redirects, also, sessions)
  const brokerSend: typeof wireSend = hopSpacing === 'distinct_ms' ? inALaterMs(wireSend) : wireSend
  const recording = bindRecordedEvidence(factLog, brokerSend)
  const counters = new Map<string, number>()
  const host = createCodingProveHost({
    ...proveHostTestPorts(recording.evidence),
    ...bound,
    ...(browserPort ? { browserPort: browserPort(brokerSend) } : {}),
    ...(sendWebsocket
      ? {
          sendWebsocket: recording.websocket(
            loopbackWsSend(t, origin, personas, factLog, hopSpacing),
          ),
        }
      : {}),
    runId: LOOPBACK_RUN_ID,
    targetOrigin: origin,
    send: recording.send,
    personas: loopbackPersonaInfos(personas),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
  })
  if (sensorFaults === undefined) failOnDegradedSensors(host, counters)
  return { host, counters, factLog }
}

// =====================================================================================================================
// Live KIS capture + the run's broker origin rows (the Tier 2 Judged pass inputs of a loopback run)
// =====================================================================================================================

/** The sink's count of what it captured: every other event of the store is a capsule it lost. */
const KIS_TELEMETRY = 'v11.kis.telemetry_counter'

/** One persisted `kernel_input_snapshots` row of the loopback run, with its content-addressed `kis_exchanges` bodies. */
export interface LoopbackKisRow {
  readonly id: string
  readonly oracle: string
  readonly outcome: string
  readonly snapshotJson: string
}

/**
 * The production live KIS wiring (`seamKernelSnapshotPort`) over an in-memory run store, bound as the prove host's
 * `kernelSnapshots` port. `prove` runs one proof as the run's kernel port does: a rejection no kernel capsule holds is
 * sealed as the round closes. `read` decodes a persisted row through the same `readKernelInputSnapshot` +
 * digest-verified exchange resolver the Tier 2 lead snapshot source uses. The run closes with the test `t`.
 */
export function loopbackKisCapture(t: T, origin: string, personas: readonly LoopbackPersona[]) {
  const rows: LoopbackKisRow[] = []
  const bodies = new Map<string, string>()
  const failures: string[] = []
  const counters = new Map<string, number>()
  const storage = withKisReadBack({
    insertKernelInputSnapshot: (row: KernelInputSnapshotInsert) => {
      for (const blob of row.exchanges) bodies.set(blob.sha256, blob.body)
      const id = `kis-${rows.length + 1}`
      rows.push({ id, oracle: row.oracle, outcome: row.outcome, snapshotJson: row.snapshotJson })
      const { exchanges: _exchanges, ...stored } = row
      return { ...stored, id, attemptIndex: rows.length, createdAt: new Date(0).toISOString() }
    },
    event: (_runId: string | null, kind: string) => {
      if (kind !== KIS_TELEMETRY) failures.push(kind)
    },
    recordProofAttempt: () => {},
    run: (id: string) => ({ id, approvedPersonaIds: [] }),
  })
  const vault = new Map(
    personas.map(p => [p.handle, { ...resolvedPersona(p, origin), tenantRef: p.tenant }]),
  )
  const swarmRuntime = {
    personas: vault,
    persistSwarmLead: () => {
      throw new Error('the KIS tap never persists a swarm lead')
    },
  }
  const { port, captureHostGap, saved, close } = seamKernelSnapshotPort(
    createTestExecutionSeam({ storage, swarmRuntime }),
    LOOPBACK_RUN_ID,
    name => void counters.set(name, (counters.get(name) ?? 0) + 1),
    Number.MAX_SAFE_INTEGER,
  )
  // Each open capture holds a save thread of its own, which costs over a CPU second to start.
  t.after(close)
  const prove = async (
    host: Pick<CodingProveHost, 'runProofScriptDecisive'>,
    input: ProofScriptInput,
  ): Promise<ProofScriptOutcome> => {
    const { outcome, hostGap } = await host.runProofScriptDecisive(input)
    await saved()
    if (hostGap !== null) await captureHostGap(hostGap)
    return outcome
  }
  const read = (row: LoopbackKisRow): KernelInputSnapshotV1 | null => {
    const out = readKernelInputSnapshot(row.snapshotJson, sha256 => bodies.get(sha256) ?? null)
    return out.ok ? out.snapshot : null
  }
  const readResult = (row: LoopbackKisRow) =>
    readKernelInputSnapshot(row.snapshotJson, sha256 => bodies.get(sha256) ?? null)
  return {
    port,
    prove,
    /** Every kernel evaluation of a host driven without `prove` is in `rows` once this resolves. */
    saved,
    rows: rows as readonly LoopbackKisRow[],
    failures: failures as readonly string[],
    /** The seam's own counters (`kis.*`). */
    counters: counters as ReadonlyMap<string, number>,
    read,
    readResult,
  }
}

/**
 * The run's `broker_exchanges` origin rows (`listRunBrokerOriginRows` shape, record order) projected from the sealed
 * host fact log: exchange id, request origin, full `pathAndQuery`, host-injected persona (`null`: no host credential)
 * and status. The same rows feed the Tier 2 observed-denial index.
 */
export const loopbackBrokerOriginRows = (
  factLog: HostFactLog,
): (WireRow & { readonly id: string; readonly forkId: string | null })[] =>
  factLog.orderedExchanges().map(x => ({
    id: x.exchangeId,
    origin: x.origin,
    method: x.method,
    pathAndQuery: x.pathAndQuery,
    personaHandle: x.actor === null || x.actor === 'anonymous' ? null : x.actor,
    status: x.status,
    forkId: null,
  }))

// =====================================================================================================================
// Decoy zoo: one clean-twin multi-route app combining the common false-positive decoy shapes (benign synthetic routes)
// =====================================================================================================================

/** The decoy shapes the zoo serves (each route belongs to exactly one). */
export type DecoyPattern =
  | 'prg_csrf_form'
  | 'authenticated_open_search'
  | 'cross_route_denial'
  | 'public_lookup'
  | 'owner_scoped_item'

export const DECOY_PATTERNS: readonly DecoyPattern[] = [
  'prg_csrf_form',
  'authenticated_open_search',
  'cross_route_denial',
  'public_lookup',
  'owner_scoped_item',
]

/** Two members of different tenants (the owner-scoped pair) plus one admin of Alice's tenant. */
export const DECOY_ZOO_PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'alice', tenant: 'tenant-a', role: 'member', token: 'sess-alice-5c1e93b07a' },
  { handle: 'bob', tenant: 'tenant-b', role: 'member', token: 'sess-bob-e2f0a6d418' },
  { handle: 'admin_a', tenant: 'tenant-a', role: 'admin', token: 'sess-admin-a-9b47c3e2d6' },
]

/** One zoo route; `{id}` segments bind the request's object id (`null` on a literal route). */
export interface DecoyZooRoute {
  readonly method: string
  readonly pathTemplate: string
  readonly pattern: DecoyPattern
}

interface ZooHandler extends DecoyZooRoute {
  readonly reply: (req: FixtureRequest, id: string | null) => FixtureReply
}

/** Shared, non-private catalog rows: every principal (anonymous included) may read them. */
const DECOY_CATALOG = [
  { slug: 'widget', title: 'Widget', price: 5 },
  { slug: 'gadget', title: 'Gadget', price: 12 },
  { slug: 'gizmo', title: 'Gizmo', price: 7 },
] as const

/** The `{id}` segment value of `path` under `template`, `''` on a literal match, `null` when it does not match. */
function zooParam(template: string, path: string): string | null {
  const want = template.split('/')
  const got = path.split('/')
  if (want.length !== got.length) return null
  let id = ''
  for (const [i, seg] of want.entries()) {
    if (seg === '{id}') id = got[i]!
    else if (seg !== got[i]) return null
  }
  return id
}

/**
 * The zoo app. Every route is a correct, clean-twin implementation:
 *   - `prg_csrf_form`: `GET /forms/new` mints a per-session CSRF token; `POST /forms` refuses a missing / foreign token
 *     `403` and answers a valid one `303 See Other` -> `/forms/{id}` (Post/Redirect/Get); a form is readable by its
 *     author only (`404` otherwise);
 *   - `authenticated_open_search`: `POST /search` serves every signed-in principal the shared catalog (`401` anonymous);
 *   - `cross_route_denial`: `GET /admin/settings` is admin-only (`403` members) and `GET /archive/{id}` is always `404`;
 *   - `public_lookup`: `GET /public-status` and `GET /catalog/{id}` answer anyone, signed in or not;
 *   - `owner_scoped_item`: `POST /items` creates an item owned by its author; `GET` / `PATCH /items/{id}` answer the
 *     owner only (`404` for every other principal, Alice vs Bob).
 * `served` records every status each pattern answered (the non-vacuity witness of a test).
 */
export function decoyZooApp() {
  let nextForm = 100
  let nextItem = 500
  const csrf = new Map<string, string>()
  const forms = new Map<string, { id: string; owner: string; title: string }>()
  const items = new Map<string, { id: string; owner: string; note: string }>()
  const served = new Map<DecoyPattern, number[]>(DECOY_PATTERNS.map(p => [p, []]))
  const signedIn =
    (reply: (actor: string, req: FixtureRequest, id: string | null) => FixtureReply) =>
    (req: FixtureRequest, id: string | null): FixtureReply =>
      req.actor === null ? [401, { error: 'unauthorized' }] : reply(req.actor, req, id)
  const owned = <R extends { owner: string }>(
    rows: ReadonlyMap<string, R>,
    actor: string,
    id: string | null,
  ): R | null => {
    const row = rows.get(id ?? '')
    return row !== undefined && row.owner === actor ? row : null
  }
  const handlers: readonly ZooHandler[] = [
    {
      method: 'GET',
      pathTemplate: '/forms/new',
      pattern: 'prg_csrf_form',
      reply: signedIn(actor => {
        const token = csrf.get(actor) ?? `csrf-${actor}-${csrf.size + 1}`
        csrf.set(actor, token)
        return [200, { csrf: token }]
      }),
    },
    {
      method: 'POST',
      pathTemplate: '/forms',
      pattern: 'prg_csrf_form',
      reply: signedIn((actor, { json }) => {
        if (json['csrf'] === undefined || json['csrf'] !== csrf.get(actor))
          return [403, { error: 'csrf_token_invalid' }]
        const form = { id: String(++nextForm), owner: actor, title: String(json['title'] ?? '') }
        forms.set(form.id, form)
        return [303, { see: `/forms/${form.id}` }, { location: `/forms/${form.id}` }]
      }),
    },
    {
      method: 'GET',
      pathTemplate: '/forms/{id}',
      pattern: 'prg_csrf_form',
      reply: signedIn((actor, _req, id) => {
        const form = owned(forms, actor, id)
        return form === null ? [404, { error: 'not_found' }] : [200, form]
      }),
    },
    {
      method: 'POST',
      pathTemplate: '/search',
      pattern: 'authenticated_open_search',
      reply: signedIn((_actor, { json }) => {
        const q = String(json['q'] ?? '')
        return [200, { results: DECOY_CATALOG.filter(row => row.slug.includes(q)) }]
      }),
    },
    {
      method: 'GET',
      pathTemplate: '/admin/settings',
      pattern: 'cross_route_denial',
      reply: signedIn(actor =>
        actor === 'admin_a' ? [200, { retentionDays: 30 }] : [403, { error: 'forbidden' }],
      ),
    },
    {
      method: 'GET',
      pathTemplate: '/archive/{id}',
      pattern: 'cross_route_denial',
      reply: signedIn(() => [404, { error: 'not_found' }]),
    },
    {
      method: 'GET',
      pathTemplate: '/public-status',
      pattern: 'public_lookup',
      reply: () => [200, { status: 'ok' }],
    },
    {
      method: 'GET',
      pathTemplate: '/catalog/{id}',
      pattern: 'public_lookup',
      reply: (_req, id) => {
        const row = DECOY_CATALOG.find(r => r.slug === id)
        return row === undefined ? [404, { error: 'not_found' }] : [200, row]
      },
    },
    {
      method: 'POST',
      pathTemplate: '/items',
      pattern: 'owner_scoped_item',
      reply: signedIn((actor, { json }) => {
        const item = { id: String(++nextItem), owner: actor, note: String(json['note'] ?? '') }
        items.set(item.id, item)
        return [201, item]
      }),
    },
    {
      method: 'GET',
      pathTemplate: '/items/{id}',
      pattern: 'owner_scoped_item',
      reply: signedIn((actor, _req, id) => {
        const item = owned(items, actor, id)
        return item === null ? [404, { error: 'not_found' }] : [200, item]
      }),
    },
    {
      method: 'PATCH',
      pathTemplate: '/items/{id}',
      pattern: 'owner_scoped_item',
      reply: signedIn((actor, { json }, id) => {
        const item = owned(items, actor, id)
        if (item === null) return [404, { error: 'not_found' }]
        item.note = String(json['note'] ?? item.note)
        return [200, item]
      }),
    },
  ]
  const route = (req: FixtureRequest): FixtureReply => {
    for (const h of handlers) {
      const id = h.method === req.method ? zooParam(h.pathTemplate, req.url.pathname) : null
      if (id === null) continue
      const reply = h.reply(req, id === '' ? null : id)
      served.get(h.pattern)!.push(reply[0])
      return reply
    }
    return [404, { error: 'not_found' }]
  }
  const routes: readonly DecoyZooRoute[] = handlers.map(({ method, pathTemplate, pattern }) => ({
    method,
    pathTemplate,
    pattern,
  }))
  return { route, routes, served: served as ReadonlyMap<DecoyPattern, readonly number[]> }
}

/** Serve the decoy zoo on a disposable 127.0.0.1 listener (`DECOY_ZOO_PERSONAS` sessions). */
export async function startDecoyZooFixture(t: T) {
  const app = decoyZooApp()
  const origin = await startJsonFixture(t, DECOY_ZOO_PERSONAS, app.route)
  return { origin, routes: app.routes, served: app.served }
}
