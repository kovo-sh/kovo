/**
 * Real-broker persona custody lab (Rung-1, in-process, no network): one real `RequestBroker` over a real primed
 * `Store` (events persisted on a real run row), a table-driven `transport` (the only faked edge: the target app's
 * wire answers), and an injectable clock offset for cooldown control. Custody, the session sentinel, liveness
 * probes, death attribution and quarantine all run their production code through `executeHttp`.
 */
import { liveRuntimeAtWall, type VirtualHostRuntime } from './virtual-host-runtime.ts'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import type { ResolvedPersona } from '../../src/server/boundary/custody/vault.ts'
import type { Grant, PublicAddress } from '../../src/server/boundary/transport/broker.ts'
import type {
  BrokerHttpRequest,
  BrokerReauthHandler,
} from '../../src/server/boundary/transport/broker-types.ts'
import type { JarIsolationScope } from '../../src/server/boundary/transport/broker-jar-key.ts'
import type { MintIsolatedSessionHandler } from '../../src/server/broker-session-isolation.ts'
import { openPrimedStore } from './store-template.ts'
import { SealedRunBroker } from './sealed-run-broker.ts'
import { mountSourceRepo } from './source-repo.ts'

export const LAB_ORIGIN = 'https://app.persona-lab.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }

/** One request the app answered: method, path + exact query, and the credentials it carried. */
export interface LabWireRequest {
  readonly method: string
  readonly pathname: string
  readonly pathAndQuery: string
  readonly cookie: string
  readonly authorization: string
}

export interface LabWireReply {
  readonly status: number
  readonly headers?: Record<string, string>
  readonly body?: string
}

/** A hand-built (vault-free) grant persona: cookie or bearer carrier on the lab origin. */
export function labPersona(
  handle: string,
  authKind: 'cookie' | 'bearer',
  secret: string,
): ResolvedPersona {
  return {
    ...{ id: `p_${handle}`, handle, roleLabel: handle, originAllowlist: [LAB_ORIGIN] },
    ...{ authKind, headerName: null, secret, canaryMarkers: [] },
  }
}

/**
 * Request fields beyond the persona route. `jarIsolation: 'isolated'` is the guarded browser hop's scope (no session
 * label, no CSRF bind: the broker's `unbound` jar policy), so the hop carries the persona's vault custody only.
 */
export type LabSendExtras = Partial<
  Omit<
    BrokerHttpRequest,
    'origin' | 'persona' | 'runId' | 'assignmentId' | 'method' | 'pathAndQuery'
  >
> &
  JarIsolationScope

export function personaBrokerLab(
  t: TestContext,
  opts: {
    readonly personas: readonly ResolvedPersona[]
    /** The app: answers every wire request (persona sends, liveness probes, anonymous controls). */
    readonly route: (req: LabWireRequest) => LabWireReply | Promise<LabWireReply>
    readonly reauth?: BrokerReauthHandler
    /** Isolated (`session`-labelled) round logins; absent = the broker has no isolated minter. */
    readonly mintIsolatedSession?: MintIsolatedSessionHandler
    /** The clock of every wait and of a send's time limit, moved by the sends themselves; absent = real time. */
    readonly clock?: VirtualHostRuntime
  },
) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-persona-broker-lab-'))
  const storage = openPrimedStore(dir)
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Persona broker lab',
    seeds: [LAB_ORIGIN],
  })
  mountSourceRepo(dir, projectId)
  const { id: runId } = storage.createRun({
    ...{ requestId: randomUUID(), projectId, goal: 'persona custody' },
    ...{ capabilityTier: 3, budgetUsd: 1, budgetRequests: 1_000, maxRpsPerOrigin: 50 },
    ...{ workerConcurrency: 1, workerMaxTurns: 1 },
  })
  const { clock } = opts
  let offsetMs = 0
  const wire: LabWireRequest[] = []
  const broker = new SealedRunBroker({
    storage,
    resolve: async () => [PUBLIC_ADDR],
    runtime: clock ?? liveRuntimeAtWall(() => Date.now() + offsetMs),
    ...(opts.reauth ? { reauth: opts.reauth } : {}),
    ...(opts.mintIsolatedSession ? { mintIsolatedSession: opts.mintIsolatedSession } : {}),
    transport: async (url, _address, _signal, options) => {
      const headers = options?.headers ?? {}
      const header = (name: string) =>
        Object.entries(headers).find(([k]) => k.toLowerCase() === name)?.[1] ?? ''
      const req: LabWireRequest = {
        method: options?.method ?? 'GET',
        pathname: url.pathname,
        pathAndQuery: `${url.pathname}${url.search}`,
        cookie: header('cookie'),
        authorization: header('authorization'),
      }
      wire.push(req)
      const reply = await opts.route(req)
      return {
        status: reply.status,
        headers: { 'content-type': 'application/json', ...reply.headers },
        body: reply.body ?? '{}',
      }
    },
  })
  const grant: Grant = {
    origin: LAB_ORIGIN,
    tier: 3,
    allowLocalLab: false,
    maxRpsPerOrigin: 50,
    canRead: o => o === LAB_ORIGIN,
    audit: () => {},
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    personas: new Map(opts.personas.map(p => [p.handle, p])),
  }
  t.after(() => {
    broker.disposeRun(runId)
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const send = async (
    persona: string,
    method: BrokerHttpRequest['method'],
    pathAndQuery: string,
    extras: LabSendExtras = {},
  ) => {
    let pending = true
    const answer = broker.executeHttp(
      {
        ...{ origin: LAB_ORIGIN, persona, runId, assignmentId: 'a1', method, pathAndQuery },
        ...{
          hopCustody: 'host_choreography' as const,
          egress: { plane: 'script_http', roundId: null } as const,
          ...extras,
        },
      },
      grant,
      clock ? clock.deadline(5_000).signal : AbortSignal.timeout(5_000),
    )
    const settled = () => void (pending = false)
    answer.then(settled, settled)
    while (clock && pending) await clock.advance(1)
    return await answer
  }
  const events = (kind: string) =>
    storage
      .eventsAfter(runId, 0, 10_000)
      .filter(e => e.kind === kind)
      .map(e => ({ kind: e.kind, detail: e.detail as Record<string, unknown> }))
  return {
    broker,
    storage,
    projectId,
    runId,
    wire,
    send,
    events,
    count: (kind: string) => events(kind).length,
    find: (kind: string) => events(kind)[0],
    /** Advance the broker clock (custody cooldowns, fence intervals) without waiting. */
    advance: (ms: number) => (clock ? clock.jumpWall(ms) : void (offsetMs += ms)),
    /** Wire position marker for {@link credentialedSince}. */
    mark: () => wire.length,
    /** Paths the app saw carrying a credential from `mark` on (persona sends + probes, never anonymous controls). */
    credentialedSince: (mark: number) =>
      wire.slice(mark).flatMap(r => (r.cookie || r.authorization ? [r.pathAndQuery] : [])),
  }
}

/** Let the wall clock tick so response-observed custody stamps strictly precede the next send. */
export const tick = () => new Promise<void>(resolve => setTimeout(resolve, 2))

/** The broker's route-circuit template key of a lab route (`origin \0 path \0 METHOD`). */
export const labTemplate = (path: string, method = 'GET') => `${LAB_ORIGIN}\0${path}\0${method}`
