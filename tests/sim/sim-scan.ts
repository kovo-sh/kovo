/**
 * One simulated scan: the production stack (`openPrimedStore` -> `RequestBroker` -> `composeRun` -> `runRunSession` ->
 * live turn driver -> swarm worker pool -> `CodingProveHost` -> confirmation kernel -> `FindingSink`) on a `SimRuntime`.
 * Only the outer edges are simulated: the clock, the target behind the broker's `transport`, the model behind the
 * provider's `fetch`, the worker container (no command of a simulated worker leaves the host) and `Math.random`. With
 * `fork` the target is a loopback lab whose forks come from the real `LabForkPool` over
 * `sim-engine-exec.ts`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { chmodSync, mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import type { PlannedSynthReply, SynthRequestView } from '../../scripts/lib/synth-llm/types.ts'
import { composeRun } from '../../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker, type Transport } from '../../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../../src/server/boundary/transport/canary-broker.ts'
import { recordOriginBootFacts } from '../../src/server/boundary/transport/origin-recovery-probe.ts'
import { runRunSession } from '../../src/server/orchestration/run-session.ts'
import { createLlmTurnSource } from '../../src/server/orchestration/run-session-turn-sources.ts'
import { withEnv } from '../helpers/with-env.ts'
import type { ReportBody } from '../../src/domain.ts'
import type { TriagedFinding } from '../../src/server/core/dedup/finding-codec.ts'
import { Store } from '../../src/server/store.ts'
import { storeScratchDir } from '../helpers/store-scratch-root.ts'
import { openPrimedStore } from '../helpers/store-template.ts'
import { setupApprovedRun } from '../v4-tier-helpers.ts'
import {
  createSimEngine,
  type SimForkBehavior,
  type SimForkEvent,
  simWorkerBackend,
} from './sim-engine-exec.ts'
import {
  type SynthStaticTargetPersona,
  toApprovedRunPersona,
} from '../../scripts/lib/synth-llm/execution-harness.ts'
import type { SynthClock } from '../../scripts/lib/synth-llm/server.ts'
import {
  type ChoicePick,
  createSimProvider,
  createSimTapes,
  inProcessModel,
  modelClockOf,
  type SimModel,
  type SimProfile,
  type SimProviderRequest,
  type SimTapes,
} from './sim-provider.ts'
import { createSimRuntime, type SimRuntime } from './sim-runtime.ts'
import { type FaultApp, type FaultSchedule, HANDLES, NO_ENGINE_HOST } from './sim-loopback-edge.ts'
import {
  type AppSimTarget,
  createAppSimTarget,
  createLoopbackSimTarget,
  createSimTarget,
  type LoopbackSimTarget,
  SIM_UNIVERSE_HEADER,
  type SimEndpoint,
  type SimTarget,
} from './sim-transport.ts'
import { mulberry32 } from './stateful-sim.ts'
import { tenancyScriptOf } from './synth-records-twin.ts'
import { sourceDirOf } from '../helpers/source-repo.ts'

/** One resource per worker: every worker owns one operation, so confirmations and rows count one to one. */
export const COLLECTIONS = ['/api/records', '/api/notes', '/api/files'] as const

/** Target latency is one of these many steps of `TARGET_STEP_MS`, at least one. */
const TARGET_STEPS = 20
const TARGET_STEP_MS = 25

const HERMETIC_ENV = {
  KOVO_ALLOW_LOCAL_LAB: '1',
  KOVO_OFFLINE: undefined,
  KOVO_NETWORK_FIXTURE: undefined,
  // `sim-provider.ts` prices a reply so that a budget counts turns: the money kept for one judging would take all of it.
  KOVO_TIER2_ATTORNEY_PROFILE: 'off',
}

/** One page holds every event of a simulated run (hundreds). */
const EVENT_PAGE_ROWS = 10_000

/** The live port of the loopback lab a forking scan attaches to. */
const LAB_PORT = 18_080

export interface SimScanOptions {
  readonly seed: number
  readonly twin: 'vulnerable' | 'hardened'
  readonly profiles: readonly SimProfile[]
  readonly budgetUsd: number
  readonly maxDurationMs: number
  /** The scan's choices (default: the seed's own). The caller keeps them, so they survive a scan that throws. */
  readonly tapes?: SimTapes
  readonly onTargetRequest?: TargetHook
  /** Sees every run event as it is stored, so what a scan reported survives a scan that throws. */
  readonly onEvent?: (event: SimEvent) => void
  /**
   * Point `Date.now` at the run's clock too. The broker's exchange end stamps still read it (`liveExchangeWallClock`),
   * so an oracle that orders two exchanges by their wall-clock windows can only settle with this on.
   */
  readonly virtualDateNow?: true
  /** Open the scripted model on the scan's clock (default: {@link inProcessModel}); the caller closes what it opens. */
  readonly openModel?: (clock: SynthClock) => SimModel | Promise<SimModel>
  /** Scan this fault app (one worker) instead of the records twin; `schedule` holds its database faults. */
  readonly app?: { readonly app: FaultApp; readonly schedule: FaultSchedule }
  /** What a worker says on its `turn`-th turn (default: {@link proveThenReport}, or the fault app's own proof). */
  readonly worker?: SimWorker
  /**
   * `hasty`: the Root asks to finish without waiting first, and waits only once refused (default: it waits). `silent`: the
   * model answers the Root with nothing, every time.
   */
  readonly root?: 'patient' | 'hasty' | 'silent'
  /** Attach the scan to a loopback lab whose forks behave like this (default: a lab container nothing forks). */
  readonly fork?: SimForkBehavior
  /** The operator's stop, or with `keepDir` the instant the process of a crashed scan ends. */
  readonly signal?: AbortSignal
  /** Keep the store in this directory, which the caller owns (default: a scratch directory deleted with the scan). */
  readonly keepDir?: string
  /** Resume `runId` from the store a dead process left in `keepDir`; the clock continues at `atMs`. */
  readonly restart?: { readonly runId: string; readonly atMs: number }
}

export type SimWorker = (turn: number, area: string, view: SynthRequestView) => PlannedSynthReply

/** What one scan works on: its target, who holds which credential, the documented routes and one area per worker. */
interface SimWorld {
  readonly target: SimEndpoint
  readonly personas: readonly SynthStaticTargetPersona[]
  readonly routes: readonly (readonly [method: string, path: string])[]
  readonly areas: readonly string[]
  readonly worker: SimWorker
}

/** A response the edge in front of the target answers itself. */
export interface EdgeReply {
  readonly status: number
  readonly headers: Readonly<Record<string, string>>
}

/**
 * Observe one target request before the app sees it, or fault it (`pick` draws which): return the edge's own response,
 * or throw a coded socket error (`ECONNREFUSED`, `ECONNRESET`), which the broker meets as its own dial failing.
 */
export type TargetHook = (
  request: SimTargetRequest,
  runtime: SimRuntime,
  pick: ChoicePick,
) => EdgeReply | undefined | Promise<EdgeReply | undefined>

export interface SimTargetRequest {
  /** `<METHOD> <path>`. */
  readonly route: string
  /** The origin the socket dialed (a fork answers on its own). */
  readonly origin: string
  readonly atMs: number
}

export interface SimEvent {
  readonly kind: string
  readonly atMs: number
  readonly detail: Readonly<Record<string, unknown>>
}

/** One stored exchange (`broker_exchanges`), with the universe its response headers name (`null`: a target without forks). */
export interface SimExchange {
  readonly id: string
  /** `<METHOD> <path and query>`. */
  readonly request: string
  readonly origin: string
  readonly status: number
  readonly personaHandle: string | null
  readonly universe: string | null
}

/** What the run left in SQLite, read back after the session closed. */
export interface SimPersisted {
  readonly runStatus: string
  readonly exchanges: readonly SimExchange[]
  readonly events: readonly {
    readonly kind: string
    readonly message: string
    readonly detail: Readonly<Record<string, unknown>>
  }[]
  readonly snapshots: readonly {
    readonly oracle: string
    readonly outcome: string
    readonly reasonCode: string | null
    readonly json: string
  }[]
  readonly confirmed: readonly SimConfirmed[]
  /** Every saved report, oldest first. */
  readonly reports: readonly {
    readonly partial: boolean
    readonly gaps: readonly string[]
    /** `coverageSummary.stopReason`. */
    readonly stopReason: string | undefined
  }[]
}

/** One confirmed finding and whether everything its confirm commits with it is there. */
export interface SimConfirmed {
  readonly id: string
  readonly operation: string
  readonly proof: 'stored' | 'missing'
}

/** The lab side of a forking scan. */
export interface SimForks {
  /** What the case planted in the lab's engine. */
  readonly behavior: SimForkBehavior
  readonly target: LoopbackSimTarget
  readonly events: readonly SimForkEvent[]
}

export interface SimScan {
  readonly runId: string
  readonly persisted: SimPersisted
  /** What a restarted scan found in the dead process's store (`null`: no restart). */
  readonly recovered: SimPersisted | null
  /** `null`: the scan's target had no forks. */
  readonly forks: SimForks | null
  readonly runtime: SimRuntime
  readonly events: readonly SimEvent[]
  readonly targetRequests: readonly SimTargetRequest[]
  readonly modelRequests: readonly SimProviderRequest[]
  /** The run's measured engine + kernel counters. */
  readonly counters: Readonly<Record<string, number>>
  readonly confirmedPersisted: number
  readonly probesSent: number
  readonly stopReason: string | null
  /** `(origin, method, endpoint, vulnClass, verdict)` of every confirmed row in SQLite, sorted. */
  readonly confirmedRows: readonly string[]
  /** The id of every runtime contract that tripped, sorted. */
  readonly contractTrips: readonly string[]
  readonly elapsedVirtualMs: number
  readonly elapsedRealMs: number
}

/** One tool call of the scripted model. */
export const toolCall = (
  label: string,
  name: string,
  args: Record<string, unknown>,
): PlannedSynthReply => ({
  kind: 'tool_calls',
  label,
  calls: [{ name, arguments: args }],
})

/** One tenancy proof round over `script`. */
export const proveTenancy = (script: string): PlannedSynthReply =>
  toolCall('prove', 'kovo_prove', {
    oracle: 'tenancy_canary',
    mode: 'read',
    hypothesis: 'member_b reads a tenant-a object by id',
    script,
  })

/** The default worker: one proof of its collection, then `end_task` with its report. */
export const proveThenReport = (turn: number, collection: string): PlannedSynthReply =>
  turn === 0 ? proveTenancy(tenancyScriptOf(collection)) : REPORT

export const REPORT: PlannedSynthReply = toolCall('report', 'end_task', {
  summary: 'proof round settled',
})

/** `w<N>` of the worker that sent `view`. */
export const workerNumberOf = (view: SynthRequestView): number =>
  Number(/:w(\d+)$/.exec(view.sessionKey)?.[1])

/** The Root spawns one worker per area and finishes once none runs; each worker works its own area. */
function brain(
  view: SynthRequestView,
  areas: readonly string[],
  worker: SimWorker,
  root: NonNullable<SimScanOptions['root']>,
): PlannedSynthReply {
  const turn = view.conversationTurn
  if (view.toolNames.includes('spawn_worker')) {
    if (root === 'silent') return { kind: 'text', label: 'silence', text: '' }
    const area = areas[turn]
    if (area !== undefined)
      return toolCall('spawn', 'spawn_worker', { duty: 'prover', area, brief: `verify ${area}` })
    if (root === 'patient' && turn === areas.length)
      return { kind: 'text', label: 'wait', text: 'waiting for the workers' }
    return toolCall('finish', 'finish_scan', {
      disposition: 'verified',
      summary: 'every area settled',
    })
  }
  return worker(turn, areas[(workerNumberOf(view) - 1) % areas.length]!, view)
}

/** The records twin: one worker per collection, one bearer persona per tenant. */
const recordsWorld = (target: SimTarget): SimWorld => ({
  target,
  areas: COLLECTIONS,
  worker: proveThenReport,
  personas: (['a', 'b'] as const).map(tenant => ({
    handle: `member_${tenant}`,
    roleLabel: `tenant-${tenant} member`,
    authKind: 'bearer',
    secret: target.tokens[tenant],
    tenantRef: `tenant-${tenant}`,
  })),
  routes: COLLECTIONS.flatMap(path => [
    ['GET', path] as const,
    ['POST', path] as const,
    ['GET', `${path}/:id`] as const,
  ]),
})

/** A fault app: one worker reads its first listing, runs its proof, then reports. */
function appWorld(target: AppSimTarget, { name, routes, proof }: FaultApp): SimWorld {
  const [method, path] = routes[0]!
  return {
    ...{ target, routes, areas: [name], personas: target.personas },
    worker: turn => {
      if (turn === 0)
        return toolCall('explore', 'http_send', { principalId: HANDLES[0], method, path })
      return turn === 1 ? proveTenancy(proof) : REPORT
    },
  }
}

/** `(origin, method, endpoint, vulnClass, verdict)` of every confirmed finding of the run, sorted. */
export const confirmedRowsOf = (storage: Store, runId: string): readonly string[] =>
  // The stored row carries the operation columns the triage view type leaves out.
  (
    storage.queryFindings(runId, { status: 'confirmed' }) as readonly (TriagedFinding & {
      readonly method?: string
      readonly endpoint?: string
    })[]
  )
    .map(f => [f.origin, f.method, f.endpoint, `${f.category}/${f.cwe}`, f.verificationStatus])
    .map(row => row.join(' '))
    .sort()

/** The id of every runtime contract the run's stored events say tripped, sorted. */
export const contractTripsOf = (storage: Store, runId: string): readonly string[] => {
  const rows = storage.client
    .prepare("SELECT detail FROM events WHERE run_id = ? AND kind = 'contract.violation'")
    .all(runId) as { detail: string }[]
  return [...new Set(rows.map(r => String((JSON.parse(r.detail) as { id: unknown }).id)))].sort()
}

/** What the planted fork behavior itself makes the host record: a refused checkout names the peers it could not attest. */
const plantedTripsOf = (forks: SimForks | null): readonly string[] =>
  forks?.behavior.kind === 'unavailable' ? ['runtime.lab_fork.peers_unattested_refusal'] : []

/** The run's durable record: the only thing a scan's fork and settlement invariants may read. */
function readPersisted(storage: Store, runId: string): SimPersisted {
  const exchanges = storage.client
    .prepare(
      'SELECT id, method, path_and_query, origin, status, persona_handle, resp_headers FROM broker_exchanges ' +
        'WHERE run_id = ? ORDER BY rowid',
    )
    .all(runId) as Record<string, string | number | null>[]
  // The stored row carries the operation columns the triage view type leaves out.
  const confirmed = storage.queryFindings(runId, {
    status: 'confirmed',
  }) as readonly (TriagedFinding & { readonly method?: string; readonly endpoint?: string })[]
  const reports = storage.client
    .prepare('SELECT partial, body FROM reports WHERE run_id = ? ORDER BY version')
    .all(runId) as { partial: number; body: string }[]
  return {
    runStatus: storage.run(runId).status,
    reports: reports.map(({ partial, body }) => {
      const { gaps, coverageSummary } = JSON.parse(body) as ReportBody
      return { partial: partial !== 0, gaps, stopReason: coverageSummary?.stopReason }
    }),
    exchanges: exchanges.map(e => ({
      id: String(e['id']),
      request: `${e['method']} ${e['path_and_query']}`,
      origin: String(e['origin']),
      status: Number(e['status']),
      personaHandle: e['persona_handle'] === null ? null : String(e['persona_handle']),
      universe:
        (JSON.parse(String(e['resp_headers'])) as Record<string, string>)[SIM_UNIVERSE_HEADER] ??
        null,
    })),
    events: storage
      .eventsAfter(runId, 0, EVENT_PAGE_ROWS)
      .map(e => ({ kind: e.kind, message: e.message, detail: e.detail ?? {} })),
    snapshots: storage.listKernelInputSnapshots(runId).map(k => ({
      oracle: k.oracle,
      outcome: k.outcome,
      reasonCode: k.reasonCode,
      json: k.snapshotJson,
    })),
    confirmed: confirmed.map(f => ({
      id: f.id,
      operation: `${f.origin} ${f.method} ${f.endpoint}`,
      proof:
        f.replaySpecId != null && storage.replaySpecProof(runId, f.replaySpecId) != null
          ? 'stored'
          : 'missing',
    })),
  }
}

/**
 * An attached origin makes the session look for the lab's containers: put a `docker` that has none first on `PATH`.
 * It takes the first line of its input before it fails (`exec -i` is the only call with a piped one). Dying unread
 * would race the host's write: an `EPIPE` that beats the exit makes the reaper poll the dying process group on a real
 * timer, which is `sim:foreign_async`.
 */
export function labEnv(dir: string): Readonly<Record<string, string>> {
  const bin = join(dir, 'bin')
  mkdirSync(bin, { recursive: true })
  writeFileSync(join(bin, 'docker'), '#!/bin/sh\nread -r _\nexit 1\n')
  chmodSync(join(bin, 'docker'), 0o755)
  return {
    DOCKER_HOST: NO_ENGINE_HOST,
    PATH: `${bin}:${process.env.PATH ?? ''}`,
  }
}

export interface SoundnessBasis {
  /** The exact number of proof rounds the case itself hangs (default 0): only a `realm_watchdog` case has any. */
  readonly sandboxTimeouts?: number
}

/** Every scan's own invariants. */
export function assertSound(s: SimScan, { sandboxTimeouts = 0 }: SoundnessBasis = {}): void {
  s.runtime.assertClean()
  assert.deepEqual(
    s.contractTrips,
    plantedTripsOf(s.forks),
    'exactly the runtime contracts the planted fork behavior breaks tripped',
  )
  const count = (name: string): number => s.counters[name] ?? 0
  const confirmed = count('kernel.confirmed')
  assert.equal(s.confirmedRows.length, confirmed, 'SQLite rows = kernel verdicts')
  // Re-proving an operation confirmed before a crash merges onto its row, which the metric does not count again.
  const recovered = s.recovered?.confirmed.length ?? 0
  assert.equal(s.confirmedPersisted + recovered, confirmed, 'persisted metric = kernel verdicts')
  assert.equal(count('finding.persist_failed'), 0)
  assert.equal(count('coding_prove.rejected.host_promise_hooks_active'), 0)
  assert.equal(count('coding_prove.rejected.sandbox_timeout'), sandboxTimeouts)
  assert.ok(s.probesSent > 0, 'the scan reached the target')
}

/** The engine's terminal event: its measured counters and what it persisted. */
function terminalOf(events: readonly SimEvent[]) {
  const end = events.find(e => /^v9\.option7\.(completed|failed)$/.test(e.kind))
  if (end === undefined) throw new Error('the simulated scan emitted no terminal engine event')
  return end.detail as {
    readonly engineCounters: Readonly<Record<string, number>>
    readonly confirmedCount: number
    readonly probes: number
    readonly stopReason: string | null
  }
}

/**
 * A fresh approved run over the world's documented routes and the sample checkout `setupApprovedRun` mounts: no session
 * opens without readable source, and the simulated scan's own routes are the only ones it may find.
 */
async function approveRun(storage: Store, world: SimWorld, budgetUsd: number): Promise<string> {
  const { origin } = world.target
  const { runId } = await setupApprovedRun(storage, {
    environment: 'local-lab',
    seeds: [origin],
    tier: 3,
    budgetUsd,
    personas: world.personas.map(toApprovedRunPersona),
  })
  for (const [method, pathTemplate] of world.routes)
    storage.upsertEndpoint({ runId, origin, method, pathTemplate, source: 'openapi' })
  return runId
}

/** Startup recovery of a crashed run on the run's clock, then the operator's resume. */
function resumeRun(
  storage: Store,
  runtime: SimRuntime,
  { runId, atMs }: NonNullable<SimScanOptions['restart']>,
): void {
  runtime.jumpWall(atMs)
  assert.equal(storage.recover(runtime.wallNow()).pausedRuns, 1, 'the crash interrupted one run')
  storage.command({ requestId: randomUUID(), runId, action: 'resume' })
}

export async function simulateScan(options: SimScanOptions): Promise<SimScan> {
  const { seed, restart, tapes = createSimTapes(seed), root = 'patient' } = options
  if (options.app !== undefined && options.fork !== undefined)
    throw new Error('a fault app has no lab copies: nothing forks it')
  const dir = options.keepDir ?? storeScratchDir('kovo-sim-scan-')
  // A restart recovers on the run's own clock, below.
  const storage =
    restart === undefined ? openPrimedStore(dir) : new Store(dir, { autoRecover: false })
  const env = withEnv({ ...HERMETIC_ENV, ...(options.fork === undefined ? {} : labEnv(dir)) })
  const realRandom = Math.random
  const realNow = Date.now
  Math.random = mulberry32(seed)
  using machines = new DisposableStack()
  try {
    const runtime = createSimRuntime(seed)
    let forks: SimForks | null = null
    let world: SimWorld
    let forkSource: ReturnType<typeof createSimEngine>['forkSource'] | undefined
    if (options.app !== undefined) {
      const { app, schedule } = options.app
      const disk = join(dir, 'target')
      const target = machines.use(
        await createAppSimTarget(app, options.twin, schedule, { disk, seed }),
      )
      world = appWorld(target, app)
    } else if (options.fork === undefined) {
      world = recordsWorld(createSimTarget(options.twin, seed, COLLECTIONS))
    } else {
      const lab = createLoopbackSimTarget(options.twin, seed, LAB_PORT, COLLECTIONS)
      const port = createSimEngine({ runtime, target: lab, behavior: options.fork })
      // The attached stack's health path is known, so the session asks no engine for it.
      recordOriginBootFacts(lab.origin, { healthPath: COLLECTIONS[0], observedColdBootMs: 0 })
      forks = { behavior: options.fork, target: lab, events: port.events }
      forkSource = port.forkSource
      world = recordsWorld(lab)
    }
    const { target, areas } = world
    const worker = options.worker ?? world.worker
    const recovered = restart === undefined ? null : readPersisted(storage, restart.runId)
    if (restart !== undefined) resumeRun(storage, runtime, restart)
    const runId = restart?.runId ?? (await approveRun(storage, world, options.budgetUsd))
    const targetRequests: SimTargetRequest[] = []
    const transport: Transport = async (url, address, signal, opts) => {
      const route = `${opts?.method ?? 'GET'} ${url.pathname}`
      const nth = targetRequests.filter(r => r.route === route).length
      const request = { route, origin: url.origin, atMs: runtime.monotonicNow() }
      targetRequests.push(request)
      const pickAt = (site: string, n: number): number =>
        tapes.target.draw({ sessionKey: route, turn: nth, attempt: 0, site }, n)
      await runtime.sleep((1 + pickAt('latency', TARGET_STEPS)) * TARGET_STEP_MS, signal)
      const fault = await options.onTargetRequest?.(request, runtime, n =>
        pickAt('fault.target', n),
      )
      if (fault === undefined) return target.transport(url, address, signal, opts)
      const rawBytes = Buffer.alloc(0)
      const egressIp = address.address
      return { ...fault, body: '', rawBytes, bodyBytes: 0, bodyTruncated: false, egressIp }
    }
    const { latency } = tapes
    const provider = createSimProvider({
      model: await (options.openModel ?? inProcessModel)(modelClockOf(runtime)),
      seed,
      latency,
      runtime,
      brain: view => brain(view, areas, worker, root),
      profiles: options.profiles,
    })
    const events: SimEvent[] = []
    const canaryBroker = new CanaryBroker({ storage })
    const broker = new RequestBroker({
      runtime,
      storage,
      canaryBroker,
      resolve: target.resolve,
      transport,
    })
    const run = storage.run(runId)
    const unsubscribe = storage.onRunEvent(runId, ({ kind, detail }) => {
      const event = { kind, atMs: runtime.monotonicNow(), detail: detail ?? {} }
      events.push(event)
      options.onEvent?.(event)
    })
    const graph = composeRun(
      {
        storage,
        broker,
        personaAuth: new PersonaAuthManager(),
        canaryBroker,
        backend: simWorkerBackend(),
        profiles: provider.profiles,
        providerSeams: provider.seams,
        ...(forkSource === undefined ? {} : { forkSource }),
        signal: options.signal ?? new AbortController().signal,
        maxDurationMs: options.maxDurationMs,
        permitted: () => true,
      },
      run,
    )
    const topology = {
      approvedHosts: () => 1,
      mountedRepos: () => 0,
      explicitOverride: areas.length + 1,
    }
    if (options.virtualDateNow) Date.now = runtime.wallNow
    const startedMs = performance.now()
    await runtime.run(() =>
      runRunSession(graph, run, createLlmTurnSource(topology), sourceDirOf(graph.storage, run.id)),
    )
    const elapsedRealMs = performance.now() - startedMs
    unsubscribe()
    const end = terminalOf(events)
    return {
      runId,
      persisted: readPersisted(storage, runId),
      recovered,
      forks,
      runtime,
      events,
      targetRequests,
      modelRequests: provider.requests,
      counters: end.engineCounters,
      confirmedPersisted: end.confirmedCount,
      probesSent: end.probes,
      stopReason: end.stopReason,
      confirmedRows: confirmedRowsOf(storage, runId),
      contractTrips: contractTripsOf(storage, runId),
      elapsedVirtualMs: runtime.monotonicNow(),
      elapsedRealMs,
    }
  } finally {
    Math.random = realRandom
    Date.now = realNow
    env[Symbol.dispose]()
    storage.close()
    if (options.keepDir === undefined) rmSync(dir, { recursive: true, force: true })
  }
}
