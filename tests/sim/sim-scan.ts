/**
 * One simulated scan: the production stack (`openPrimedStore` -> `RequestBroker` -> `composeRun` -> `runRunSession` ->
 * live turn driver -> swarm worker pool -> `CodingProveHost` -> confirmation kernel -> `FindingSink`) on a `SimRuntime`.
 * Only the outer edges are simulated: the clock, the target behind the broker's `transport`, the model behind the
 * provider's `fetch`, the worker container (no command of a simulated worker leaves the host) and `Math.random`.
 */
import { mkdtempSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import type { PlannedSynthReply, SynthRequestView } from '../../scripts/lib/synth-llm/types.ts'
import { composeRun } from '../../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker, type Transport } from '../../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../../src/server/boundary/transport/canary-broker.ts'
import { createCodingSwarmEngine } from '../../src/server/engine/coding-swarm/coordinator-engine.ts'
import { runRunSession } from '../../src/server/orchestration/run-session.ts'
import { createLlmTurnSource } from '../../src/server/orchestration/run-session-turn-sources.ts'
import { withEnv } from '../helpers/with-env.ts'
import type { TriagedFinding } from '../../src/server/core/dedup/finding-codec.ts'
import { STORE_SCRATCH_ROOT } from '../helpers/store-scratch-root.ts'
import { openPrimedStore } from '../helpers/store-template.ts'
import { setupApprovedRun } from '../v4-tier-helpers.ts'
import { createStubWorkerBackend } from './flight-sim.ts'
import {
  type ChoicePick,
  createSimProvider,
  createSimTapes,
  type SimProfile,
  type SimProviderRequest,
  type SimTapes,
} from './sim-provider.ts'
import { createSimRuntime, type SimRuntime } from './sim-runtime.ts'
import { createSimTarget } from './sim-transport.ts'
import { mulberry32 } from './stateful-sim.ts'
import { tenancyScriptOf } from './synth-records-twin.ts'

/** One resource per worker: every worker owns one operation, so confirmations and rows count one to one. */
export const COLLECTIONS = ['/api/records', '/api/notes', '/api/files'] as const

/** Target latency is one of these many steps of `TARGET_STEP_MS`, at least one. */
const TARGET_STEPS = 20
const TARGET_STEP_MS = 25

const HERMETIC_ENV = {
  KOVO_ALLOW_LOCAL_LAB: '1',
  KOVO_OFFLINE: undefined,
  KOVO_NETWORK_FIXTURE: undefined,
}

export interface SimScanOptions {
  readonly seed: number
  readonly twin: 'vulnerable' | 'hardened'
  readonly profiles: readonly SimProfile[]
  readonly budgetUsd: number
  readonly maxDurationMs: number
  /** The scan's choices (default: the seed's own). The caller keeps them, so they survive a scan that throws. */
  readonly tapes?: SimTapes
  /** Observe (or fault, by returning a response; `pick` draws it) one target request before the app sees it. */
  readonly onTargetRequest?: (
    request: SimTargetRequest,
    runtime: SimRuntime,
    pick: ChoicePick,
  ) => { readonly status: number; readonly headers: Readonly<Record<string, string>> } | undefined
}

export interface SimTargetRequest {
  /** `<METHOD> <path>`. */
  readonly route: string
  readonly atMs: number
}

export interface SimEvent {
  readonly kind: string
  readonly atMs: number
  readonly detail: Readonly<Record<string, unknown>>
}

export interface SimScan {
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
  readonly elapsedVirtualMs: number
  readonly elapsedRealMs: number
}

const call = (label: string, name: string, args: Record<string, unknown>): PlannedSynthReply => ({
  kind: 'tool_calls',
  label,
  calls: [{ name, arguments: args }],
})

/** Sub-workers still running, per the Root's latest `wait_for_workers` result (`null`: it has not waited yet). */
function runningWorkers(view: SynthRequestView): number | null {
  const wait = view.results.findLast(r => r.toolName === 'wait_for_workers')
  if (wait === undefined) return null
  const facts = JSON.parse(wait.output.slice(wait.output.indexOf('{'))) as { workers: unknown[] }
  return facts.workers.length
}

/** The Root spawns one worker per collection and waits until none runs; each worker proves its own collection. */
function brain(view: SynthRequestView): PlannedSynthReply {
  const turn = view.conversationTurn
  if (view.toolNames.includes('spawn_worker')) {
    const area = COLLECTIONS[turn]
    if (area !== undefined) return call('spawn', 'spawn_worker', { area, brief: `verify ${area}` })
    if (runningWorkers(view) !== 0) return call('wait', 'wait_for_workers', {})
    return call('finish', 'finish_scan', { disposition: 'verified', summary: 'every area settled' })
  }
  if (turn > 0) return { kind: 'text', label: 'report', text: 'proof round settled' }
  const worker = Number(/:w(\d+)$/.exec(view.sessionKey)?.[1])
  return call('prove', 'kovo_prove', {
    oracle: 'tenancy_canary',
    mode: 'read',
    hypothesis: 'member_b reads a tenant-a object by id',
    script: tenancyScriptOf(COLLECTIONS[worker - 1]!),
  })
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

export async function simulateScan(options: SimScanOptions): Promise<SimScan> {
  const { seed, tapes = createSimTapes(seed) } = options
  const dir = mkdtempSync(join(STORE_SCRATCH_ROOT, 'kovo-sim-scan-'))
  const storage = openPrimedStore(dir)
  const env = withEnv(HERMETIC_ENV)
  const realRandom = Math.random
  Math.random = mulberry32(seed)
  try {
    const runtime = createSimRuntime(seed)
    const target = createSimTarget(options.twin, seed, COLLECTIONS)
    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: [target.origin],
      tier: 3,
      budgetUsd: options.budgetUsd,
      personas: (['a', 'b'] as const).map(tenant => ({
        handle: `member_${tenant}`,
        roleLabel: `tenant-${tenant} member`,
        authKind: 'bearer' as const,
        secret: target.tokens[tenant],
        tenantRef: `tenant-${tenant}`,
      })),
    })
    const { runId } = setup
    for (const path of COLLECTIONS)
      for (const [method, pathTemplate] of [
        ['GET', path],
        ['POST', path],
        ['GET', `${path}/:id`],
      ] as const)
        storage.upsertEndpoint({
          runId,
          origin: target.origin,
          method,
          pathTemplate,
          source: 'openapi',
        })
    const targetRequests: SimTargetRequest[] = []
    const transport: Transport = async (url, address, signal, opts) => {
      const route = `${opts?.method ?? 'GET'} ${url.pathname}`
      const nth = targetRequests.filter(r => r.route === route).length
      const request = { route, atMs: runtime.monotonicNow() }
      targetRequests.push(request)
      const pickAt = (site: string, n: number): number =>
        tapes.target.draw({ sessionKey: route, turn: nth, attempt: 0, site }, n)
      await runtime.sleep((1 + pickAt('latency', TARGET_STEPS)) * TARGET_STEP_MS, signal)
      const fault = options.onTargetRequest?.(request, runtime, n => pickAt('fault.target', n))
      if (fault === undefined) return target.transport(url, address, signal, opts)
      const rawBytes = Buffer.alloc(0)
      const egressIp = address.address
      return { ...fault, body: '', rawBytes, bodyBytes: 0, bodyTruncated: false, egressIp }
    }
    const { latency } = tapes
    const provider = createSimProvider({
      seed,
      latency,
      runtime,
      brain,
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
    const unsubscribe = storage.onRunEvent(
      runId,
      e => void events.push({ kind: e.kind, atMs: runtime.monotonicNow(), detail: e.detail ?? {} }),
    )
    const graph = composeRun(
      {
        storage,
        broker,
        personaAuth: new PersonaAuthManager(),
        canaryBroker,
        backend: createStubWorkerBackend(),
        profiles: provider.profiles,
        providerSeams: provider.seams,
        signal: new AbortController().signal,
        maxDurationMs: options.maxDurationMs,
        permitted: () => true,
      },
      run,
    )
    const topology = {
      approvedHosts: () => 1,
      mountedRepos: () => 0,
      explicitOverride: COLLECTIONS.length + 1,
    }
    const startedMs = performance.now()
    await runtime.run(() =>
      runRunSession(graph, run, createLlmTurnSource(topology, createCodingSwarmEngine('skip'))),
    )
    const elapsedRealMs = performance.now() - startedMs
    unsubscribe()
    const end = terminalOf(events)
    // The stored row carries the operation columns the triage view type leaves out.
    const findings = storage.queryFindings(runId) as readonly (TriagedFinding & {
      readonly method?: string
      readonly endpoint?: string
    })[]
    return {
      runtime,
      events,
      targetRequests,
      modelRequests: provider.requests,
      counters: end.engineCounters,
      confirmedPersisted: end.confirmedCount,
      probesSent: end.probes,
      stopReason: end.stopReason,
      confirmedRows: findings
        .filter(f => f.status === 'confirmed')
        .map(f => [f.origin, f.method, f.endpoint, `${f.category}/${f.cwe}`, f.verificationStatus])
        .map(row => row.join(' '))
        .sort(),
      elapsedVirtualMs: runtime.monotonicNow(),
      elapsedRealMs,
    }
  } finally {
    Math.random = realRandom
    env[Symbol.dispose]()
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  }
}
