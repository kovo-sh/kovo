/**
 * Engine chaos harness ($0, loopback only): the REAL coding-swarm engine (`codingSwarmEngine`) served through the
 * production seam LLM port (`createSeamLlmPort`) over a live `createV9TurnDriver` (run-shared provider circuit,
 * multi-profile failover, cooling-sibling wait, hard-failure exclusion), whose pool profiles are Synth-LLM
 * `/v1/responses` SSE sessions. Every profile session serves ONE shared scripted Root brain plus its own wire-fault
 * schedule (429 storms, mid-stream TCP resets), so a fault class is injected per provider, never per turn source.
 *
 * `authGate` fronts the Synth server with a loopback switch that answers every request HTTP 401 once revoked (a key
 * revoked across the whole pool mid-run). The host runtime is in-memory: the test owns the kernel, sandbox, coverage
 * summary and spend reads.
 *
 * Outer-boundary fault hooks beside the provider wire: `flakyTarget` is a real `127.0.0.1` target whose transport the
 * test faults (connection resets, 502s, a listener restart on the same port), and `labForkSource` is the lab's fork
 * checkout boundary (`ProveForkUniversePort['port']`) whose teardown (`dispose`) fails on a schedule; `exploreOnFork`
 * drives one explore round's fork lifecycle through the REAL `releaseExploreFork`.
 */
import { randomUUID } from 'node:crypto'
import { createServer, request, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import type { SynthPolicy } from '../../scripts/lib/synth-llm/policies.ts'
import type { SynthLlmServer } from '../../scripts/lib/synth-llm/server.ts'
import type {
  FaultPlan,
  PlannedSynthReply,
  SynthRequestView,
  SynthToolCall,
} from '../../scripts/lib/synth-llm/types.ts'
import { liveHostRuntime } from '../../src/server/core/fx/host-runtime.ts'
import type { KovoScanRuntime } from '../../src/server/core/ports/kovo-scan-runtime.ts'
import { createSeamLlmPort } from '../../src/server/engine/coding-swarm/seam-llm-port.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
} from '../../src/server/engine/coding-swarm/worker-loop.ts'
import {
  createV9TurnDriver,
  type V9TurnTimeoutOverrides,
} from '../../src/server/engine/live-turn-driver.ts'
import type { ResolvedModelProfile } from '../../src/server/runtime/llm/model-settings.ts'
import {
  newRoundForkLedger,
  releaseExploreFork,
} from '../../src/server/verify/coding-prove/prove-fork-universe.ts'
import type {
  ProveForkUniverse,
  ProveForkUniversePort,
} from '../../src/server/verify/coding-prove/prove-host-ports.ts'
import { inertScanRuntimePorts } from './inert-scan-runtime-ports.ts'
import { testKernelPort } from './kernel-port-test-factory.ts'
import { synthProfile, testRunHorizon, type SynthDriverEvent } from './synth-turn-driver.ts'

/** The scripted Root: one reply per request, read from the request's own wire structure (turn, tool results). */
export type RootBrain = (view: SynthRequestView) => PlannedSynthReply

/** The wire fault a profile's `n`-th (1-based) planned request draws (`undefined` = served clean). */
export type FaultSchedule = (n: number) => FaultPlan | undefined

export interface ProfilePolicy extends SynthPolicy {
  /** Planned (non-ping) requests this profile received. */
  requests(): number
}

/** One pool profile's Synth policy: the shared brain's reply with this profile's scheduled fault on top. */
export function profilePolicy(
  brain: RootBrain,
  faults: FaultSchedule = () => undefined,
): ProfilePolicy {
  let n = 0
  return {
    id: 'scripted',
    requests: () => n,
    plan(view) {
      const reply = brain(view)
      const fault = faults(++n)
      return fault ? { ...reply, label: `${reply.label}+fault`, faults: fault } : reply
    },
  }
}

const call = (name: string, args: Record<string, unknown>): SynthToolCall => ({
  name,
  arguments: args,
})

/** One tool call of any advertised tool (`spawn_worker`, `stop_worker`, `wait_for_workers`, ...). */
export const toolReply = (
  label: string,
  name: string,
  args: Record<string, unknown>,
): PlannedSynthReply => ({ kind: 'tool_calls', label, calls: [call(name, args)] })

/** A prose-only reply (a sub-worker's final report). */
export const textReply = (label: string, text: string): PlannedSynthReply => ({
  kind: 'text',
  label,
  text,
})

/** A raw `bash` call (not a virtual shell tool: the Synth shell codec forwards it verbatim). */
export const bashReply = (label: string, command: string, stdin?: string): PlannedSynthReply => ({
  kind: 'tool_calls',
  label,
  calls: [call('bash', stdin === undefined ? { command } : { command, stdin })],
})

/** `kovo-run --prove` of one operation (the in-memory kernel settles it). */
export const proveReply = (label: string, op: string): PlannedSynthReply =>
  bashReply(label, `kovo-run --prove cross_tenant_read --op "${op}"`, 'proof script')

export const finishReply = (label: string): PlannedSynthReply => ({
  kind: 'tool_calls',
  label,
  calls: [call('finish_scan', { disposition: 'inconclusive', summary: `chaos ${label}` })],
})

/** The newest tool result the Root received (its previous call's output), else `''`. */
export const lastResult = (view: SynthRequestView): string => view.results.at(-1)?.output ?? ''

/** `n` Synth-backed profiles (`p1` highest priority) registered on `server`, all serving `brain`. */
export function synthPool(
  server: SynthLlmServer,
  brain: RootBrain,
  faults: readonly FaultSchedule[],
  endpointOrigin: string = server.url,
): { readonly pool: ResolvedModelProfile[]; readonly policies: ProfilePolicy[] } {
  const policies = faults.map(f => profilePolicy(brain, f))
  const pool = policies.map((policy, i) => {
    const sid = `p${i + 1}`
    server.registerSession(sid, { policy, seed: `engine-chaos-${sid}` })
    const profile = synthProfile(server, sid, sid, 400 - i * 50)
    return { ...profile, endpoint: `${endpointOrigin}/s/${sid}/v1` }
  })
  return { pool, policies }
}

/** The production seam port over a live turn driver serving `pool` (driver events recorded). */
export function seamLlm(
  runId: string,
  pool: readonly ResolvedModelProfile[],
  target: string,
  turnTimeouts?: V9TurnTimeoutOverrides,
): { readonly llm: SwarmLlmPort; readonly events: SynthDriverEvent[] } {
  const events: SynthDriverEvent[] = []
  const driver = createV9TurnDriver({
    runtime: liveHostRuntime,
    storage: {
      event: (_runId: string, kind: string, _message: string, detail?: Record<string, unknown>) =>
        void events.push({ kind, detail }),
      recordLlmSpend: () => undefined,
    } as never,
    signal: new AbortController().signal,
    run: {
      id: runId,
      projectId: `project-${runId}`,
      budgetUsd: 10,
      candidates: [],
      approved: [],
    } as never,
    pool,
    secrets: [],
    metrics: { costUsd: 0, tokens: 0, terminationReason: 'completed' },
    horizon: testRunHorizon(Date.now() + 60_000),
    turnTimeouts: turnTimeouts ?? {
      firstEventTimeoutMs: 2_000,
      idleTimeoutMs: 2_000,
      totalTimeoutMs: 5_000,
    },
    checkRunLimit: () => null,
    assertRunLimit: () => undefined,
  })
  const llm = createSeamLlmPort(
    { turnDriver: driver, model: 'kovo-synth', contextWindow: 128_000 },
    [target],
    () => undefined,
  )
  return { llm, events }
}

export interface ChaosRuntimeOptions {
  readonly runId: string
  readonly target: string
  readonly llm: SwarmLlmPort
  readonly kernel?: Partial<KovoScanRuntime['kernel']>
  /** Every non-builtin Root `bash` command (stdout); default: a one-line source read. */
  readonly execBash?: (command: string) => Promise<string>
  readonly spendUsd?: () => number
  readonly getCoverageSummary?: KovoScanRuntime['getCoverageSummary']
}

/** The in-memory host runtime around the engine; `c(name)` reads a `coding_swarm.<name>` counter. */
export function chaosRuntime(o: ChaosRuntimeOptions) {
  const counters = new Map<string, number>()
  const inert = inertScanRuntimePorts()
  const rt: MinimalSwarmRuntime = {
    ...inert,
    ...(o.getCoverageSummary ? { getCoverageSummary: o.getCoverageSummary } : {}),
    runId: o.runId,
    allowedOrigins: [o.target],
    llm: o.llm,
    personas: [
      { id: 'alice', authenticated: true, tenant: null, role: null },
      { id: 'bob', authenticated: true, tenant: null, role: null },
    ],
    broker: { send: async () => ({ status: 200, headers: {}, body: '{}' }), factLogCount: () => 0 },
    kernel: testKernelPort({ listOracles: () => ['cross_tenant_read'], ...o.kernel }),
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    surface: { read: () => null },
    sandbox: {
      execBash: async ({ command }) => ({
        exitCode: 0,
        stdout: o.execBash ? await o.execBash(command) : 'src\n',
        stderr: '',
      }),
    },
    repo: null,
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
      spendUsd: o.spendUsd ?? (() => 0),
      elapsedSec: () => 1,
    },
    runScratchDir: null,
  }
  return { rt, counters, c: (name: string) => counters.get(`coding_swarm.${name}`) }
}

export interface AuthGate {
  readonly origin: string
  /** Every later request (any profile) answers HTTP 401: the pool's key was revoked. */
  revoke(): void
  readonly rejected: () => number
  close(): Promise<void>
}

/** A loopback front for the Synth server that forwards byte-for-byte (SSE included) until revoked, then 401s. */
export async function authGate(upstream: SynthLlmServer): Promise<AuthGate> {
  let revoked = false
  let rejected = 0
  const server: Server = createServer((req, res) => {
    if (revoked) {
      rejected += 1
      req.resume()
      res.writeHead(401, { 'content-type': 'application/json' })
      res.end(
        JSON.stringify({ error: { message: 'Synth gate: key revoked.', type: 'invalid_api_key' } }),
      )
      return
    }
    const out = request(
      {
        host: '127.0.0.1',
        port: upstream.port,
        method: req.method,
        path: req.url,
        headers: req.headers,
      },
      up => {
        res.writeHead(up.statusCode ?? 502, up.headers)
        up.pipe(res)
        up.on('error', () => res.destroy())
      },
    )
    out.on('error', () => res.destroy())
    req.pipe(out)
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address() as AddressInfo
  return {
    origin: `http://127.0.0.1:${port}`,
    revoke: () => void (revoked = true),
    rejected: () => rejected,
    close: async () => {
      server.closeAllConnections()
      await new Promise<void>(resolve => server.close(() => resolve()))
    },
  }
}

export interface FlakyTarget {
  readonly origin: string
  /** The next `n` requests have their TCP connection destroyed before any response byte (`ECONNRESET`). */
  drop(n: number): void
  /** The next `n` requests answer HTTP 502 (a gateway in front of a restarting app). */
  fail502(n: number): void
  /** Close the listener (every dial is refused) until `up()` re-binds the SAME port. */
  down(): Promise<void>
  up(): Promise<void>
  /** Requests answered 200 / faulted (reset or 502). */
  readonly served: () => number
  readonly faulted: () => number
  close(): Promise<void>
}

/** A real loopback target (`GET <path>` -> 200 JSON) whose transport the test faults between requests. */
export async function flakyTarget(): Promise<FlakyTarget> {
  let drops = 0
  let bad = 0
  let served = 0
  let faulted = 0
  const server: Server = createServer((req, res) => {
    req.resume()
    if (drops > 0) {
      drops -= 1
      faulted += 1
      req.socket.destroy()
      return
    }
    if (bad > 0) {
      bad -= 1
      faulted += 1
      res.writeHead(502, { 'content-type': 'text/plain', connection: 'close' })
      res.end('bad gateway')
      return
    }
    served += 1
    res.writeHead(200, { 'content-type': 'application/json', connection: 'close' })
    res.end(JSON.stringify({ path: req.url, owner: 'alice' }))
  })
  const listen = (port: number) =>
    new Promise<void>((resolve, reject) => {
      server.once('error', reject)
      server.listen(port, '127.0.0.1', () => (server.off('error', reject), resolve()))
    })
  const stop = async () => {
    if (!server.listening) return
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
  }
  await listen(0)
  const { port } = server.address() as AddressInfo
  return {
    origin: `http://127.0.0.1:${port}`,
    drop: n => void (drops += n),
    fail502: n => void (bad += n),
    down: stop,
    up: () => listen(port),
    served: () => served,
    faulted: () => faulted,
    close: stop,
  }
}

type ForkPort = Extract<ProveForkUniversePort, { kind: 'bound' }>['port']

export interface LabForkSource extends ForkPort {
  /** Fork ids in checkout order / the ones whose teardown was attempted / the ones whose teardown failed. */
  readonly checkedOut: () => readonly string[]
  readonly disposeAttempts: () => readonly string[]
  readonly retained: () => readonly string[]
}

/**
 * The lab's fork checkout boundary: every `fork()` is a fresh universe dialed at `origin`; the `n`-th (1-based) fork's
 * `dispose()` rejects with `teardownFault(n, forkId)` (an `AggregateError` naming each container / volume) when set.
 */
export function labForkSource(
  origin: string,
  teardownFault: (n: number, forkId: string) => Error | undefined = () => undefined,
): LabForkSource {
  const checkedOut: string[] = []
  const attempts: string[] = []
  const retained: string[] = []
  return {
    checkedOut: () => checkedOut,
    disposeAttempts: () => attempts,
    retained: () => retained,
    async fork() {
      const n = checkedOut.length + 1
      const forkId = `fork-${n}`
      checkedOut.push(forkId)
      const fork: ProveForkUniverse = {
        forkId,
        origin,
        fsSentinel: { kind: 'not_mounted' },
        async dispose() {
          attempts.push(forkId)
          const fault = teardownFault(n, forkId)
          if (fault) {
            retained.push(forkId)
            throw fault
          }
        },
      }
      return { kind: 'forked', fork }
    },
  }
}

/**
 * One explore round's fork lifecycle: check a fork out on the round's first hop, run `body` against its origin, then
 * release it through the REAL `releaseExploreFork` (teardown faults surface on `onCounter`, never void the round).
 */
export async function exploreOnFork<T>(
  source: LabForkSource,
  onCounter: (name: string) => void,
  body: (forkOrigin: string) => Promise<T>,
): Promise<T> {
  const checkout = source.fork(new AbortController().signal)
  const state = { fork: newRoundForkLedger({ kind: 'fork_on_first_hop', checkout }) }
  try {
    const out = await checkout
    if (out.kind !== 'forked') throw new Error(`fork unavailable: ${out.reason}`)
    return await body(out.fork.origin)
  } finally {
    await releaseExploreFork(state, { onCounter })
  }
}

/** A fresh run id (the run-shared provider circuit is keyed by it). */
export const chaosRunId = (label: string): string => `run-engine-chaos-${label}-${randomUUID()}`
