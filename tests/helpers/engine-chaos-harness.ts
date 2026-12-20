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

/** A fresh run id (the run-shared provider circuit is keyed by it). */
export const chaosRunId = (label: string): string => `run-engine-chaos-${label}-${randomUUID()}`
