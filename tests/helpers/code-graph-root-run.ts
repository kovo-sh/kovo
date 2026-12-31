/**
 * One Root run of the production engine over a real checkout: the real seam surface, sandbox plane, Tree-sitter build and
 * `kovo-board` builtins, with only the LLM and the worker container stood in for.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'
import {
  UNRECORDED_TURN0,
  type Turn0Timeline,
} from '../../src/server/observability/turn0-timeline.ts'
import type { LoopTimeline } from '../../src/server/observability/loop-timeline.ts'
import { liveHostRuntime } from '../../src/server/core/fx/host-runtime.ts'
import { codingSwarmEngine } from '../../src/server/engine/coding-swarm/coordinator-engine.ts'
import { RunSurfaceLedger } from '../../src/server/core/coverage/run-surface-ledger.ts'
import type { KovoConcurrencyTopology } from '../../src/server/core/ports/kovo-scan-runtime.ts'
import type { RouteCoverageFacts } from '../../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import { createSeamSurface } from '../../src/server/engine/coding-swarm/seam-surface.ts'
import { createSeamSandbox } from '../../src/server/engine/coding-swarm/seam-workspace.ts'
import { CODE_GRAPH_SUMMARY_FILE } from '../../src/server/engine/coding-swarm/shared-plane-readme.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
  SwarmLlmRequest,
} from '../../src/server/engine/coding-swarm/worker-loop.ts'
import { codeGraphSettled } from './code-graph-settled.ts'
import { inertScanRuntimePorts, UNRECORDED_LOOP } from './inert-scan-runtime-ports.ts'
import { testKernelPort } from './kernel-port-test-factory.ts'
import { moneyLeft } from './main-part-money.ts'

export const ORIGIN = 'http://127.0.0.1:9'

export type RootCall = readonly [name: string, args: object]
export const bash = (command: string): RootCall => ['bash', { command }]

/**
 * Run the production engine over the checkout at `rootDir`; the Root plays `turns`, one call each. No other session is
 * scripted, so the Root must spawn none; an open lead starts nobody. `surfaceLedger` holds what the wire answered already.
 */
export async function runRootOverCorpus(
  rootDir: string,
  turns: readonly RootCall[],
  timeline: Turn0Timeline = UNRECORDED_TURN0,
  concurrencyTopology: KovoConcurrencyTopology = {},
  loopTimeline: LoopTimeline = UNRECORDED_LOOP,
  surfaceLedger: RunSurfaceLedger = new RunSurfaceLedger(),
) {
  const surface = createSeamSurface({
    timeline,
    runtime: liveHostRuntime,
    repoRoot: rootDir,
    origins: ['http://127.0.0.1:9'],
    externalReport: null,
    runtimeSpecRows: [],
    listTemplates: () => [],
    rolePairs: () => [],
    bump: () => {},
  })
  const session = {
    shellExec: async () => ({ exitCode: 0, stdout: '', stderr: '', truncated: false as const }),
  }
  const sandbox = createSeamSandbox({
    timeline,
    leaseMode: 'sticky_workspace',
    pool: { acquire: async () => ({ session, release: async () => undefined }) as never },
    bump: () => {},
    // Production opens without waiting for the graph; these runs are about a Root that has it from its first turn.
    seedSharedPlane: async (sharedDir, signal) => {
      await surface.seedSharedPlane(sharedDir, signal)
      await codeGraphSettled(sharedDir)
    },
  })
  let planeDir = ''
  let summary = ''
  /** `route-coverage.json` as the engine left it, read when it releases the Root's workspace. */
  const closed: RouteCoverageFacts[] = []
  const seen: SwarmLlmRequest['messages'][] = []
  const coverage: RouteCoverageFacts[] = []
  const llm: SwarmLlmPort = {
    model: 'mock',
    contextWindow: 200_000,
    calls: () => seen.length,
    spendUsd: () => 0,
    complete: async req => {
      const call = turns[seen.length] ?? assert.fail(`unscripted turn ${seen.length}`)
      seen.push(structuredClone(req.messages))
      await sleep(100) // the coverage file is written behind the turn that changed it
      coverage.push(JSON.parse(readFileSync(join(planeDir, 'route-coverage.json'), 'utf8')))
      const [name, args] = call
      const fn = { name, arguments: JSON.stringify(args) }
      return {
        text: '',
        toolCalls: [{ id: `c${seen.length}`, type: 'function', function: fn }],
        finishReason: 'tool_calls',
        usage: { inputTokens: 20, cachedInputTokens: 10, outputTokens: 5, costUsd: 0.001 },
        model: 'mock',
      }
    },
  }
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    surfaceLedger,
    timeline,
    loopTimeline,
    hostRuntime: liveHostRuntime,
    runId: 'run-kgraph-root',
    allowedOrigins: [ORIGIN],
    llm,
    personas: [{ id: 'alice', authenticated: true, tenant: null, role: null }],
    broker: { send: async () => assert.fail('no send expected'), factLogCount: () => 0 },
    kernel: testKernelPort({ listOracles: () => [] }),
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    surface: surface.port,
    repo: { rootDir, readSlice: async () => assert.fail('no slice read expected') },
    sandbox: { execBash: async () => assert.fail('no sandbox shell expected') },
    workspaces: {
      kind: 'provisioned',
      leaseModeOf: sandbox.leaseModeOf,
      containerOpen: sandbox.containerOpen,
      open: async (id, signal) => {
        const ws = await sandbox.openWorkspace(id, signal)
        planeDir = ws.shared.hostDir
        summary = readFileSync(join(planeDir, CODE_GRAPH_SUMMARY_FILE), 'utf8').trimEnd()
        const release = async () => {
          closed.push(JSON.parse(readFileSync(join(planeDir, 'route-coverage.json'), 'utf8')))
          await ws.release()
        }
        return { ...ws, release }
      },
    },
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: () => {},
      spendUsd: () => 0.1,
      mainPartMoney: () => moneyLeft(1, 0.1),
      elapsedSec: () => 10,
    },
    runScratchDir: null,
  }
  try {
    const result = await codingSwarmEngine.run(rt, {
      target: `${ORIGIN}/`,
      budgetUsd: 1,
      concurrencyTopology,
      deadlineMs: undefined,
      signal: undefined,
    })
    return { seen, coverage, closed, summary, result }
  } finally {
    await surface.drainCodeGraph()
    await sandbox.dispose()
  }
}

/** The `[host progress]` line the request's newest message ends with. */
export const progressOf = (messages: SwarmLlmRequest['messages']): string =>
  messages
    .map(m => (typeof m.content === 'string' ? m.content : JSON.stringify(m.content)))
    .filter(text => text.includes('[host progress]'))
    .at(-1) ?? ''
