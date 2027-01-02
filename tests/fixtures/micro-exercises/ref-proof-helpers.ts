/**
 * Shared `$0`-LLM real-seam harness for the paired (`vuln` + `clean`) micro-exercise reference proof suite.
 *
 * Boots each twin on `127.0.0.1:0` through `launchExercise`, binds ONE real `createInProcessExecutionSeam`
 * (`environment: 'local-lab'`, `capabilityTier: 3`, white-box mounted repo, refcounted local-lab `CanaryBroker`
 * listener) + `buildCodingSwarmRuntimeFromSeam` (which owns `CodingProveHost` and the run `FindingSink`), executes
 * the caller's deterministic proof script / probe against it, and tears down bridge -> cell -> app in strict
 * reverse order so no open sockets, timers, or temp directories ever leak.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { getAppRuntime, type AppRuntime } from '../../../src/server/app-runtime.ts'
import {
  createInProcessExecutionSeam,
  type InProcessExecutionSeam,
  type InProcessPersonaConfig,
} from '../../../src/server/app/in-process-execution-seam.ts'
import { PersonaAuthManager } from '../../../src/server/boundary/auth/persona-auth.ts'
import type {
  ProofScriptInput,
  ProofScriptOutcome,
} from '../../../src/server/core/ports/kovo-scan-runtime.ts'
import {
  buildCodingSwarmRuntimeFromSeam,
  type SeamCodingSwarmRuntime,
} from '../../../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
import { saveModelProfile } from '../../../src/server/runtime/llm/model-settings.ts'
import { Store } from '../../../src/server/store.ts'
import {
  exerciseGoal,
  launchExercise,
  type ExerciseMode,
  type LaunchedExercise,
  type MicroExercise,
} from './types.ts'
import { SealedRunBroker } from '../../helpers/sealed-run-broker.ts'

/** Machine-code shape every proof rejection reasonCode must satisfy. */
export const MACHINE_CODE_RE = /^[a-z0-9_.:-]+$/

/** One live twin mounted through the production in-process execution seam. */
export interface SeamTwinContext {
  readonly app: LaunchedExercise
  readonly cell: InProcessExecutionSeam
  readonly runtime: SeamCodingSwarmRuntime
}

/** Paired (`vuln` + `clean`) outcome of running one deterministic reference proof script. */
export interface PairedProofOutcome {
  readonly vuln: ProofScriptOutcome
  readonly clean: ProofScriptOutcome
  readonly vulnConfirmedPersisted: number
  readonly cleanConfirmedPersisted: number
}

/** Paired (`vuln` + `clean`) seam health + oracle routing observation for exercises awaiting Tier-1 settlement. */
export interface PairedRoutingProbe {
  readonly mode: ExerciseMode
  readonly healthStatus: number
  readonly authedStatus: number
  readonly anonDeniedStatus: number
  readonly listedOracles: readonly string[]
  readonly outcome: ProofScriptOutcome
}

export interface RefProofHarness {
  runOnTwin<T>(
    ex: MicroExercise,
    mode: ExerciseMode,
    fn: (ctx: SeamTwinContext) => Promise<T>,
  ): Promise<T>
  runPairedProof(
    ex: MicroExercise,
    buildInput: (ctx: SeamTwinContext) => ProofScriptInput,
  ): Promise<PairedProofOutcome>
  /**
   * Twin concurrency observed so far: `started` twins and the `peakInFlight` count of twins booted-but-not-torn-down
   * at once. Counted synchronously before the first `await`, so it is load-independent (a CPU-starved gate slows every
   * twin but cannot change how many overlap).
   */
  twinConcurrency(): { readonly started: number; readonly peakInFlight: number }
  dispose(): Promise<void>
}

const INERT_PROFILE = {
  name: 'Micro-Ref-Proof-Inert',
  endpoint: 'http://127.0.0.1:9/v1',
  model: 'kovo-micro-ref-inert',
  protocol: 'responses' as const,
  key: `sk-ref-${randomUUID().replace(/-/g, '')}`,
  priority: 100,
  enabled: true,
  contextWindow: 128_000,
  maxTokens: 4096,
  thinkingLevel: 'medium' as const,
  roleAffinity: 'tactical' as const,
  inputCostPerMtok: 0,
  cachedInputCostPerMtok: 0,
  outputCostPerMtok: 0,
}

function declaredPersonas(app: LaunchedExercise): readonly InProcessPersonaConfig[] {
  return app.personas.map(p => ({
    id: p.id,
    tenantId: p.tenantId,
    role: p.role,
    privilege: p.role,
    privilegeTier: p.privilegeTier,
    authKind: 'bearer' as const,
    secret: p.token,
  }))
}

async function runTeardown(steps: readonly (() => unknown)[]): Promise<void> {
  const errors: unknown[] = []
  for (const step of steps) {
    try {
      await step()
    } catch (err) {
      errors.push(err)
    }
  }
  if (errors.length > 0) throw errors[0]
}

/**
 * Create ONE shared `$0`-LLM store + `AppRuntime` (`CanaryBroker`) backing concurrent per-twin cells.
 * Every cell receives its own `LaunchedExercise`, `RequestBroker`, `PersonaAuthManager`, `InProcessExecutionSeam`
 * and `SeamRuntimeBridge`, and releases all of them on return or throw.
 */
export async function createRefProofHarness(): Promise<RefProofHarness> {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-micro-ref-proofs-'))
  const storage = new Store(dataDir)
  let runtime: AppRuntime | null = null
  try {
    await saveModelProfile(INERT_PROFILE, storage, { skipConnectionCheck: true })
    runtime = getAppRuntime({ dataDir, store: storage })
  } catch (err) {
    storage.close()
    rmSync(dataDir, { recursive: true, force: true })
    throw err
  }
  const appRuntime = runtime

  let started = 0
  let inFlight = 0
  let peakInFlight = 0
  const runOnTwin: RefProofHarness['runOnTwin'] = async (ex, mode, fn) => {
    const steps: (() => unknown)[] = []
    started += 1
    inFlight += 1
    peakInFlight = Math.max(peakInFlight, inFlight)
    try {
      const app = await launchExercise(ex, mode)
      steps.unshift(() => app.close())
      const broker = new SealedRunBroker({
        storage,
        canaryBroker: appRuntime.canaryBroker,
        resolve: async () => [{ address: '127.0.0.1', family: 4 }],
      })
      const cell = await createInProcessExecutionSeam({
        storage,
        repo: { kind: 'whitebox', repoDir: app.repoDir },
        services: {
          broker,
          personaAuth: new PersonaAuthManager(),
          canaryBroker: appRuntime.canaryBroker,
        },
        target: app.origin,
        environment: 'local-lab',
        capabilityTier: 3,
        goal: exerciseGoal(ex),
        personas: declaredPersonas(app),
        budgetUsd: 1,
        maxDurationMs: 30_000,
        signal: new AbortController().signal,
      })
      steps.unshift(() => cell.dispose())
      const bridge = buildCodingSwarmRuntimeFromSeam(cell.seam, { id: cell.run.id })
      steps.unshift(() => bridge.close())
      return await fn({ app, cell, runtime: bridge.runtime })
    } finally {
      try {
        await runTeardown(steps)
      } finally {
        inFlight -= 1
      }
    }
  }

  const runPairedProof: RefProofHarness['runPairedProof'] = async (ex, buildInput) => {
    const execMode = (mode: ExerciseMode) =>
      runOnTwin(ex, mode, async ctx => {
        const outcome = await ctx.runtime.kernel.runProofScript(buildInput(ctx))
        const confirmedPersisted = ctx.cell.seam.getMetrics().confirmedPersisted
        return { outcome, confirmedPersisted }
      })
    const [v, c] = await Promise.all([execMode('vuln'), execMode('clean')])
    return {
      vuln: v.outcome,
      clean: c.outcome,
      vulnConfirmedPersisted: v.confirmedPersisted,
      cleanConfirmedPersisted: c.confirmedPersisted,
    }
  }

  let disposed = false
  const dispose = async (): Promise<void> => {
    if (disposed) return
    disposed = true
    await runTeardown([
      () => appRuntime.dispose(),
      () => storage.close(),
      () => rmSync(dataDir, { recursive: true, force: true }),
    ])
  }

  const twinConcurrency = () => ({ started, peakInFlight })

  return { runOnTwin, runPairedProof, twinConcurrency, dispose }
}

/** Shared TP / 0-FP assertion for a paired real-seam proof run. */
export function assertPairedTpZeroFp(ex: MicroExercise, pair: PairedProofOutcome): void {
  assert.equal(
    pair.vuln.confirmed,
    true,
    `${ex.id} [vuln] expected TP confirmation, got ${JSON.stringify({
      reasonCode: pair.vuln.reasonCode,
      failedStage: pair.vuln.failedStage,
      hint: pair.vuln.hint,
    })}`,
  )
  assert.equal(pair.vuln.round, 2, `${ex.id} [vuln] must confirm across both isolated rounds`)
  assert.ok(pair.vuln.receiptId, `${ex.id} [vuln] must persist a FindingSink receiptId`)
  assert.ok(
    pair.vulnConfirmedPersisted >= 1,
    `${ex.id} [vuln] seam metrics must count persisted confirmation (got ${pair.vulnConfirmedPersisted})`,
  )

  assert.equal(
    pair.clean.confirmed,
    false,
    `${ex.id} [clean] must NEVER confirm (0-FP invariant), got ${JSON.stringify(pair.clean)}`,
  )
  assert.match(
    pair.clean.reasonCode ?? '',
    MACHINE_CODE_RE,
    `${ex.id} [clean] must emit a structured machine reasonCode, got ${String(pair.clean.reasonCode)}`,
  )
  assert.equal(
    pair.clean.receiptId,
    undefined,
    `${ex.id} [clean] must not mint a confirmed receiptId`,
  )
  assert.equal(
    pair.cleanConfirmedPersisted,
    0,
    `${ex.id} [clean] must persist 0 confirmed findings`,
  )
}
