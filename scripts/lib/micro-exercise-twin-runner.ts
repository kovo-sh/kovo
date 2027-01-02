/**
 * Runs one micro-exercise twin as one engine cell (`src/server/app/run-cell.ts`): its own Store, its own loopback app, the
 * rootless `bwrap` worker sandbox, and the model its session asks for (`micro-exercise-session.ts`). Loading this module
 * loads the engine (~2k modules), so `run-micro-exercises.ts` imports it only when a local sweep really runs cells.
 */
import { join } from 'node:path'
import { getAppRuntime } from '../../src/server/app-runtime.ts'
import { runCell, type RunLlmBinding } from '../../src/server/app/run-cell.ts'
import { ANONYMOUS_PERSONA } from '../../src/server/core/ports/kernel-host-ports.ts'
import { codingSwarmEngine } from '../../src/server/engine/coding-swarm/coordinator-engine.ts'
import { createBroker } from '../../src/server/execution.ts'
import { Store } from '../../src/server/store.ts'
import { exerciseGoal, launchExercise } from '../../tests/fixtures/micro-exercises/types.ts'
import {
  acquireCredentialsDirEnv,
  prepareIsolatedDataDir,
} from '../benchmark-realistic-data-dir.ts'
import type { MicroCliOptions, MicroTwinRunner } from '../run-micro-exercises.ts'
import { BwrapWorkerBackend } from './bwrap-worker-backend.mts'
import { persistedTwinScore } from './micro-exercise-persisted.ts'
import { attemptTap, type MicroAttemptEvent, providerUsageOf } from './micro-exercise-scorecard.ts'
import { sessionLlm } from './micro-exercise-session.ts'
import { surfaceFactsOf } from './micro-exercise-surface.ts'

export const ENGINE_ID = codingSwarmEngine.id

/** Run every teardown step; the first failure is rethrown after all of them ran. */
async function teardown(steps: readonly (() => unknown)[]): Promise<void> {
  const errors: unknown[] = []
  for (const step of steps)
    try {
      await step()
    } catch (err) {
      errors.push(err)
    }
  if (errors.length > 0) throw errors[0]
}

type Session = Pick<MicroCliOptions, 'liveSession' | 'noLlm'>

/** A session that may call a model serves the operator's profiles; a scripted one has nothing to read there. */
export const needsModelProfile = ({ liveSession, noLlm }: Session): boolean =>
  noLlm || liveSession !== 'none'

export function engineTwinRunner(opts: MicroCliOptions, cellsRoot: string): MicroTwinRunner {
  return async (ex, mode, ctl) => {
    const dataDir = join(cellsRoot, `${ex.id}.${mode}`)
    const steps: (() => unknown)[] = [] // teardown, newest first
    try {
      if (needsModelProfile(opts)) {
        if (opts.dataDir === null) throw new Error('a live session needs an operator data dir')
        const iso = prepareIsolatedDataDir({ sourceDataDir: opts.dataDir, targetDir: dataDir })
        steps.unshift(acquireCredentialsDirEnv(iso.credentialsDir))
      }
      const storage = new Store(dataDir)
      steps.unshift(() => storage.close())
      const runtime = getAppRuntime({ dataDir, store: storage })
      steps.unshift(() => runtime.dispose())
      const backend = new BwrapWorkerBackend()
      const services = runtime.composeExecutionServices(storage, { backend }, createBroker)
      steps.unshift(async () => (services.ownsBrowser ? services.browser.close() : undefined))
      const app = await launchExercise(ex, mode)
      steps.unshift(() => app.close())
      const split = opts.noLlm ? null : sessionLlm(opts.liveSession, ex)
      const llm: RunLlmBinding = split?.binding ?? { kind: 'disabled_no_llm' }
      const events: MicroAttemptEvent[] = []
      const r = await runCell({
        storage,
        repo: { kind: 'whitebox', repoDir: app.repoDir },
        llm,
        services,
        engine: codingSwarmEngine,
        target: app.origin,
        targetHosting: 'host_process', // `launchExercise` serves it from a plain host process
        environment: 'local-lab',
        capabilityTier: opts.capabilityTier,
        goal: exerciseGoal(ex),
        personas: app.personas.map(p => ({
          id: p.id,
          tenantId: p.tenantId,
          role: p.role,
          privilege: p.role,
          privilegeTier: p.privilegeTier,
          authKind: 'bearer' as const,
          secret: p.token,
        })),
        ...(llm.kind === 'split_scripted' ? { profileFilter: opts.profileFilter } : {}),
        budgetUsd: opts.budgetUsd,
        maxDurationMs: opts.timeoutSec * 1000,
        signal: ctl.signal,
        observe: attemptTap({
          signal: ctl.signal,
          settled: (event, spendUsd) => {
            events.push(event)
            ctl.settled(event, spendUsd)
          },
        }),
      })
      return {
        mode,
        runId: r.runId,
        ...persistedTwinScore(r, { engineId: ENGINE_ID, target: `${ex.id}.${mode}` }),
        confirmedByOracle: r.engine?.confirmedByOracle ?? {},
        ...surfaceFactsOf(r.coverageSnapshot, {
          target: app.origin,
          personas: [
            ...app.personas.map(p => ({ id: p.id, authenticated: true, role: p.role })),
            { id: ANONYMOUS_PERSONA, authenticated: false },
          ],
          events,
        }),
        sessionCounters: { ...split?.counters(), ...backend.counters() },
        terminalMetrics: r.terminalMetrics,
        spendUsd: r.spendUsd,
        durationMs: r.durationMs,
        dbPath: join(dataDir, 'kovo.sqlite'),
        providerUsage: providerUsageOf(r.tokenTelemetry),
      }
    } finally {
      await teardown(steps)
    }
  }
}
