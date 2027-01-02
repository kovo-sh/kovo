/**
 * A scan stopped by SIGTERM while a shell command runs ($0, offline): the real exit hooks remove the worker containers
 * first and the real arena stop aborts the engine second, in one signal delivery. The command that dies with its
 * container is the stop, never a dead shell; shells that were dead before the signal are still reported.
 * Fakes: the process the signal is sent to, the container, and the model provider.
 */
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { createArenaRaceStop } from '../scripts/lib/arena-graceful-stop.ts'
import { createInfraErrorTracker } from '../scripts/lib/infra-error-counters.mts'
import { INFRA_DEAD_SHELL, infraErrorGate } from '../scripts/lib/run-babysitter-exit.mts'
import { createSynthLlmServer } from '../scripts/lib/synth-llm/server.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { SwarmRunFailedError } from '../src/server/engine/coding-swarm/run-failure-settlement.ts'
import { createSeamSandbox } from '../src/server/engine/coding-swarm/seam-workspace.ts'
import { createWorkerShellPool } from '../src/server/engine/worker-shell-pool.ts'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import { bindLabSignalHooks } from '../src/server/runtime/sandbox/sandbox-exit-hooks.ts'
import { createShellExecRunner } from '../worker/shell-exec.ts'
import {
  bashReply,
  chaosRunId,
  chaosRuntime,
  seamLlm,
  synthPool,
} from './helpers/engine-chaos-harness.ts'
import { withEnv } from './helpers/with-env.ts'

const env = withEnv({ KOVO_ALLOW_LOCAL_MODEL: '1', KOVO_OFFLINE: undefined })
const base = mkdtempSync(join(tmpdir(), 'stopped-scan-'))
after(() => {
  env[Symbol.dispose]()
  rmSync(base, { recursive: true, force: true })
})

const TARGET = 'http://app.test'

/** What the container does with the Root's n-th command: answers it, is dead, or runs it until SIGTERM removes it. */
type Shell = 'answers' | 'dead' | 'in_flight_at_sigterm'

async function stoppedScan(label: string, shells: readonly Shell[]) {
  const scan = new EventEmitter() // the process SIGTERM is sent to
  const removals = new Set<() => void>()
  const hooks = bindLabSignalHooks({
    target: scan,
    reap: () => removals.forEach(remove => remove()),
    reraise: signal => assert.fail(`no graceful stop listened for ${signal}`),
  })
  const race = createArenaRaceStop(scan)
  const pool = createWorkerShellPool({
    assignmentId: 'a1',
    runId: 'run-stopped',
    reposDir: base,
    capacity: 2,
    onCloseFailed: error => assert.fail(String(error)),
    onSlowStart: () => undefined,
    backend: {
      async openSession(_id, _signal, options) {
        const run = createShellExecRunner({
          scratchDir: options.scratchDir ?? mkdtempSync(join(base, 'tmp-')),
        })
        return {
          close: async () => undefined,
          async shellExec(req) {
            if (req.command.includes('dead')) throw new Error('Worker session is closed.')
            if (!req.command.includes('in_flight_at_sigterm')) return run(req)
            return new Promise((_resolve, reject) => {
              removals.add(() => reject(new Error('Isolated worker session exited unexpectedly')))
              setImmediate(() => scan.emit('SIGTERM'))
            })
          },
        }
      },
    },
  })
  const server = await createSynthLlmServer()
  const brain = (n: number) => bashReply(`call-${n}`, `echo ${shells[n] ?? 'past_the_stop'}`)
  const { pool: profiles } = synthPool(server, v => brain(v.results.length), [() => undefined])
  const runId = chaosRunId(label)
  const { rt, c, counters } = chaosRuntime({
    runId,
    target: TARGET,
    llm: seamLlm(runId, profiles).llm,
  })
  const cell = race.cell(
    {
      ...rt,
      counters: () => Object.fromEntries(counters),
      runMetrics: () => ({ kind: 'unavailable', reason: 'not read here' }),
    },
    { engineId: codingSwarmEngine.id, target: TARGET },
  )
  const { signal } = cell.engineStop
  const sandbox = createSeamSandbox({
    timeline: UNRECORDED_TURN0,
    pool,
    leaseMode: 'lazy_shared_pool',
    bump: () => undefined,
    seedSharedPlane: () => undefined,
    runScratchDir: mkdtempSync(join(base, 'run-')),
    runSignal: signal,
  })
  try {
    const error = await codingSwarmEngine
      .run(
        {
          ...rt,
          sandbox: sandbox.port,
          workspaces: { kind: 'provisioned' as const, ...sandbox, open: sandbox.openWorkspace },
        },
        { target: TARGET, budgetUsd: 1, signal, deadlineMs: undefined },
      )
      .then(
        () => null,
        (err: unknown) => err,
      )
    assert.equal(signal.aborted, true, 'SIGTERM reached the scan')
    // What the babysitter reads: the run's own failure line and counters.
    const tracker = createInfraErrorTracker()
    for (const line of [String(error), ...counters.keys()]) tracker.line(line)
    const attempt = {
      verdict: 'GREEN',
      childExit: { code: 0 },
      infraErrors: tracker.finish([]),
    }
    return { error, c, babysitter: infraErrorGate(false, attempt).verdict }
  } finally {
    cell.dispose()
    race.dispose()
    hooks.dispose()
    await server.close()
    await sandbox.dispose()
    await pool.close()
  }
}

describe('a scan stopped by SIGTERM with a shell command in flight', () => {
  const stoppedCleanly = async (label: string, shells: readonly Shell[]) => {
    const { error, c, babysitter } = await stoppedScan(label, shells)
    assert.equal(error, null)
    assert.equal(c('stop.upstream_aborted'), 1)
    assert.equal(babysitter, 'GREEN')
  }

  it('run end: the only shell call died with the stop, so no shell is reported dead', () =>
    stoppedCleanly('only-call', ['in_flight_at_sigterm']))

  it('mid run: the stop is not the third failed retry of a shell that had failed twice', () =>
    stoppedCleanly('third-retry', ['answers', 'dead', 'dead', 'in_flight_at_sigterm']))

  it('shells that were dead before the stop was asked for are still reported', async () => {
    const shells: Shell[] = ['dead', 'dead', 'in_flight_at_sigterm']
    const { error, babysitter } = await stoppedScan('dead-before', shells)
    assert.ok(error instanceof SwarmRunFailedError, String(error))
    const { settlement } = error
    assert.ok(settlement.kind === 'infra_dead_shell', settlement.kind)
    assert.equal(settlement.tally.sandboxInfraErrors, 2, 'the call the stop cut is not counted')
    assert.equal(babysitter, INFRA_DEAD_SHELL)
  })
})
