/**
 * PROOF BRANCH, never merged. Claim 3.1: a scan whose engine stopped early is saved as a complete one.
 *
 * Whole runs in virtual time: real store, broker, `composeRun`, `runRunSession`, coding swarm, turn driver, stop gate,
 * fork pool and session close. Scripted: the model's answers, the target app, the clock, the container engine.
 *   A. the model answers nothing until the Root's retries and fresh sessions are spent (`root_empty_response`);
 *   B. a slow lab copy makes the stop gate close before the run's own deadline, while a model call is under way.
 * Each has the ordinary case beside it, which passes.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { desc, eq } from 'drizzle-orm'
import type { PlannedSynthReply, SynthRequestView } from '../scripts/lib/synth-llm/types.ts'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { recordOriginBootFacts } from '../src/server/boundary/transport/origin-recovery-probe.ts'
import { runRunSession } from '../src/server/orchestration/run-session.ts'
import { createLlmTurnSource } from '../src/server/orchestration/run-session-turn-sources.ts'
import { reports } from '../src/server/storage/schema.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { withEnv } from './helpers/with-env.ts'
import { createSimEngine, type SimForkBehavior, simWorkerBackend } from './sim/sim-engine-exec.ts'
import { createSimProvider, createSimTapes } from './sim/sim-provider.ts'
import { createSimRuntime, SIM_EPOCH_MS } from './sim/sim-runtime.ts'
import { createLoopbackSimTarget } from './sim/sim-transport.ts'
import { mulberry32 } from './sim/stateful-sim.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const SEED = 5
const RECORDS = '/api/records'
const MAX_DURATION_MS = 300_000

type Brain = (view: SynthRequestView) => PlannedSynthReply

const call = (name: string, args: Record<string, unknown>): PlannedSynthReply => ({
  ...{ kind: 'tool_calls', label: name, calls: [{ name, arguments: args }] },
})
const text = (words: string): PlannedSynthReply => ({ kind: 'text', label: 'text', text: words })
const isRoot = (view: SynthRequestView): boolean => view.toolNames.includes('spawn_worker')

async function scan(t: TestContext, brain: Brain, behavior: SimForkBehavior) {
  const dir = storeScratchDir('kovo-state-proof-end-')
  // An attached origin makes the session look for the lab's containers: this engine has none.
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  writeFileSync(join(bin, 'docker'), '#!/bin/sh\nexit 1\n')
  chmodSync(join(bin, 'docker'), 0o755)
  const env = withEnv({
    ...{ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_OFFLINE: undefined, KOVO_NETWORK_FIXTURE: undefined },
    DOCKER_HOST: 'unix:///run/kovo-test/docker.sock',
    PATH: `${bin}:${process.env.PATH ?? ''}`,
  })
  const storage = openPrimedStore(dir)
  const random = t.mock.method(Math, 'random', mulberry32(SEED))
  try {
    const runtime = createSimRuntime(SEED)
    const target = createLoopbackSimTarget('vulnerable', SEED, 18_080)
    const forks = createSimEngine({ runtime, target, behavior })
    recordOriginBootFacts(target.origin, { healthPath: RECORDS, observedColdBootMs: 0 })
    const { runId, repoDir } = await setupApprovedRun(storage, {
      ...{ environment: 'local-lab', seeds: [target.origin], tier: 3, budgetUsd: 1_000 },
      personas: [
        {
          ...{ handle: 'member_a', roleLabel: 'tenant-a member', authKind: 'bearer' },
          ...{ secret: target.tokens.a, tenantRef: 'tenant-a' },
        },
      ],
    })
    rmSync(repoDir, { recursive: true }) // the seed orders no source-parsing thread
    storage.upsertEndpoint({
      ...{ runId, origin: target.origin, method: 'GET', pathTemplate: RECORDS, source: 'openapi' },
    })
    const provider = createSimProvider({
      ...{ seed: SEED, latency: createSimTapes(SEED).latency, runtime, brain },
      profiles: [{ id: 'p1', fault: () => undefined }],
    })
    const canaryBroker = new CanaryBroker({ storage })
    const { resolve, transport } = target
    const run = storage.run(runId)
    const graph = composeRun(
      {
        ...{ storage, canaryBroker, personaAuth: new PersonaAuthManager() },
        broker: new RequestBroker({ runtime, storage, canaryBroker, resolve, transport }),
        ...{ backend: simWorkerBackend(), forkSource: forks.forkSource },
        ...{ profiles: provider.profiles, providerSeams: provider.seams },
        ...{ signal: new AbortController().signal, maxDurationMs: MAX_DURATION_MS },
        permitted: () => true,
      },
      run,
    )
    const topology = { approvedHosts: () => 1, mountedRepos: () => 0, explicitOverride: 2 }
    await runtime.run(() => runRunSession(graph, run, createLlmTurnSource(topology)))
    const end = storage.eventsOfKinds(runId, ['v9.option7.completed']).at(-1)
    assert.ok(end, 'the engine ended without a failure')
    const [report] = storage.db
      .select()
      .from(reports)
      .where(eq(reports.runId, runId))
      .orderBy(desc(reports.version))
      .all()
    assert.ok(report, 'a report was saved')
    return {
      engineStop: end.detail['stopReason'],
      status: storage.run(runId).status,
      isPartial: report.partial,
      endedAtMs: runtime.wallNow() - SIM_EPOCH_MS,
      forkWaitsMs: forks.events.flatMap(e =>
        e.kind === 'checked_out' ? [e.atMs - e.askedAtMs] : [],
      ),
      modelCalls: provider.requests.length,
    }
  } finally {
    random.mock.restore()
    env[Symbol.dispose]()
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  }
}

const finish = () => call('finish_scan', { disposition: 'inconclusive', summary: 'done' })

describe('3.1 A: the model answers nothing', () => {
  test('normal: a Root that finishes the scan leaves a complete report', async t => {
    const s = await scan(t, finish, { kind: 'forkable' })
    t.diagnostic(JSON.stringify(s))
    assert.equal(s.engineStop, 'finished')
    assert.deepEqual([s.status, s.isPartial], ['complete', false])
  })

  test('CLAIM: a Root that stopped on empty answers must not leave a complete report', async t => {
    const s = await scan(t, () => text(''), { kind: 'forkable' })
    t.diagnostic(JSON.stringify(s))
    assert.equal(s.engineStop, 'root_empty_response', 'the engine knows why it stopped')
    assert.equal(s.isPartial, true, 'the saved report says that the scan did not finish')
  })
})

describe('3.1 B: the stop gate closes before the run deadline', () => {
  /** One worker reads once on a lab copy, then every agent keeps the model busy until the scan is stopped. */
  const untilStopped: Brain = view => {
    if (isRoot(view))
      return view.conversationTurn === 0
        ? call('spawn_worker', { duty: 'prover', area: RECORDS, brief: `verify ${RECORDS}` })
        : text('waiting for the worker')
    return view.conversationTurn === 0
      ? call('http_send', { principalId: 'member_a', method: 'GET', path: RECORDS })
      : text('still reading')
  }

  test('normal: quick lab copies, so the gate closes at the deadline and the report is partial', async t => {
    const s = await scan(t, untilStopped, { kind: 'forkable' })
    t.diagnostic(JSON.stringify(s))
    assert.equal(s.engineStop, 'deadline')
    assert.equal(s.isPartial, true)
  })

  test('CLAIM: a slow lab copy closes the gate earlier, and the report must still be partial', async t => {
    const s = await scan(t, untilStopped, { kind: 'slow_boot', bootMs: 40_000 })
    t.diagnostic(JSON.stringify(s))
    assert.equal(s.engineStop, 'deadline', 'the engine stopped on its deadline')
    assert.ok(s.endedAtMs < MAX_DURATION_MS - 15_000, 'before the deadline of the run itself')
    assert.equal(s.isPartial, true, 'the saved report says that the scan was cut')
  })
})
