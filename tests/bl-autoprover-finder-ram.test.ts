/**
 * Honest swarm memory accounting (Rung 1, hermetic): only an agent with a container of its own takes a host-memory
 * slot. The real seam sandbox runs over the real `createWorkerShellPool` and feeds the real `RootOrchestrator`; only the
 * Docker boundary (a "container" answers every command at once) and the worker sessions are simulated.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import {
  resolveSwarmAgentHostCeiling,
  SWARM_AGENT_HOST_MEMORY_BOUNDS,
} from '../src/server/core/budgets/run-safety-budgets-workload.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
  type RootWorkerSpec,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import {
  finderLeasesOf,
  type SwarmWorkspaceProvider,
} from '../src/server/engine/coding-swarm/run-artifacts.ts'
import {
  bindSeamWorkspace,
  disposeSeamWorkspace,
  seamWorkspaceFields,
} from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { countWorkerModes, type WorkerMode } from '../src/server/engine/coding-swarm/worker-mode.ts'
import { createWorkerShellPool } from '../src/server/engine/worker-shell-pool.ts'
import { emptySurfaceHost } from './helpers/root-surface-host.ts'

const SLOT = SWARM_AGENT_HOST_MEMORY_BOUNDS.bytesPerAgent
const NOW = 1_000_000
const never = new AbortController().signal

/** The production workspace provider of a white-box (`repo`) or black-box run. */
function providerOver(t: TestContext, repo: boolean) {
  const dir = mkdtempSync(join(tmpdir(), 'bl-ram-'))
  const pool = createWorkerShellPool({
    assignmentId: 'a1',
    runId: 'run-bl-ram',
    reposDir: repo ? dir : null,
    capacity: 2,
    onCloseFailed: error => assert.fail(String(error)),
    backend: {
      openSession: async () => ({
        close: async () => undefined,
        shellExec: async () => ({
          exitCode: 0,
          stdout: '',
          stderr: '',
          truncated: false,
          signal: null,
          timedOut: false,
          durationMs: 0,
          totalBytes: 0,
        }),
      }),
    },
  })
  const binding = bindSeamWorkspace(
    { seam: repo ? { signal: never, v9RepoDir: dir } : { signal: never }, bump: () => undefined },
    { kind: 'docker_pool', pool, runScratchDir: join(dir, 'scratch') },
    () => {},
    UNRECORDED_TURN0,
  )
  t.after(async () => {
    await disposeSeamWorkspace(binding)
    await pool.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { workspaces } = seamWorkspaceFields(binding)
  assert.ok(workspaces.kind === 'provisioned')
  return { pool, workspaces }
}

/** A Root over `slots` container slots (its own included) and a budget that affords far more lanes than that. */
function rootOver(provider: SwarmWorkspaceProvider, slots: number) {
  const running: RootWorkerSpec[] = []
  const counters: string[] = []
  const host: RootOrchestrationHost = {
    ...emptySurfaceHost(),
    launch: spec => void running.push(spec),
    isRunning: id => running.some(s => s.workerId === id),
    stopWorker: () => 'not_running',
    activeChildren: () => running.length,
    activeModes: () => countWorkerModes(running.map(s => s.mode)),
    finderLeases: () =>
      finderLeasesOf(
        provider,
        running.filter(s => s.mode === 'finder').map(s => s.workerId),
      ),
    uncollectedReports: () => 0,
    waitForWorkers: async () => ({ text: '{}', reports: 0, openLeads: 0 }),
    provesRun: () => ({ authz: 0, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    proveRejects: () => ({
      split: { notApplicable: 0, noRound: 0, hostUnarmed: 0, kernelOpen: 0, transient: 0 },
    }),
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    spendUsd: () => 0,
    elapsedSec: () => 1,
    counter: name => void counters.push(name),
  }
  const root = new RootOrchestrator({
    cfg: { budgetUsd: 50, deadlineMs: NOW + 600_000 },
    board: new SwarmBoard(() => assert.fail('no truncation expected')),
    host,
    rootId: 'root',
    hostMemory: { memAvailableBytes: slots * SLOT, standbyReserveBytes: 0 },
    leadPacket: () => null,
    now: () => NOW,
  })
  const spawn = async (mode: WorkerMode): Promise<string> => {
    const args = JSON.stringify({ area: 'src', brief: 'x', mode })
    const out = await root.dispatch({
      id: 'c',
      type: 'function',
      function: { name: 'spawn_worker', arguments: args },
    })
    assert.ok(out.kind === 'output')
    return out.text
  }
  const spawnAll = async (mode: WorkerMode, n: number): Promise<void> => {
    for (let i = 0; i < n; i++) assert.match(await spawn(mode), /^spawned /)
  }
  return { root, running, counters, spawn, spawnAll }
}

describe('containerless finders take no container slot', () => {
  it('white-box finders on the shared pool outnumber the container slots and leave them to provers', async t => {
    const { pool, workspaces } = providerOver(t, true)
    const r = rootOver(workspaces, 4)
    await r.spawnAll('finder', 12)
    for (const s of r.running) {
      const ws = await workspaces.open(s.workerId, never)
      await ws.sandbox.execBash({ command: 'grep -rn handler src' })
    }
    assert.equal(pool.stats().dedicated, 0)
    await r.spawnAll('prover', 3)
    assert.match(await r.spawn('prover'), /refused: active_children=15 max_children=15 \(host con/)
    assert.ok(r.counters.includes('root.spawn.refused_container_memory'))
  })
})

describe('containerized workers stay charged', () => {
  it('a finder that opens its own container takes a slot until its workspace is released', async t => {
    const { pool, workspaces } = providerOver(t, true)
    const r = rootOver(workspaces, 3)
    await r.spawnAll('finder', 2)
    const opened = []
    for (const s of r.running) {
      const ws = await workspaces.open(s.workerId, never)
      await ws.sandbox.execBash({ command: 'echo note > /kovo-scratch/note' })
      opened.push(ws)
    }
    assert.equal(pool.stats().dedicated, 2)
    assert.equal(workspaces.leaseModeOf('w1'), 'sticky_workspace')
    assert.match(await r.spawn('prover'), /^\[host facts\] spawn_worker refused/)
    r.running.shift()
    await opened[0]!.release()
    assert.equal(workspaces.leaseModeOf('w1'), 'lazy_shared_pool')
    await r.spawnAll('prover', 1)
  })

  it('black-box finders own a container from the start, so they are charged like provers', async t => {
    const r = rootOver(providerOver(t, false).workspaces, 4)
    await r.spawnAll('finder', 3)
    assert.match(await r.spawn('finder'), /refused: active_children=3 max_children=3$/)
  })

  it('a host-only run keeps one slot per agent', async () => {
    const r = rootOver({ kind: 'host_only', reason: 'test' }, 2)
    await r.spawnAll('finder', 1)
    assert.match(await r.spawn('finder'), /refused/)
  })
})

describe('finders and queued provers do not starve each other', () => {
  it('a prover backlog fills the slots, and finder spawns are still admitted and shown as open', async t => {
    const r = rootOver(providerOver(t, true).workspaces, 4)
    await r.spawnAll('prover', 3)
    for (let queued = 0; queued < 25; queued++) assert.match(await r.spawn('prover'), /refused/)
    assert.match(r.root.hostFacts(), /idle_worker_slots=1\b/)
    await r.spawnAll('finder', 20)
    assert.equal(r.running.length, 23)
  })

  it('the ceiling never refuses a containerless agent, also past an overcommitted headroom', () => {
    const memory = { memAvailableBytes: 4 * SLOT, standbyReserveBytes: SLOT }
    const at = (
      containerized: number,
      containerless: number,
      nextAgent: 'containerized' | 'containerless',
    ) => resolveSwarmAgentHostCeiling(memory, { containerized, containerless, nextAgent })
    assert.equal(at(1, 0, 'containerized'), 3)
    assert.equal(at(1, 40, 'containerized'), 43)
    assert.equal(at(3, 40, 'containerized'), 43, 'full: the next container is refused')
    assert.equal(at(3, 40, 'containerless'), 44)
    assert.equal(at(9, 40, 'containerized'), 49, 'promotions past the headroom admit no container')
    assert.equal(at(9, 40, 'containerless'), 50)
  })
})
