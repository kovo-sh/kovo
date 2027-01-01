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
  workerLeasesOf,
  type SwarmWorkspaceProvider,
} from '../src/server/engine/coding-swarm/run-artifacts.ts'
import {
  bindSeamWorkspace,
  disposeSeamWorkspace,
  seamWorkspaceFields,
} from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { SWARM_COORDINATOR_CONVERSATION_ID } from '../src/server/engine/coding-swarm/types.ts'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { createWorkerShellPool } from '../src/server/engine/worker-shell-pool.ts'
import { emptySurfaceHost } from './helpers/root-surface-host.ts'
import { moneyLeft } from './helpers/main-part-money.ts'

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
    onSlowStart: () => undefined,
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

/**
 * A Root over `slots` container slots (its own included) and a budget that affords far more lanes than that;
 * `openContainers` counts the containers really open right now.
 */
function rootOver(provider: SwarmWorkspaceProvider, slots: number, openContainers: () => number) {
  const running: RootWorkerSpec[] = []
  const host: RootOrchestrationHost = {
    ...emptySurfaceHost(),
    launch: spec => void running.push(spec),
    isRunning: id => running.some(s => s.workerId === id),
    stopWorker: () => 'not_running',
    activeChildren: () => running.length,
    workerLeases: () =>
      workerLeasesOf(
        provider,
        SWARM_COORDINATOR_CONVERSATION_ID,
        running.map(s => s.workerId),
      ),
    uncollectedReports: () => 0,
    provesRun: () => ({ authz: 0, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    proveRejects: () => ({
      split: {
        policySealed: 0,
        notApplicable: 0,
        noRound: 0,
        hostUnarmed: 0,
        kernelOpen: 0,
        transient: 0,
      },
    }),
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    spendUsd: () => 0,
    mainPartMoney: () => moneyLeft(50, 0),
    elapsedSec: () => 1,
    counter: () => {},
  }
  const board = new SwarmBoard(() => assert.fail('no truncation expected'))
  const root = new RootOrchestrator({
    cfg: { budgetUsd: 50, deadlineMs: NOW + 600_000 },
    board,
    host,
    rootId: 'root',
    // As the kernel reports it: only an open container has left `MemAvailable`, a spawn alone changes nothing.
    hostMemory: () => ({
      memAvailableBytes: (slots - openContainers()) * SLOT,
      standbyReserveBytes: 0,
    }),
    leadPacket: () => null,
    now: () => NOW,
  })
  const spawn = async (): Promise<string> => {
    const args = JSON.stringify({ duty: 'prover', area: 'src', brief: 'x' })
    const out = await root.dispatch({
      id: 'c',
      type: 'function',
      function: { name: 'spawn_worker', arguments: args },
    })
    assert.ok(out.kind === 'output')
    return out.text
  }
  const spawnAll = async (n: number): Promise<void> => {
    for (let i = 0; i < n; i++) assert.match(await spawn(), /^spawned /)
  }
  return { root, running, spawn, spawnAll }
}

describe('containerless workers take no container slot', () => {
  it('white-box workers on the shared pool outnumber the container slots', async t => {
    const { pool, workspaces } = providerOver(t, true)
    const r = rootOver(workspaces, 4, () => pool.stats().dedicated)
    await r.spawnAll(12)
    for (const s of r.running) {
      const ws = await workspaces.open(s.workerId, never)
      await ws.sandbox.execBash({ command: 'grep -rn handler src' })
    }
    assert.equal(pool.stats().dedicated, 0)
    assert.match(await r.spawn(), /^spawned w13 /)
    assert.match(r.root.hostFacts(), / active_children=13 /)
  })
})

describe('containerized workers stay charged', () => {
  it('a worker that opens its own container takes a slot until its workspace is released', async t => {
    const { pool, workspaces } = providerOver(t, true)
    const r = rootOver(workspaces, 3, () => pool.stats().dedicated)
    await r.spawnAll(2)
    const opened = []
    for (const s of r.running) {
      const ws = await workspaces.open(s.workerId, never)
      await ws.sandbox.execBash({ command: 'echo note > /kovo-scratch/note' })
      opened.push(ws)
    }
    assert.equal(pool.stats().dedicated, 2)
    assert.equal(workspaces.leaseModeOf('w1'), 'sticky_workspace')
    const rootWs = await workspaces.open(SWARM_COORDINATOR_CONVERSATION_ID, never)
    await rootWs.sandbox.execBash({ command: 'echo note > /kovo-scratch/note' })
    // The Root and both workers hold all 3 slots: no memory is left for one more, wherever it opens.
    assert.match(r.root.hostFacts(), / idle_worker_slots=0 max_children=2 /)
    assert.match(await r.spawn(), /refused: active_children=2 max_children=2$/)
    r.running.shift()
    await opened[0]!.release()
    assert.equal(workspaces.leaseModeOf('w1'), 'lazy_shared_pool')
    assert.match(r.root.hostFacts(), / active_children=1 idle_worker_slots=1 max_children=2 /)
  })

  it('black-box workers own a container from the start, so they are charged from the spawn on', async t => {
    const { pool, workspaces } = providerOver(t, false)
    const r = rootOver(workspaces, 4, () => pool.stats().dedicated)
    await r.spawnAll(3)
    // No container is open and `MemAvailable` has not moved: the 4 free slots are the Root's and the 3 workers'.
    assert.equal(pool.stats().dedicated, 0)
    assert.match(await r.spawn(), /refused: active_children=3 max_children=3$/)
    // Each slot is charged once, whether its container is still to open or has already left `MemAvailable`.
    for (const id of [SWARM_COORDINATOR_CONVERSATION_ID, ...r.running.map(s => s.workerId)]) {
      const ws = await workspaces.open(id, never)
      assert.equal(workspaces.containerOpen(id), false, 'an open workspace has no container yet')
      await ws.sandbox.execBash({ command: 'id' })
      assert.equal(workspaces.containerOpen(id), true)
      assert.match(await r.spawn(), /refused: active_children=3 max_children=3$/)
    }
    assert.equal(pool.stats().dedicated, 4)
  })

  it('a host-only run keeps one slot per agent', async () => {
    const r = rootOver({ kind: 'host_only', reason: 'test' }, 2, () => 0)
    await r.spawnAll(1)
    assert.match(await r.spawn(), /refused/)
  })
})

describe('the host agent ceiling', () => {
  it('is every running agent plus the slots free right now, containerless agents included', () => {
    const at = (freeSlots: number, containerized: number, containerless: number, unopened = 0) =>
      resolveSwarmAgentHostCeiling(
        { memAvailableBytes: (freeSlots + 1) * SLOT, standbyReserveBytes: SLOT },
        { containerized, containerless, unopened },
      )
    assert.equal(at(3, 1, 0), 4)
    assert.equal(at(3, 1, 40), 44)
    assert.equal(at(3, 3, 40, 2), 44, 'a container still to open keeps its slot')
    assert.equal(at(3, 4, 0, 4), 4, 'more to open than slots free: nobody else is admitted')
    assert.equal(at(0, 3, 40), 43, 'no free slot: nobody else is admitted')
    assert.equal(at(-1, 9, 40), 49, 'an overcommitted host admits nobody and stops nobody')
  })
})
