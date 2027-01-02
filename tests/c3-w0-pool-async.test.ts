/**
 * Council 3 wave 0 (async `kovo-graph sql`, lazy shared-pool workspaces, `MemAvailable` sizing), Rung 1: the real query
 * engine and its child process, and the real seam sandbox over the real `createWorkerShellPool`. Only the Docker
 * boundary is simulated: a "container" is the worker image's own `shell_exec` runner on the host, with its mount paths
 * mapped to host dirs. Hermetic, < 5s.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it } from 'node:test'
import {
  resolveSwarmAgentHostCeiling,
  SWARM_AGENT_HOST_MEMORY_BOUNDS,
} from '../src/server/core/budgets/run-safety-budgets-workload.ts'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import { runKovoGraphBuiltin } from '../src/server/engine/coding-swarm/code-graph-plane.ts'
import type { WorkspaceLeaseMode } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import { createSeamSandbox } from '../src/server/engine/coding-swarm/seam-workspace.ts'
import { createWorkerShellPool } from '../src/server/engine/worker-shell-pool.ts'
import type { WorkerSessionOptions } from '../src/server/runtime/sandbox/worker-backend.ts'
import { createShellExecRunner } from '../worker/shell-exec.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const base = mkdtempSync(join(tmpdir(), 'c3-w0-'))
after(() => rmSync(base, { recursive: true, force: true }))

const counterSink = () => {
  const counts: Record<string, number> = {}
  const bump = (name: string, delta = 1): void => void (counts[name] = (counts[name] ?? 0) + delta)
  return { counts, bump }
}

describe('kovo-graph sql leaves the host event loop free', () => {
  it('timers keep firing while a slow query runs to its time ceiling', async t => {
    const hostDir = mkdtempSync(join(base, 'plane-'))
    const db = new DatabaseSync(join(hostDir, 'code-graph.sqlite'))
    db.exec("CREATE TABLE meta(key TEXT, value TEXT); INSERT INTO meta VALUES ('root', '/none')")
    db.close()
    writeFileSync(join(hostDir, 'code-graph.md'), '# code graph\n')
    const prev = process.env.KOVO_CODE_GRAPH_SQL_TIMEOUT_MS
    process.env.KOVO_CODE_GRAPH_SQL_TIMEOUT_MS = '600'
    t.after(() => {
      if (prev === undefined) delete process.env.KOVO_CODE_GRAPH_SQL_TIMEOUT_MS
      else process.env.KOVO_CODE_GRAPH_SQL_TIMEOUT_MS = prev
    })
    const { counts, bump } = counterSink()
    let ticks = 0
    let maxLagMs = 0
    let due = performance.now() + 50
    const timer = setInterval(() => {
      const now = performance.now()
      ticks += 1
      maxLagMs = Math.max(maxLagMs, now - due)
      due = now + 50
    }, 50)
    t.after(() => clearInterval(timer))
    const endless =
      'WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT count(*) FROM c'
    const plane = { hostDir, mountedAt: '/kovo-shared' }
    const r = await runKovoGraphBuiltin(plane, ['sql', endless], undefined, bump)
    assert.equal(r.exitCode, 1)
    assert.match(r.text, /exceeded the time ceiling 600 ms/)
    assert.equal(counts['code_graph.sql_async'], 1)
    assert.ok(ticks > 1, `a blocked event loop fires no timer (ticks=${ticks})`)
    checkPerfBudget({
      file: import.meta.filename,
      name: 'sql-timer-lag',
      ms: maxLagMs,
      budgetMs: 50,
    })
  })
})

function lab(leaseMode: WorkspaceLeaseMode, capacity: number) {
  const repo = mkdtempSync(join(base, 'repo-'))
  mkdirSync(join(repo, 'src'))
  writeFileSync(join(repo, 'src', 'users.ts'), 'export const tenantGuardNeedle = 1\n')
  writeFileSync(join(repo, 'src', 'big.txt'), 'line of source text\n'.repeat(4_000))
  const { counts, bump } = counterSink()
  const opened: WorkerSessionOptions[] = []
  const pool = createWorkerShellPool({
    assignmentId: 'a1',
    runId: 'run-c3',
    reposDir: repo,
    capacity,
    onCloseFailed: error => assert.fail(String(error)),
    onSlowStart: () => undefined,
    backend: {
      async openSession(_id, _signal, options) {
        opened.push(options)
        const scratchDir = options.scratchDir ?? mkdtempSync(join(base, 'container-tmp-'))
        const run = createShellExecRunner({ scratchDir })
        const mapped = (s: string): string =>
          options.scratchDir ? s.replaceAll('/kovo-scratch', options.scratchDir) : s
        return {
          close: async () => undefined,
          shellExec: req =>
            run({
              ...req,
              command: mapped(req.command),
              env: {
                ...(req.env?.PATH ? { PATH: mapped(req.env.PATH) } : {}),
                KOVO_REPO: repo,
                KOVO_SHARED: options.sharedDir ?? '',
              },
            }),
        }
      },
    },
  })
  const sandbox = createSeamSandbox({
    timeline: UNRECORDED_TURN0,
    pool,
    leaseMode,
    bump,
    seedSharedPlane: dir => writeFileSync(join(dir, 'code-graph.md'), 'graph summary\n'),
    runScratchDir: join(base, 'runs', `run_c3_${opened.length}_${capacity}_${leaseMode}`),
  })
  const signal = new AbortController().signal
  const close = async (): Promise<void> => {
    await sandbox.dispose()
    await pool.close()
  }
  return { pool, sandbox, counts, opened, signal, close }
}

describe('lazy shared-pool workspaces', () => {
  it('15 source sweeps + 3 kovo-run workers open exactly 3 dedicated containers', async t => {
    const l = lab('lazy_shared_pool', 4)
    t.after(l.close)
    const sweep = async (i: number) => {
      const ws = await l.sandbox.openWorkspace(`read-${i}`, l.signal)
      const grep = await ws.sandbox.execBash({ command: 'grep -rn tenantGuardNeedle src' })
      assert.match(grep.stdout, /^src\/users\.ts:1:/)
      const plane = await ws.sandbox.execBash({ command: 'cat "$KOVO_SHARED/code-graph.md"' })
      assert.equal(plane.stdout, 'graph summary\n')
    }
    const prove = async (i: number) => {
      const ws = await l.sandbox.openWorkspace(`prove-${i}`, l.signal)
      await ws.sandbox.execBash({ command: 'grep -rn tenantGuardNeedle src' })
      const shim = await ws.sandbox.execBash({ command: 'command -v kovo-run' })
      assert.equal(shim.stdout, `${ws.scratchDir}/.kovo-relay/bin/kovo-run\n`)
    }
    await Promise.all([
      ...Array.from({ length: 15 }, (_, i) => sweep(i)),
      ...Array.from({ length: 3 }, (_, i) => prove(i)),
    ])
    assert.equal(l.pool.stats().dedicated, 3)
    assert.ok(l.pool.stats().live <= 4, 'the shared sessions stay within pool capacity')
    assert.equal(l.counts['workspace.shared_pool_exec'], 33)
    assert.equal(l.counts['workspace.container_opened'], 3)
    assert.equal(l.counts['workspace.promoted.private_state'], 3)
    for (const o of l.opened) assert.ok(o.sharedDir, 'every container mounts the shared plane')
    assert.equal(l.opened.filter(o => o.scratchDir !== undefined).length, 3)
  })

  it('a promoted workspace keeps its scratch across commands and never returns to the pool', async t => {
    const l = lab('lazy_shared_pool', 1)
    t.after(l.close)
    const ws = await l.sandbox.openWorkspace('w1', l.signal)
    await ws.sandbox.execBash({ command: 'echo kept > /kovo-scratch/note' })
    const back = await ws.sandbox.execBash({ command: 'cat "$KOVO_SCRATCH/note"' })
    assert.equal(back.stdout, 'kept\n')
    await ws.sandbox.execBash({ command: 'ls src' })
    assert.equal(l.counts['workspace.shared_pool_exec'], undefined)
    assert.deepEqual(l.pool.stats(), { live: 0, idle: 0, waiting: 0, created: 1, dedicated: 1 })
  })

  it('an output past the inline ceiling spills into the private scratch, readable by the next command', async t => {
    const l = lab('lazy_shared_pool', 1)
    t.after(l.close)
    const ws = await l.sandbox.openWorkspace('w1', l.signal)
    const res = await ws.sandbox.execBash({ command: 'cat src/big.txt', maxInlineBytes: 32_768 })
    assert.ok(res.truncated)
    assert.ok(res.outputPath.startsWith(ws.scratchDir), res.outputPath)
    const lines = await ws.sandbox.execBash({ command: `wc -l < ${res.outputPath}` })
    assert.equal(lines.stdout.trim(), '4000')
    assert.equal(l.counts['workspace.promoted.output_spill'], 1)
    assert.equal(l.counts['workspace.shared_spill_drop_failed'], undefined)
    assert.equal(l.pool.stats().idle, 1, 'the pooled session dropped its copy and stays warm')
  })

  it('sticky_workspace (black-box runs) owns its container from the first command', async t => {
    const l = lab('sticky_workspace', 1)
    t.after(l.close)
    const ws = await l.sandbox.openWorkspace('w1', l.signal)
    await ws.sandbox.execBash({ command: 'true' })
    assert.deepEqual(l.pool.stats(), { live: 0, idle: 0, waiting: 0, created: 1, dedicated: 1 })
    await ws.release()
    assert.equal(l.pool.stats().dedicated, 0)
    assert.ok(existsSync(ws.shared.hostDir))
  })
})

describe('swarm agent ceiling from live memory headroom', () => {
  const agent = SWARM_AGENT_HOST_MEMORY_BOUNDS.bytesPerAgent
  it('sizes from MemAvailable minus the standby reserve, never below the Root itself', () => {
    const ceiling = (available: number, reserve: number) =>
      resolveSwarmAgentHostCeiling(
        { memAvailableBytes: available * agent, standbyReserveBytes: reserve * agent },
        { containerized: 1, containerless: 0, unopened: 0 },
      )
    // The running Root already left MemAvailable: it comes on top of the free slots.
    assert.equal(ceiling(20, 0), 21)
    assert.equal(ceiling(20, 8), 13)
    assert.equal(ceiling(20.9, 8), 13)
    assert.equal(ceiling(4, 8), 1)
    assert.equal(ceiling(Number.NaN, 0), 1)
  })
})
