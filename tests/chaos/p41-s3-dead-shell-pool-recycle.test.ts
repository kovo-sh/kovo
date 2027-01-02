/**
 * Mid-run worker container death ($0, offline): the REAL seam sandbox over the REAL `createWorkerShellPool`, and the
 * REAL coding-swarm engine on top of both. Faults land only at the container boundary: a "container" is the worker
 * image's own `shell_exec` runner on the host, and a killed one refuses every later command, like a dead bridge child.
 *
 *   1. A pooled read-only shell dies: its slot is never handed out again and the command succeeds in a fresh container.
 *   2. A promoted workspace's container dies: it is evicted once (parallel commands included), the scratch survives, and a
 *      command whose host builtin already ran is never replayed.
 *   3. One worker's containers keep dying while its siblings' work: that worker retires alone and the run completes; a
 *      run-wide outage (from the start, or after healthy calls) still fails closed.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import type { PlannedSynthReply, SynthRequestView } from '../../scripts/lib/synth-llm/types.ts'
import { createSynthLlmServer } from '../../scripts/lib/synth-llm/server.ts'
import { UNRECORDED_TURN0 } from '../../src/server/observability/turn0-timeline.ts'
import { codingSwarmEngine } from '../../src/server/engine/coding-swarm/coordinator-engine.ts'
import {
  WorkerScratch,
  type WorkspaceLeaseMode,
} from '../../src/server/engine/coding-swarm/run-artifacts.ts'
import {
  settlementFailsClosed,
  SwarmRunFailedError,
} from '../../src/server/engine/coding-swarm/run-failure-settlement.ts'
import { createSeamSandbox } from '../../src/server/engine/coding-swarm/seam-workspace.ts'
import { SessionShell } from '../../src/server/engine/coding-swarm/session-shell.ts'
import {
  emptyShellHealthTally,
  WorkerShellHealth,
} from '../../src/server/engine/coding-swarm/shell-health.ts'
import { createWorkerShellPool } from '../../src/server/engine/worker-shell-pool.ts'
import { WorkerSandboxStartupError } from '../../src/server/runtime/sandbox/worker-sandbox-startup-error.ts'
import { createShellExecRunner } from '../../worker/shell-exec.ts'
import {
  bashReply,
  chaosRunId,
  chaosRuntime,
  finishReply,
  proveReply,
  readingRoot,
  seamLlm,
  synthPool,
  textReply,
  toolReply,
} from '../helpers/engine-chaos-harness.ts'
import { withEnv } from '../helpers/with-env.ts'

const env = withEnv({ KOVO_ALLOW_LOCAL_MODEL: '1', KOVO_OFFLINE: undefined })
const base = mkdtempSync(join(tmpdir(), 'p41-s3-'))
after(() => {
  env[Symbol.dispose]()
  rmSync(base, { recursive: true, force: true })
})

/** One simulated container: `served` counts commands sent to it, `dead` refuses them. */
interface Container {
  readonly sticky: boolean
  dead: boolean
  closed: number
  served: number
}

/** When a command kills the container it runs in: before it runs, or after it ran (its result is lost). */
type Fault = (command: string, c: Container) => 'before' | 'after' | Error | null

function lab(fault: Fault, leaseMode: WorkspaceLeaseMode = 'lazy_shared_pool') {
  const repo = mkdtempSync(join(base, 'repo-'))
  mkdirSync(join(repo, 'src'))
  writeFileSync(join(repo, 'src', 'a.ts'), 'export const needle = 1\n')
  const counts: Record<string, number> = {}
  const containers: Container[] = []
  const pool = createWorkerShellPool({
    assignmentId: 'a1',
    runId: 'run-p41',
    reposDir: repo,
    capacity: 2,
    onCloseFailed: error => assert.fail(String(error)),
    onSlowStart: () => undefined,
    backend: {
      async openSession(_id, _signal, options) {
        const scratchDir = options.scratchDir ?? mkdtempSync(join(base, 'tmp-'))
        const c: Container = {
          sticky: options.scratchDir !== undefined,
          dead: false,
          closed: 0,
          served: 0,
        }
        containers.push(c)
        const run = createShellExecRunner({ scratchDir })
        const mapped = (s: string): string => s.replaceAll('/kovo-scratch', scratchDir)
        return {
          close: async () => void (c.closed += 1),
          async shellExec(req) {
            c.served += 1
            if (c.dead) throw new Error('Worker session is closed.')
            const hit = fault(req.command, c)
            if (hit instanceof Error) throw hit
            c.dead = hit !== null
            if (hit === 'before') throw new Error('container killed')
            const res = await run({
              ...req,
              command: mapped(req.command),
              env: { KOVO_REPO: repo, ...(req.env?.PATH ? { PATH: mapped(req.env.PATH) } : {}) },
            })
            if (hit === 'after') throw new Error('container killed')
            return res
          },
        }
      },
    },
  })
  const sandbox = createSeamSandbox({
    timeline: UNRECORDED_TURN0,
    pool,
    leaseMode,
    bump: (name, delta = 1) => void (counts[name] = (counts[name] ?? 0) + delta),
    seedSharedPlane: () => undefined,
    runScratchDir: mkdtempSync(join(base, 'run-')),
  })
  const close = async (): Promise<void> => {
    await sandbox.dispose()
    await pool.close()
  }
  return { pool, sandbox, counts, containers, close, signal: new AbortController().signal }
}

/** Kills the container of the first `n` commands containing `marker`. */
const killFirst = (marker: string, n: number, when: 'before' | 'after' = 'before'): Fault => {
  let left = n
  return command => (command.includes(marker) && left-- > 0 ? when : null)
}

/** The production session shell (tally + streak) over one workspace. */
function sessionShell(scratchDir: string) {
  const tally = emptyShellHealthTally()
  const shell = new SessionShell({
    scratch: new WorkerScratch(scratchDir, undefined),
    outputsDir: join(scratchDir, 'outputs'),
    toolOutputMaxBytes: 32_768,
    health: new WorkerShellHealth(tally, 'w1'),
    signal: new AbortController().signal,
    deadlineMs: () => undefined,
    now: () => 0,
    counter: () => undefined,
  })
  return { shell, tally }
}

describe('a dead container is replaced under the command it interrupted', () => {
  it('pooled read-only shell: the dead slot is never reused and no fault reaches the worker', async t => {
    const l = lab(killFirst('needle', 1))
    t.after(l.close)
    const ws = await l.sandbox.openWorkspace('w1', l.signal)
    const { shell, tally } = sessionShell(ws.scratchDir)
    const bash = (command: string) => shell.exec(ws.sandbox, command, undefined, 'default')
    assert.equal((await bash('ls src')).output.text.trim(), 'a.ts')
    const hit = await bash('grep -c needle src/a.ts')
    assert.equal(hit.kind, 'answered')
    assert.equal(hit.output.text.trim(), '1')
    const [dead, fresh] = l.containers
    assert.ok(dead && fresh)
    assert.deepEqual([dead.sticky, dead.closed, dead.served], [false, 1, 2])
    assert.equal(fresh.dead, false)
    assert.equal(l.counts['workspace.shell_replaced'], 1)
    assert.deepEqual([l.pool.stats().live, l.pool.stats().idle], [0, 0], 'the slot is free again')

    const sibling = await l.sandbox.openWorkspace('w2', l.signal)
    assert.equal((await sibling.sandbox.execBash({ command: 'ls src' })).exitCode, 0)
    assert.equal(dead.served, 2, 'a later pooled lease never reaches the dead container')
    assert.deepEqual([tally.shellCallsSucceeded, tally.sandboxInfraErrors], [2, 0])
  })

  it('pooled shells that all died while idle cost one replacement, not one failure each', async t => {
    const l = lab(() => null)
    t.after(l.close)
    const [a, b] = await Promise.all(['w1', 'w2'].map(id => l.sandbox.openWorkspace(id, l.signal)))
    assert.ok(a && b)
    await Promise.all([a, b].map(w => w.sandbox.execBash({ command: 'ls src' })))
    assert.equal(l.pool.stats().idle, 2)
    for (const c of l.containers) c.dead = true
    assert.equal((await a.sandbox.execBash({ command: 'ls src' })).exitCode, 0)
    assert.equal((await b.sandbox.execBash({ command: 'ls src' })).exitCode, 0)
    assert.equal(l.pool.stats().idle, 0, 'both dead sessions left the pool')
  })

  it('the per-call sandbox port replaces a dead shell too', async t => {
    const l = lab(killFirst('needle', 1))
    t.after(l.close)
    const res = await l.sandbox.port.execBash({ command: 'grep -c needle src/a.ts' })
    assert.equal(res.exitCode, 0)
    assert.equal(l.counts['sandbox.shell_replaced'], 1)
  })

  it('promoted workspace: the dead container is evicted, the scratch survives, the command succeeds', async t => {
    const l = lab(killFirst('cat', 1))
    t.after(l.close)
    const ws = await l.sandbox.openWorkspace('w1', l.signal)
    const { shell, tally } = sessionShell(ws.scratchDir)
    const bash = (command: string) => shell.exec(ws.sandbox, command, undefined, 'default')
    await bash('echo kept > /kovo-scratch/note')
    const back = await bash('cat /kovo-scratch/note')
    assert.equal(back.output.text.trim(), 'kept')
    assert.deepEqual(
      l.containers.map(c => [c.sticky, c.dead, c.closed]),
      [
        [true, true, 1],
        [true, false, 0],
      ],
    )
    assert.equal(l.pool.stats().dedicated, 1)
    assert.deepEqual([tally.shellCallsSucceeded, tally.sandboxInfraErrors], [2, 0])
  })

  it('parallel commands that break on one container share its replacement', async t => {
    const l = lab(() => null, 'sticky_workspace')
    t.after(l.close)
    const ws = await l.sandbox.openWorkspace('w1', l.signal)
    await ws.sandbox.execBash({ command: 'true' })
    assert.ok(l.containers[0])
    l.containers[0].dead = true
    const all = await Promise.all(
      [1, 2, 3, 4].map(i => ws.sandbox.execBash({ command: `sleep 0.0${i}; echo ${i}` })),
    )
    assert.deepEqual(
      all.map(r => r.exitCode),
      [0, 0, 0, 0],
    )
    assert.equal(l.containers.length, 2, 'no command evicted the replacement of another')
    assert.equal(l.containers[1]?.closed, 0)
  })

  it('a command whose host builtin already ran is surfaced, never replayed', async t => {
    const l = lab(killFirst('kovo-board', 1, 'after'), 'sticky_workspace')
    // The shim's own frame, addressed from inside the scratch (the lab has no `/kovo-scratch` mount to dial).
    const frame = [
      "const token = require('fs').readFileSync('.kovo-relay/token', 'utf8').trim()",
      "const body = JSON.stringify({ v: 1, token, builtin: 'kovo-board', argv: ['read'] })",
      "const opts = { socketPath: '.kovo-relay.sock', path: '/relay', method: 'POST' }",
      "require('http').request(opts, r => r.resume()).end(body)",
    ].join(';')
    t.after(l.close)
    const ws = await l.sandbox.openWorkspace('w1', l.signal)
    const command = `cd /kovo-scratch && echo ran >> log && node -e "${frame}"`
    await assert.rejects(ws.sandbox.execBash({ command }), /container killed/)
    assert.equal(readFileSync(join(ws.scratchDir, 'log'), 'utf8'), 'ran\n')
    assert.equal(l.counts['workspace.relay.token_rejected'], undefined)
    assert.equal(l.counts['workspace.shell_replay_refused'], 1)
    assert.equal((await ws.sandbox.execBash({ command: 'true' })).exitCode, 0)
  })

  it('a sandbox that cannot start at all is surfaced on the first command', async t => {
    const l = lab(() => new WorkerSandboxStartupError('WORKER_IMAGE_MISSING', 'no image'))
    t.after(l.close)
    const ws = await l.sandbox.openWorkspace('w1', l.signal)
    await assert.rejects(ws.sandbox.execBash({ command: 'ls' }), /WORKER_IMAGE_MISSING/)
    assert.equal(l.containers.length, 1)
  })
})

// -------------------------------------------------------------------------------------------------
// 3. Persistent replacement failure, through the real engine
// -------------------------------------------------------------------------------------------------

const TARGET = 'http://app.test'
const isRoot = (v: SynthRequestView): boolean => v.toolNames.includes('spawn_worker')
const outputs = (v: SynthRequestView): string => v.results.map(r => r.output).join('\n')
const workerOf = (v: SynthRequestView): string => v.sessionKey.split(':').at(-1) ?? ''
const spawn = (area: string) =>
  toolReply(`spawn-${area}`, 'spawn_worker', { duty: 'prover', area, brief: area })
/** Sleeps until a worker has something for the Root. */
const waitTurn = () => textReply('wait', 'Waiting for the workers.')

type SwarmBrain = (view: SynthRequestView, rootText: string) => PlannedSynthReply

async function runSwarm(label: string, brain: SwarmBrain, fault: Fault) {
  const l = lab(fault)
  let rootText = (): string => ''
  const server = await createSynthLlmServer()
  try {
    const { pool } = synthPool(server, v => brain(v, rootText()), [() => undefined])
    const runId = chaosRunId(label)
    const read = readingRoot(seamLlm(runId, pool).llm)
    rootText = read.rootText
    let receipts = 0
    const { rt, c } = chaosRuntime({
      runId,
      target: TARGET,
      llm: read.llm,
      kernel: {
        runProofScript: async i => ({
          confirmed: true,
          oracle: i.oracle,
          round: 2,
          receiptId: `rcpt-${++receipts}`,
          receipt: {},
        }),
      },
    })
    const wired = {
      ...rt,
      sandbox: l.sandbox.port,
      workspaces: {
        kind: 'provisioned' as const,
        ...l.sandbox,
        open: l.sandbox.openWorkspace,
      },
    }
    const run = await codingSwarmEngine
      .run(wired, {
        target: TARGET,
        budgetUsd: 1,
        signal: AbortSignal.timeout(8_000),
        deadlineMs: undefined,
      })
      .then(
        result => ({ kind: 'completed' as const, result }),
        (error: unknown) => ({ kind: 'failed' as const, error }),
      )
    return { run, c, counts: l.counts }
  } finally {
    await server.close()
    await l.close()
  }
}

function assertDeadShellFailure(
  run: Awaited<ReturnType<typeof runSwarm>>['run'],
  succeeded: number,
): void {
  assert.ok(run.kind === 'failed', JSON.stringify(run))
  assert.ok(run.error instanceof SwarmRunFailedError, String(run.error))
  const s = run.error.settlement
  assert.ok(s.kind === 'sandbox_dead_shell_mid_run', run.error.message)
  assert.equal(s.tally.shellCallsSucceeded, succeeded)
  assert.equal(settlementFailsClosed(s), true)
}

describe('a shell that stays dead through its replacements', () => {
  it('retires its worker alone: the sibling keeps its shell, its finding lands, the run completes', async () => {
    let retired = false
    const { run, c } = await runSwarm(
      'one-dead-worker',
      (v, rootText) => {
        if (!isRoot(v)) {
          if (workerOf(v) === 'w1') return bashReply('doomed', 'ls src # doomed')
          if (outputs(v).includes('CONFIRMED'))
            return toolReply('done', 'end_task', { summary: 'area covered' })
          return retired
            ? proveReply('sibling-prove', 'GET /api/items/{id}')
            : bashReply('sibling', 'sleep 0.02; ls src')
        }
        const n = v.results.length
        if (n === 0) return bashReply('root', 'ls src')
        if (n === 1) return spawn('svc/doomed')
        if (n === 2) return spawn('svc/healthy')
        retired ||= rootText.includes('"status":"failed_isolated"')
        return retired ? finishReply('finish') : waitTurn()
      },
      command => (command.includes('doomed') ? 'before' : null),
    )
    assert.ok(run.kind === 'completed', run.kind === 'failed' ? String(run.error) : '')
    assert.equal(run.result.confirmedCount, 1)
    assert.equal(c('worker.failed_isolated.sandbox_dead'), 1)
    assert.equal(c('worker.stop.failed_isolated'), 1)
    assert.equal(c('worker.failed.sandbox_dead'), undefined)
    assert.equal(c('stop.finished'), 1)
  })

  it('fails the run closed when no shell call ever succeeded', async () => {
    const { run, c } = await runSwarm(
      'dead-from-start',
      v => (isRoot(v) && v.results.length === 0 ? spawn('svc/a') : isRoot(v) ? waitTurn() : ls()),
      () => 'before',
    )
    assertDeadShellFailure(run, 0)
    assert.equal(c('worker.failed.sandbox_dead'), 1)
  })

  it('fails the run closed when every shell dies after healthy calls', async () => {
    let down = false
    const { run, c } = await runSwarm(
      'outage-mid-run',
      v => {
        if (!isRoot(v)) return ls()
        const n = v.results.length
        if (n === 0) return ls()
        down = true
        return n === 1 ? spawn('svc/a') : n === 2 ? spawn('svc/b') : waitTurn()
      },
      () => (down ? 'before' : null),
    )
    assertDeadShellFailure(run, 1)
    assert.equal(c('worker.failed_isolated.sandbox_dead'), 1, 'the first death alone is one worker')
    assert.equal(c('worker.failed.sandbox_dead'), 1, 'the second with no success since is run-wide')
  })
})

function ls() {
  return bashReply('ls', 'ls src')
}
