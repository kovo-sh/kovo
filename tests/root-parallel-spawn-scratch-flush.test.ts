/**
 * Root parallel fan-out + UID-safe scratch flush, Rung 1 (<5s, no Docker, no LLM):
 *
 * - Root `spawn_worker` / `message_worker` calls are `concurrent` (a multi-spawn turn runs as ONE parallel tool batch),
 *   while `finish_scan` stays an `ordered` barrier;
 * - the Root prompts delegate lease-first: shared plane pointers, multi-spawn fan-out, no solo direct-probing line;
 * - a released sticky workspace widens ONLY entries its own UID owns (real GNU find over a loopback scratch dir):
 *   foreign-UID entries are skipped / pruned without `workspace.scratch_chmod_failed`, symlinks are never followed;
 * - the flush runs under the registered physical unwind grace `SWARM_DRAIN_FLUSH_GRACE_MS`.
 */
import assert from 'node:assert/strict'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, test, type TestContext } from 'node:test'
import {
  MAX_SHELL_TIMEOUT_MS,
  MIN_SHELL_TIMEOUT_MS,
} from '../src/server/core/budgets/run-safety-budgets-shell.ts'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import { SWARM_DRAIN_FLUSH_GRACE_MS } from '../src/server/core/budgets/run-safety-budgets-swarm.ts'
import { renderRootBrief } from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import {
  sessionCallScheduling,
  type SwarmSessionRole,
} from '../src/server/engine/coding-swarm/root-session.ts'
import { createSeamSandbox } from '../src/server/engine/coding-swarm/seam-workspace.ts'
import type { SwarmLlmToolCall } from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import {
  buildWorkerSystemPrompt,
  SESSION_OPENING_TAIL,
  WORKER_WORKFLOW_LINE,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { runToolCallBatch } from '../src/server/engine/coding-swarm/tool-surface.ts'
import { resolveRunScratchRoot } from '../src/server/runtime/sandbox/worker-backend-mounts.ts'
import { spawnDisposable } from './helpers/disposable.ts'

const ROOT: SwarmSessionRole = { kind: 'root', orchestrator: {} as never, brief: '' }
const CHILD: SwarmSessionRole = { kind: 'subworker', duty: 'prover', brief: '' }
const call = (name: string, i: number): SwarmLlmToolCall => ({
  id: `c${i}`,
  type: 'function',
  function: { name, arguments: '{}' },
})

test('Root spawn_worker / message_worker are concurrent; finish_scan stays ordered', () => {
  assert.equal(sessionCallScheduling(ROOT, call('spawn_worker', 0)), 'concurrent')
  assert.equal(sessionCallScheduling(ROOT, call('message_worker', 0)), 'concurrent')
  assert.equal(sessionCallScheduling(ROOT, call('finish_scan', 0)), 'ordered')
  // A child has no control tools: the name is a plain (non-bash) call on its surface.
  assert.equal(sessionCallScheduling(CHILD, call('finish_scan', 0)), 'concurrent')
})

async function batchCounters(names: readonly string[]): Promise<{
  readonly counts: Map<string, number>
  readonly order: string[]
}> {
  const counts = new Map<string, number>()
  const order: string[] = []
  await runToolCallBatch(
    names.map((n, i) => call(n, i)),
    {
      schedule: c => sessionCallScheduling(ROOT, c),
      execute: async c => c.id,
      commit: async (_c, id) => void order.push(id),
      stopped: () => false,
      counter: name => void counts.set(name, (counts.get(name) ?? 0) + 1),
    },
  )
  return { counts, order }
}

test('a multi-spawn Root turn runs as one parallel batch; finish_scan splits it', async () => {
  const fan = await batchCounters([
    'spawn_worker',
    'spawn_worker',
    'spawn_worker',
    'message_worker',
  ])
  assert.equal(fan.counts.get('tool_batch.parallel'), 1)
  assert.equal(fan.counts.get('tool_batch.single') ?? 0, 0)
  assert.deepEqual(fan.order, ['c0', 'c1', 'c2', 'c3'], 'results commit in call-index order')
  const barrier = await batchCounters(['spawn_worker', 'finish_scan', 'spawn_worker'])
  assert.equal(barrier.counts.get('tool_batch.parallel') ?? 0, 0)
  assert.equal(barrier.counts.get('tool_batch.single'), 3)
})

test('a multi-tool turn ending in finish_scan commits its whole fan-out before the finish', async () => {
  const turn = await batchCounters([
    'spawn_worker',
    'spawn_worker',
    'message_worker',
    'finish_scan',
  ])
  assert.equal(turn.counts.get('tool_batch.parallel'), 1, 'the fan-out is one parallel batch')
  assert.equal(turn.counts.get('tool_batch.single'), 1, 'finish_scan runs alone, after it')
  assert.deepEqual(turn.order, ['c0', 'c1', 'c2', 'c3'])
})

test('Root prompts delegate while workers run, and a solo Root owns the full loop, over the shared plane pointers, with a condition-gated spawn opening', () => {
  const briefOf = (maxChildren: number): string =>
    renderRootBrief({
      target: 'http://127.0.0.1:9/',
      maxChildren,
      wireIndex: { path: '/kovo-shared/wire-index.jsonl' },
    })
  const brief = briefOf(14)
  assert.equal(
    brief.includes('call spawn_worker several times'),
    false,
    'the spawn order lives once',
  )
  assert.match(briefOf(0), /prove each differential with a kovo\.probe script/)
  assert.doesNotMatch(brief, /kovo\.probe/)
  assert.match(brief, /idle worker slots = max_children minus the running ones;/)
  for (const pointer of ['/kovo-shared/repo-tree.md', '/kovo-shared/repo-files.txt'])
    assert.ok(brief.includes(pointer), pointer)
  assert.equal(brief.includes('/kovo-shared/surface/'), false, 'no phantom plane pointer')

  const headOf = (kind: 'root' | 'root_solo'): string =>
    buildWorkerSystemPrompt(
      {
        allowedOrigins: ['http://127.0.0.1:9'],
        personas: [],
        kernel: { listOracles: () => [] },
        telemetry: { recordCounter: () => {} },
      },
      'http://127.0.0.1:9/',
      kind,
    )
  const root = headOf('root')
  assert.ok(
    !root.includes(WORKER_WORKFLOW_LINE),
    'no child probe-first workflow line in the Root head',
  )
  assert.doesNotMatch(root, /fan them out to parallel sub-workers/)
  assert.match(headOf('root_solo'), /With max_children=0 you own the full loop/)
  assert.doesNotMatch(root, /max_children=0/)
  // Fan-out comes before solo work, conditional on the raw host facts and with no worker count.
  assert.match(
    root,
    /spawn deep auditors across every disjoint unvisited area in parallel with spawn_worker/,
  )
  assert.match(root, /one cohesive module or directory each/)
  assert.match(
    brief,
    /While max_children > 0, delegate source reading and live probing: spawn_worker delegates/,
  )
  assert.match(root, /With every slot taken, send a graver lead to the warm worker closest to it/)
  assert.match(
    SESSION_OPENING_TAIL.root,
    /^If the target has multiple disjoint areas, fan out with parallel spawn_worker calls/,
  )
  assert.doesNotMatch(SESSION_OPENING_TAIL.root, /solo|single-area/)
})

test('the unwind flush grace is a registered, positive, shell-clamp-compatible ceiling', () => {
  assert.ok(Number.isInteger(SWARM_DRAIN_FLUSH_GRACE_MS))
  assert.ok(SWARM_DRAIN_FLUSH_GRACE_MS >= MIN_SHELL_TIMEOUT_MS)
  assert.ok(SWARM_DRAIN_FLUSH_GRACE_MS <= MAX_SHELL_TIMEOUT_MS)
})

let base = ''
beforeEach(() => {
  base = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-root-flush-')))
})
afterEach(() => {
  rmSync(base, { recursive: true, force: true })
})

/** Run the workspace's flush command for real (bash + GNU find) over its host scratch dir; `idUid` shims `id -u`. */
async function releaseWithRealFlush(
  t: TestContext,
  seed: (scratch: string) => void,
  idUid: number | null,
): Promise<{ readonly scratch: string; readonly counters: string[]; readonly timeouts: number[] }> {
  const counters: string[] = []
  const timeouts: number[] = []
  let scratch = ''
  const shim = join(base, 'shim')
  mkdirSync(shim, { recursive: true })
  if (idUid !== null) {
    writeFileSync(join(shim, 'id'), `#!/bin/sh\necho ${idUid}\n`)
    chmodSync(join(shim, 'id'), 0o755)
  }
  const session = {
    shellExec: async (req: { command: string; timeoutMs?: number }) => {
      if (req.timeoutMs !== undefined) timeouts.push(req.timeoutMs)
      const command = req.command.replaceAll('/kovo-scratch', scratch)
      const proc = spawnDisposable(t, 'bash', ['-c', command], {
        env: { ...process.env, PATH: `${shim}:${process.env.PATH ?? ''}` },
        stdio: ['ignore', 'pipe', 'pipe'],
      })
      let stderr = ''
      proc.child.stderr?.on('data', (b: Buffer) => void (stderr += b.toString()))
      const exitCode = await new Promise<number>(res => proc.child.on('close', c => res(c ?? 1)))
      return { exitCode, stdout: '', stderr, truncated: false as const }
    },
  }
  const sandbox = createSeamSandbox({
    timeline: UNRECORDED_TURN0,
    leaseMode: 'sticky_workspace',
    pool: { acquire: async () => ({ session, release: async () => undefined }) as never },
    bump: name => void counters.push(name),
    seedSharedPlane: () => undefined,
    runScratchDir: resolveRunScratchRoot(join(base, 'data'), 'run_root_flush_0001', {}),
  })
  const ws = await sandbox.openWorkspace('w1', new AbortController().signal)
  scratch = ws.scratchDir
  seed(scratch)
  await ws.sandbox.execBash({ command: 'true' })
  await ws.release()
  await sandbox.dispose()
  return { scratch, counters, timeouts }
}

const mode = (p: string): number => statSync(p).mode & 0o777

test('flush widens own entries (even a 0o000 dir) and never follows a symlink out of the scratch', async t => {
  if (process.getuid?.() === 0) return t.skip('root bypasses permission bits')
  const outside = join(base, 'outside.txt')
  writeFileSync(outside, 'x')
  chmodSync(outside, 0o600)
  const r = await releaseWithRealFlush(
    t,
    s => {
      mkdirSync(join(s, 'tmp', 'deep'), { recursive: true })
      writeFileSync(join(s, 'tmp', 'deep', 'spill.txt'), 'x')
      chmodSync(join(s, 'tmp', 'deep', 'spill.txt'), 0o600)
      chmodSync(join(s, 'tmp'), 0o000)
      symlinkSync(outside, join(s, 'link'))
    },
    null,
  )
  assert.deepEqual(r.timeouts, [SWARM_DRAIN_FLUSH_GRACE_MS])
  assert.ok(!r.counters.includes('workspace.scratch_chmod_failed'))
  assert.equal(mode(join(r.scratch, 'tmp')) & 0o770, 0o770)
  assert.equal(mode(join(r.scratch, 'tmp', 'deep', 'spill.txt')) & 0o660, 0o660)
  assert.equal(mode(outside), 0o600, 'symlink target outside the scratch untouched')
})

test('flush skips foreign-UID entries and prunes an unlistable foreign dir: zero scratch_chmod_failed', async t => {
  const uid = process.getuid?.()
  if (uid === undefined || uid === 0) return t.skip('needs a non-root POSIX uid')
  // `id -u` reports another UID, so every scratch entry is foreign to the flush (the DooD host-written case).
  const r = await releaseWithRealFlush(
    t,
    s => {
      mkdirSync(join(s, 'host-locked'))
      writeFileSync(join(s, 'host-locked', 'f'), 'x')
      chmodSync(join(s, 'host-locked'), 0o000)
      writeFileSync(join(s, 'host.txt'), 'x')
      chmodSync(join(s, 'host.txt'), 0o600)
    },
    uid + 1,
  )
  assert.ok(!r.counters.includes('workspace.scratch_chmod_failed'))
  assert.equal(mode(join(r.scratch, 'host-locked')), 0o000, 'foreign dir pruned, never chmod-ed')
  assert.equal(mode(join(r.scratch, 'host.txt')), 0o600, 'foreign file skipped')
  chmodSync(join(r.scratch, 'host-locked'), 0o700)
})
