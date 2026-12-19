import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { once } from 'node:events'
import {
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import {
  SpeculativeMergeTrain,
  type TrainAction,
  type TrainBatch,
} from '../scripts/lib/merge-train-speculative-pipeline.mts'
import {
  acquireWarmGateWorktree,
  defaultWarmGatePoolDir,
  runGit,
  type GitRunner,
  type WarmGatePoolConfig,
  type WarmPoolEvent,
} from '../scripts/lib/warm-gate-worktree-pool.mts'
import { spawnDisposable } from './helpers/disposable.ts'

const POOL_MODULE = new URL('../scripts/lib/warm-gate-worktree-pool.mts', import.meta.url).href

// Real git, isolated from operator hooks (a global core.hooksPath may police checkouts).
const git: GitRunner = (cwd, args) => runGit(cwd, ['-c', 'core.hooksPath=/dev/null', ...args])

function gitSetup(cwd: string, args: readonly string[]): string {
  const r = spawnSync(
    'git',
    [
      '-c',
      'user.name=t',
      '-c',
      'user.email=t@example.invalid',
      '-c',
      'core.hooksPath=/dev/null',
      ...args,
    ],
    { cwd, encoding: 'utf8' },
  )
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}

interface Fixture {
  readonly root: string
  readonly cfg: (slots: number) => WarmGatePoolConfig
  readonly events: WarmPoolEvent[]
  readonly sha1: string
  readonly sha2: string
}

function fixture(t: TestContext): Fixture {
  const root = mkdtempSync(join(resolveKovoTmpDir(process.env), 'warm-gate-pool-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const deps = join(root, 'deps')
  mkdirSync(repo)
  mkdirSync(join(deps, 'node_modules', 'pkg'), { recursive: true })
  gitSetup(repo, ['init', '--quiet', '-b', 'main'])
  writeFileSync(join(repo, 'a.txt'), 'one\n')
  gitSetup(repo, ['add', 'a.txt'])
  gitSetup(repo, ['commit', '--quiet', '-m', 'one'])
  const sha1 = gitSetup(repo, ['rev-parse', 'HEAD'])
  writeFileSync(join(repo, 'a.txt'), 'two\n')
  gitSetup(repo, ['commit', '--quiet', '-am', 'two'])
  const sha2 = gitSetup(repo, ['rev-parse', 'HEAD'])
  const events: WarmPoolEvent[] = []
  const cfg = (slots: number): WarmGatePoolConfig => ({
    repoRoot: repo,
    poolDir: join(root, 'gate-worktrees'),
    slots,
    depSource: deps,
    git,
    emit: e => events.push(e),
  })
  return { root, cfg, events, sha1, sha2 }
}

const head = (wt: string): string => git(wt, ['rev-parse', 'HEAD']).stdout.trim()
const kinds = (events: readonly WarmPoolEvent[]): string[] => events.map(e => e.kind)

describe('warm gate worktree pool', () => {
  test('cold fill, then warm reuse resets a dirtied slot to the new SHA and keeps the dep link', t => {
    const f = fixture(t)
    const first = acquireWarmGateWorktree(f.cfg(2), f.sha1)
    assert.equal(first.kind, 'warm')
    assert.equal(head(first.worktree), f.sha1)
    assert.ok(lstatSync(join(first.worktree, 'node_modules')).isSymbolicLink())
    writeFileSync(join(first.worktree, 'a.txt'), 'dirty tracked\n')
    writeFileSync(join(first.worktree, 'stray.txt'), 'untracked\n')
    first.release()
    first.release() // idempotent

    const second = acquireWarmGateWorktree(f.cfg(2), f.sha2)
    assert.equal(second.kind, 'warm')
    assert.equal(second.worktree, first.worktree, 'the same stable slot path is reused')
    assert.equal(head(second.worktree), f.sha2)
    assert.equal(existsSync(join(second.worktree, 'stray.txt')), false)
    assert.equal(git(second.worktree, ['status', '--porcelain']).stdout, '')
    assert.ok(lstatSync(join(second.worktree, 'node_modules')).isSymbolicLink())
    second.release()
    assert.deepEqual(kinds(f.events), ['warm_fill', 'released', 'warm_reuse', 'released'])
  })

  test('all slots busy falls back to a fresh ephemeral worktree that release removes', t => {
    const f = fixture(t)
    const held = acquireWarmGateWorktree(f.cfg(1), f.sha1)
    const extra = acquireWarmGateWorktree(f.cfg(1), f.sha2)
    assert.equal(extra.kind, 'ephemeral')
    assert.equal(extra.kind === 'ephemeral' && extra.reason, 'all_slots_busy')
    assert.equal(head(extra.worktree), f.sha2)
    extra.release()
    assert.equal(existsSync(extra.worktree), false)
    held.release()
    assert.deepEqual(
      readdirSync(join(f.root, 'gate-worktrees')).filter(n => n.startsWith('ephemeral-')),
      [],
    )
  })

  test('a corrupt slot is evicted to an ephemeral lease, then refilled warm', t => {
    const f = fixture(t)
    const first = acquireWarmGateWorktree(f.cfg(1), f.sha1)
    first.release()
    rmSync(join(first.worktree, '.git')) // the worktree's gitdir link: no longer a checkout of the pool repo
    const evicted = acquireWarmGateWorktree(f.cfg(1), f.sha2)
    assert.equal(evicted.kind === 'ephemeral' && evicted.reason, 'slot_corrupt')
    assert.equal(head(evicted.worktree), f.sha2)
    evicted.release()
    const refilled = acquireWarmGateWorktree(f.cfg(1), f.sha2)
    assert.equal(refilled.kind, 'warm')
    assert.equal(head(refilled.worktree), f.sha2)
    refilled.release()
    assert.deepEqual(kinds(f.events), [
      'warm_fill',
      'released',
      'slot_evicted',
      'ephemeral_fallback',
      'released',
      'warm_fill',
      'released',
    ])
  })

  test('a slot nested in another checkout never resets or cleans the enclosing repository', t => {
    const f = fixture(t)
    const nested = { ...f.cfg(1), poolDir: join(f.cfg(1).repoRoot, 'pool') }
    const first = acquireWarmGateWorktree(nested, f.sha1)
    first.release()
    rmSync(join(first.worktree, '.git'))
    const sentinel = join(nested.repoRoot, 'operator-untracked.txt')
    writeFileSync(sentinel, 'keep\n')
    const evicted = acquireWarmGateWorktree(nested, f.sha1)
    assert.equal(evicted.kind === 'ephemeral' && evicted.reason, 'slot_corrupt')
    const detail = f.events.find(e => e.kind === 'slot_evicted')
    assert.match(detail?.kind === 'slot_evicted' ? detail.detail : '', /not a worktree root/)
    assert.ok(existsSync(sentinel), 'enclosing checkout untouched by git clean')
    assert.equal(head(nested.repoRoot), f.sha2, 'enclosing checkout untouched by git reset')
    evicted.release()
  })

  test('a live holder process keeps the slot; once it is SIGKILLed its lock is reclaimed', async t => {
    const f = fixture(t)
    const c = f.cfg(1)
    const src = [
      `import { acquireWarmGateWorktree, runGit } from ${JSON.stringify(POOL_MODULE)}`,
      `const [repoRoot, poolDir, depSource, sha] = process.argv.slice(1)`,
      `const git = (cwd, args) => runGit(cwd, ['-c', 'core.hooksPath=/dev/null', ...args])`,
      `const lease = acquireWarmGateWorktree({ repoRoot, poolDir, slots: 1, depSource, git, emit: () => {} }, sha)`,
      `process.stdout.write(lease.kind + '\\n')`,
      `setInterval(() => {}, 1000)`,
    ].join('\n')
    const holder = spawnDisposable(
      t,
      process.execPath,
      ['--input-type=module', '-e', src, c.repoRoot, c.poolDir, c.depSource, f.sha1],
      { stdio: ['ignore', 'pipe', 'inherit'] },
    )
    const [line] = (await once(holder.child.stdout!, 'data')) as [Buffer]
    assert.equal(line.toString().trim(), 'warm')

    const busy = acquireWarmGateWorktree(c, f.sha2)
    assert.equal(busy.kind === 'ephemeral' && busy.reason, 'all_slots_busy')
    busy.release()

    await holder.killGroup('SIGKILL')
    const reclaimed = acquireWarmGateWorktree(c, f.sha2)
    assert.equal(reclaimed.kind, 'warm')
    assert.equal(head(reclaimed.worktree), f.sha2)
    reclaimed.release()
    assert.ok(kinds(f.events).includes('stale_lock_reclaimed'))
  })

  test('refuses a RAM-backed pool dir and a non-SHA target; default pool lives under the home cache', t => {
    const f = fixture(t)
    assert.throws(
      () => acquireWarmGateWorktree({ ...f.cfg(1), poolDir: '/tmp/gate-worktrees' }, f.sha1),
      /RAM-backed/,
    )
    assert.throws(() => acquireWarmGateWorktree(f.cfg(1), 'main'), /full commit SHA/)
    assert.equal(defaultWarmGatePoolDir('/home/u'), '/home/u/.cache/kovo/gate-worktrees')
  })
})

const batch = (id: string, files: readonly string[]): TrainBatch => ({
  id,
  branches: [`agents/${id}`],
  files,
})
const types = (actions: readonly TrainAction[]): string[] =>
  actions.map(a => `${a.type}:${a.batchId}`)

function startPair(files2: readonly string[] = ['b.ts']): SpeculativeMergeTrain {
  const train = new SpeculativeMergeTrain({ nodes: ['nodeA', 'nodeB'], origin: 'o0' })
  assert.deepEqual(types(train.dispatch({ type: 'enqueue', batch: batch('b1', ['a.ts']) })), [
    'build_and_gate:b1',
  ])
  // b2 cannot speculate until b1's candidate tree exists.
  assert.deepEqual(train.dispatch({ type: 'enqueue', batch: batch('b2', files2) }), [])
  return train
}

describe('speculative pipelined merge train', () => {
  test('speculative hit: b2 gates on b1 tree on node B and lands right after b1', () => {
    const train = startPair()
    const spec = train.dispatch({ type: 'candidate_built', batchId: 'b1', attempt: 1, tip: 't1' })
    assert.deepEqual(spec, [
      {
        type: 'build_and_gate',
        batchId: 'b2',
        attempt: 2,
        node: 'nodeB',
        base: 't1',
        speculativeParent: 'b1',
        branches: ['agents/b2'],
      },
    ])
    assert.deepEqual(
      train.dispatch({ type: 'candidate_built', batchId: 'b2', attempt: 2, tip: 't2' }),
      [],
    )
    // b2 passes first: it must NOT land while origin is still o0.
    assert.deepEqual(train.dispatch({ type: 'gate_passed', batchId: 'b2', attempt: 2 }), [])
    assert.deepEqual(train.dispatch({ type: 'gate_passed', batchId: 'b1', attempt: 1 }), [
      { type: 'land', batchId: 'b1', attempt: 1, from: 'o0', to: 't1' },
    ])
    assert.deepEqual(
      train.dispatch({ type: 'land_result', batchId: 'b1', attempt: 1, outcome: 'landed' }),
      [
        { type: 'settled', batchId: 'b1', outcome: 'landed', tip: 't1', speculative: false },
        { type: 'land', batchId: 'b2', attempt: 2, from: 't1', to: 't2' },
      ],
    )
    assert.deepEqual(
      train.dispatch({ type: 'land_result', batchId: 'b2', attempt: 2, outcome: 'landed' }),
      [{ type: 'settled', batchId: 'b2', outcome: 'landed', tip: 't2', speculative: true }],
    )
    assert.deepEqual(train.snapshot(), {
      origin: 't2',
      queue: [],
      chain: [],
      freeNodes: ['nodeA', 'nodeB'],
    })
  })

  test('speculative miss: b1 fails, b2 is discarded and re-gated on the actual origin', () => {
    const train = startPair()
    train.dispatch({ type: 'candidate_built', batchId: 'b1', attempt: 1, tip: 't1' })
    train.dispatch({ type: 'candidate_built', batchId: 'b2', attempt: 2, tip: 't2' })
    const miss = train.dispatch({
      type: 'gate_failed',
      batchId: 'b1',
      attempt: 1,
      reason: 'tsc red',
    })
    assert.deepEqual(miss, [
      { type: 'discard', batchId: 'b2', attempt: 2, node: 'nodeB', reason: 'parent_failed' },
      { type: 'settled', batchId: 'b1', outcome: 'failed', reason: 'tsc red' },
      {
        type: 'build_and_gate',
        batchId: 'b2',
        attempt: 3,
        node: 'nodeA',
        base: 'o0',
        speculativeParent: null,
        branches: ['agents/b2'],
      },
    ])
    // The cancelled speculative gate's late verdict never lands anything.
    assert.deepEqual(train.dispatch({ type: 'gate_passed', batchId: 'b2', attempt: 2 }), [
      { type: 'ignored_stale', batchId: 'b2', attempt: 2, event: 'gate_passed' },
    ])
    train.dispatch({ type: 'candidate_built', batchId: 'b2', attempt: 3, tip: 't2b' })
    assert.deepEqual(train.dispatch({ type: 'gate_passed', batchId: 'b2', attempt: 3 }), [
      { type: 'land', batchId: 'b2', attempt: 3, from: 'o0', to: 't2b' },
    ])
  })

  test('overlapping file sets are never pipelined: b2 waits for b1 to land, then builds on origin', () => {
    const train = startPair(['a.ts', 'c.ts'])
    assert.deepEqual(
      train.dispatch({ type: 'candidate_built', batchId: 'b1', attempt: 1, tip: 't1' }),
      [],
    )
    assert.deepEqual(train.snapshot().freeNodes, ['nodeB'])
    assert.deepEqual(types(train.dispatch({ type: 'gate_passed', batchId: 'b1', attempt: 1 })), [
      'land:b1',
    ])
    const after = train.dispatch({
      type: 'land_result',
      batchId: 'b1',
      attempt: 1,
      outcome: 'landed',
    })
    assert.deepEqual(after.at(-1), {
      type: 'build_and_gate',
      batchId: 'b2',
      attempt: 2,
      node: 'nodeA',
      base: 't1',
      speculativeParent: null,
      branches: ['agents/b2'],
    })
  })

  test('an unexpected origin move discards the whole chain and rebuilds it in order on the new origin', () => {
    const train = startPair()
    train.dispatch({ type: 'candidate_built', batchId: 'b1', attempt: 1, tip: 't1' })
    const moved = train.dispatch({ type: 'origin_observed', origin: 'x9' })
    assert.deepEqual(types(moved), ['discard:b1', 'discard:b2', 'build_and_gate:b1'])
    assert.equal(moved[2]?.type === 'build_and_gate' && moved[2].base, 'x9')
    assert.deepEqual(
      train.snapshot().queue.map(b => b.id),
      ['b2'],
    )
  })

  test('a rejected land (origin CAS lost) re-queues instead of failing', () => {
    const train = new SpeculativeMergeTrain({ nodes: ['nodeA'], origin: 'o0' })
    train.dispatch({ type: 'enqueue', batch: batch('b1', ['a.ts']) })
    train.dispatch({ type: 'candidate_built', batchId: 'b1', attempt: 1, tip: 't1' })
    train.dispatch({ type: 'gate_passed', batchId: 'b1', attempt: 1 })
    // Observing origin mid-land never preempts the CAS result.
    assert.deepEqual(train.dispatch({ type: 'origin_observed', origin: 'x9' }), [])
    const rejected = train.dispatch({
      type: 'land_result',
      batchId: 'b1',
      attempt: 1,
      outcome: 'rejected',
      origin: 'x9',
    })
    assert.deepEqual(types(rejected), ['discard:b1', 'build_and_gate:b1'])
    assert.equal(rejected[1]?.type === 'build_and_gate' && rejected[1].base, 'x9')
  })

  test('a speculative red gate is held until its parent lands, and retried if the parent fails', () => {
    const landed = startPair()
    landed.dispatch({ type: 'candidate_built', batchId: 'b1', attempt: 1, tip: 't1' })
    assert.deepEqual(
      landed.dispatch({ type: 'gate_failed', batchId: 'b2', attempt: 2, reason: 'red' }),
      [],
    )
    landed.dispatch({ type: 'gate_passed', batchId: 'b1', attempt: 1 })
    assert.deepEqual(
      types(landed.dispatch({ type: 'land_result', batchId: 'b1', attempt: 1, outcome: 'landed' })),
      ['settled:b1', 'settled:b2'],
    )

    const retried = startPair()
    retried.dispatch({ type: 'candidate_built', batchId: 'b1', attempt: 1, tip: 't1' })
    retried.dispatch({ type: 'gate_failed', batchId: 'b2', attempt: 2, reason: 'red' })
    assert.deepEqual(
      types(retried.dispatch({ type: 'gate_failed', batchId: 'b1', attempt: 1, reason: 'red' })),
      ['discard:b2', 'settled:b1', 'build_and_gate:b2'],
    )
  })

  test('duplicate enqueue and phase-contradicting events fail fast', () => {
    const train = startPair()
    assert.throws(
      () => train.dispatch({ type: 'enqueue', batch: batch('b1', []) }),
      /already queued/,
    )
    assert.throws(
      () => train.dispatch({ type: 'gate_passed', batchId: 'b1', attempt: 1 }),
      /phase building/,
    )
    assert.throws(() => new SpeculativeMergeTrain({ nodes: ['n', 'n'], origin: 'o0' }), /duplicate/)
  })
})
