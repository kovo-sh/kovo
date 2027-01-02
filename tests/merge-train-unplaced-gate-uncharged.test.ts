/**
 * Merge-train settlement of a gate that was never placed on any node. With `local` parked and no headless node
 * placeable, no gate process starts for any member, so the pool outage is an environment fault: every ticket must stay
 * queued with its head's infra budget untouched. Charging it would end the whole queue `failed` after RETRY_BUDGET
 * drain cycles without one gate run.
 * A ticket enqueued with a local landing (`--remote-gate local`) asks the pool too: it paces like any other and lands
 * once a node is back. A custom gate command is never placed at all, so refusing it is charged and bounded.
 * Clean twin: a gate that did run on a node and died without a verdict stays charged to the head and bounded.
 * Real process: drainRollingTrain -> runQueuedBatch -> makeDefaultGate -> in-process pool pick, on a scratch git repo
 * and a fixed pool probe (no ssh). Only the kernel review and landing checks, which no unplaced gate reaches, are stubs.
 * The R3-05 review settles by the same rule: one the pool had no room for within its whole wait is uncharged, one that
 * ran without a verdict or could not be routed stays charged.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFile, execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { promisify } from 'node:util'
import { IDLE_PROBE, probeFixture } from './helpers/pool-probe-fixture.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
/**
 * A candidate checkout of its own that the pool serves: one commit over this repo's objects (they hold the genesis commit
 * `poolServesRepo` looks for). The review snapshots its worktree, and in a gate other tests write files into ROOT: a file
 * gone between git's listing and its stat fails the snapshot, a routing fault instead of the capacity wait under test.
 */
function privateCandidate(dir: string): string {
  const git = (cwd: string, ...args: string[]): string => {
    const id = ['-c', 'user.email=t@example.invalid', '-c', 'user.name=t']
    return execFileSync('git', [...id, ...args], { cwd, encoding: 'utf8' }).trim()
  }
  mkdirSync(dir)
  git(dir, 'init', '-q', '-b', 'main')
  const objects = git(ROOT, 'rev-parse', '--path-format=absolute', '--git-path', 'objects')
  writeFileSync(join(dir, '.git/objects/info/alternates'), `${objects}\n`)
  git(dir, 'commit', '-q', '--allow-empty', '-m', 'candidate')
  return dir
}
const url = (rel: string) => JSON.stringify(pathToFileURL(join(ROOT, 'scripts', rel)).href)
const NODE = 'kovo-test-node-a'
const BRANCHES = ['agents/docs-a', 'agents/docs-b']

type Ticket = { branch: string; state: string; status: string; infraFaults: number; reason: string }
type Drain = { budget: number; cycles: number; tickets: Ticket[]; stderr: string }

interface DrainOpts {
  /** Replaces the default gate (JS source). */
  readonly gate?: string
  /** The tickets' own placement (`merge-stream.sh --remote-gate`). */
  readonly remoteGate?: 'auto' | 'local'
  /** KOVO_MERGE_BATCH_GATE_CMD of the consumer. */
  readonly customCmd?: string
  /** Every member's R3-05 verdict. */
  readonly review?: object
  /** KOVO_GATE_FULL of the consumer. */
  readonly forced?: boolean
}

/** Drain two queued branches for at most RETRY_BUDGET cycles. */
async function drain(
  t: TestContext,
  probe: string | null,
  {
    gate = '',
    remoteGate = 'auto',
    customCmd,
    review = { kind: 'pass' },
    forced = false,
  }: DrainOpts = {},
): Promise<Drain> {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-unplaced-gate-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  const state = join(dir, 'state')
  mkdirSync(repo)
  mkdirSync(state)
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: dir,
    KOVO_STATE_DIR: state,
    KOVO_TMPDIR: dir,
    KOVO_POOL_LEASES_PATH: join(dir, 'leases.json'),
    KOVO_POOL_PROBE_FIXTURE: probeFixture({ [NODE]: probe }),
    KOVO_MERGE_GATE_PLACE_WAIT_SEC: '0', // the bounded capacity wait has already run out
    KOVO_MERGE_NO_PUSH: '1',
    GIT_AUTHOR_NAME: 'train-test',
    GIT_AUTHOR_EMAIL: 'train@test.local',
    GIT_COMMITTER_NAME: 'train-test',
    GIT_COMMITTER_EMAIL: 'train@test.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
  }
  // `KOVO_POOL_OFF` (poolOffByEnv) turns the pool registry off, which would un-park `local`.
  const ambient = [
    'NODE_TEST_CONTEXT',
    'KOVO_COMPUTE_POOL',
    'KOVO_MERGE_BATCH_GATE_CMD',
    'KOVO_POOL_OFF',
  ]
  for (const k of ambient) delete env[k]
  env.KOVO_GATE_FULL = forced ? '1' : '0'
  if (customCmd) env.KOVO_MERGE_BATCH_GATE_CMD = customCmd
  writeFileSync(
    join(state, 'compute-pool.json'),
    JSON.stringify({ nodes: [{ name: 'local', disabled: true }, NODE] }),
  )
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (file: string) => {
    writeFileSync(join(repo, file), `${file}\n`)
    git('add', '-A')
    git('commit', '-q', '-m', file)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  commit('README.md')
  const tickets = BRANCHES.map((branch, i) => {
    git('checkout', '-q', '-b', branch, 'main')
    return {
      branch,
      sha: commit(`note-${i}.md`),
      landing: { push: 'default', remoteGate, syncWarmFarm: false },
    }
  })
  git('checkout', '-q', 'main')
  const script = `
    import { join } from 'node:path'
    const q = {
      ...(await import(${url('lib/merge-train-queue-store.mts')})),
      ...(await import(${url('lib/merge-train-queue.mjs')})),
    }
    const { runQueuedBatch, makeDefaultGate } = await import(${url('merge-batch.mjs')})
    const { RETRY_BUDGET } = await import(${url('lib/merge-infra-verdict.mts')})
    const { repo, stateDir, tickets } = ${JSON.stringify({ repo, stateDir: state, tickets })}
    const file = join(stateDir, 'merge-train-queue.json')
    for (const x of tickets) q.enqueueBranch(x, { file })
    const deps = {
      kernelReview: () => (${JSON.stringify(review)}),
      landingChecks: async () => ({ ok: true, reason: '' }),
      skipSync: true,
      ${gate ? `gate: ${gate},` : ''}
    }
    let cycles = 0
    await q.drainRollingTrain({}, {
      file,
      lockPath: join(stateDir, 'consumer.lock'),
      redLock: join(stateDir, 'main-red.lock'),
      stopped: () => cycles >= RETRY_BUDGET,
      coalesce: async () => ({ waitedMs: 0, queued: 2, feeders: null, targetBatchSize: 4, reason: 'disabled' }),
      codeFreshness: { check: () => ({ stale: false }) },
      runCycle: async () => {
        const s = await runQueuedBatch({ repo, base: 'main', stateDir, opusReview: false }, deps, { file })
        if (s.queue.dequeued) cycles += 1
        return { dequeued: s.queue.dequeued, merged: s.merged, queue: s.queue, gateCalls: s.gateCalls, landings: s.landings }
      },
    })
    const out = q.readQueue(file).entries.map(({ branch, state, status, infraFaults, reason }) =>
      ({ branch, state, status, infraFaults, reason }))
    console.log(JSON.stringify({ budget: RETRY_BUDGET, cycles, tickets: out }))
  `
  // A non-zero exit rejects with the child's stderr in the message.
  const r = await promisify(execFile)(process.execPath, ['--input-type=module', '-e', script], {
    cwd: ROOT,
    env,
    encoding: 'utf8',
  })
  const out = JSON.parse(r.stdout.trim().split('\n').pop()!) as Omit<Drain, 'stderr'>
  assert.equal(out.tickets.length, BRANCHES.length)
  return { ...out, stderr: r.stderr }
}

describe('merge-train settlement of a gate without a verdict', { concurrency: true }, () => {
  for (const remoteGate of ['auto', 'local'] as const)
    test(`${remoteGate} landing: a gate never placed on any node leaves every ticket queued and uncharged`, async t => {
      const r = await drain(t, null, { remoteGate })
      // Premise: the real default gate was asked on every cycle and the offline pool placed nothing.
      const waits = r.stderr.match(/gate placement wait reason=nodes_unavailable /g) ?? []
      assert.equal(waits.length, r.budget, r.stderr)
      assert.doesNotMatch(r.stderr, /remote gate @/, 'no gate was ever sent to a node')
      assert.equal(r.cycles, r.budget, r.stderr)
      assert.deepEqual(
        r.tickets.map(({ branch, state, infraFaults }) => ({ branch, state, infraFaults })),
        BRANCHES.map(branch => ({ branch, state: 'queued', infraFaults: 0 })),
        `no gate ran on any head, yet: ${JSON.stringify(r.tickets)}`,
      )
    })

  test('a review the pool had no room for is uncharged; one without a verdict is charged', async t => {
    for (const fault of ['unplaced', 'no_verdict'] as const) {
      const review = { kind: 'infra_fault', ok: false, fault, note: 'no review ran' }
      const r = await drain(t, IDLE_PROBE, { gate: 'async () => ({ ok: true })', review })
      const settled = fault === 'unplaced' ? ['queued', 0] : ['failed', r.budget]
      assert.deepEqual(
        r.tickets.map(x => [x.state, x.infraFaults]),
        BRANCHES.map(() => settled),
        r.stderr,
      )
    }
  })

  test('the real review names a spent capacity wait `unplaced` and a routing miss `no_verdict`', async t => {
    const state = mkdtempSync(join(tmpdir(), 'kovo-unplaced-review-'))
    t.after(() => rmSync(state, { recursive: true, force: true }))
    const worktree = privateCandidate(join(state, 'candidate'))
    writeFileSync(
      join(state, 'compute-pool.json'),
      JSON.stringify({ nodes: [{ name: 'local', disabled: true }, NODE] }),
    )
    const script = `
      const { wallClock } = await import(${url('lib/post-job-placement.mts')})
      const { trainKernelReview } = await import(${url('lib/merge-train-kernel-review.mts')})
      // One sleep spends the whole wait: only the pick itself, a real child, runs in real time.
      let slept = 0
      Object.assign(wallClock, { now: () => slept, sleep: () => void (slept += 60000) })
      for (const baseRef of ['HEAD', 'no-such-rev'])
        console.log(JSON.stringify(trainKernelReview({ worktree: ${JSON.stringify(worktree)}, baseRef, special: [] })))`
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      HOME: state,
      KOVO_STATE_DIR: state,
      KOVO_TMPDIR: state,
      KOVO_POOL_LEASES_PATH: join(state, 'leases.json'),
      KOVO_POOL_PROBE_FIXTURE: probeFixture({ [NODE]: null }),
      KOVO_MERGE_KERNEL_REVIEW_TIMEOUT_MS: '60000', // bounds each pick and the whole capacity wait
    }
    for (const k of ['NODE_TEST_CONTEXT', 'KOVO_COMPUTE_POOL', 'KOVO_POOL_OFF']) delete env[k]
    const argv = ['--input-type=module', '-e', script]
    const { stdout } = await promisify(execFile)(process.execPath, argv, { cwd: ROOT, env })
    const seen = stdout
      .trim()
      .split('\n')
      .map(l => JSON.parse(l) as { fault: string; note: string })
    assert.deepEqual(
      seen.map(v => v.fault),
      ['unplaced', 'no_verdict'],
      stdout,
    )
    assert.match(seen[0]!.note, /capacity wait spent/)
  })

  test('clean twin: a gate that ran on a node and died stays charged and bounded', async t => {
    const died = `async () => ({ ok: false, unavailable: true, host: '${NODE}', rc: 137, logPath: '', fault: 'killed' })`
    const r = await drain(t, IDLE_PROBE, { gate: died })
    for (const x of r.tickets) {
      assert.equal(x.state, 'failed', JSON.stringify(x))
      assert.equal(x.infraFaults, r.budget)
    }
  })

  test('a local-landing ticket gates on a pool node while local is parked, and lands', async t => {
    // The real default gate as the consumer builds it for a local landing; only its remote-gate child is replaced.
    const gate = `makeDefaultGate({ repo, base: 'main', stateDir, remoteGate: 'off' }, {
      runLogged: async (cmd, args) => (process.stderr.write('GATE_CHILD ' + [cmd, ...args].join(' ') + '\\n'), 0),
    })`
    // A forced full gate tells the node, which picks the tests.
    for (const forced of [false, true]) {
      const r = await drain(t, IDLE_PROBE, { gate, remoteGate: 'local', forced })
      assert.match(r.stderr, new RegExp(`GATE_CHILD .*remote-gate.*${NODE}`))
      const told = /GATE_CHILD .*export KOVO_GATE_FULL='1'; .*worker-gate\.sh/.test(r.stderr)
      assert.equal(told, forced, r.stderr)
      for (const x of r.tickets)
        assert.equal(x.state, 'landed', `${JSON.stringify(x)}\n${r.stderr}`)
    }
  })

  test('a custom gate command refused because local is parked is charged and bounded', async t => {
    const r = await drain(t, IDLE_PROBE, { customCmd: 'exit 0' })
    assert.doesNotMatch(r.stderr, /gate placement wait/, 'a custom command never asks the pool')
    for (const x of r.tickets) {
      assert.equal(x.state, 'failed', JSON.stringify(x))
      assert.equal(x.infraFaults, r.budget)
      assert.match(x.reason, /a custom gate command only runs locally/)
    }
  })
})
