import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { once } from 'node:events'
import {
  closeSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  rmSync,
  writeFileSync,
  writeSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { spawnAsync } from './helpers/spawn-async.ts'

const scripts = fileURLToPath(new URL('../scripts/', import.meta.url))
/** The cases overlap (describe concurrency), so each one's wall time includes its siblings' CPU share. */
const CASE_TIMEOUT_MS = 15_000
/** Below the case timeout, so a wedged child surfaces its own stdout/stderr instead of a bare test timeout. */
const CHILD_TIMEOUT_MS = 12_000

type DrainSummary = {
  status: string
  cycles: { dequeued: number; gateCalls: number; landings: number; settled: { failed: string[] } }[]
}

/**
 * Every landing starts a DETACHED post-merge review child that appends to `<state>/post-merge-reviews.jsonl`;
 * removing the fixture under a still-running child races its writes (ENOTEMPTY). Teardown waits until each
 * `review_started` has its terminal `review_done`/`review_error` record and fails loudly if one never settles.
 */
async function awaitPostMergeReviews(state: string, budgetMs = 20_000) {
  const ledger = join(state, 'post-merge-reviews.jsonl')
  const deadline = Date.now() + budgetMs
  for (;;) {
    const records = existsSync(ledger)
      ? readFileSync(ledger, 'utf8')
          .split('\n')
          .filter(Boolean)
          .map(line => JSON.parse(line) as { kind: string; reviewId: string })
      : []
    const pending = new Set(records.filter(r => r.kind === 'review_started').map(r => r.reviewId))
    for (const r of records)
      if (r.kind === 'review_done' || r.kind === 'review_error') pending.delete(r.reviewId)
    if (!pending.size) return
    assert.ok(
      Date.now() < deadline,
      `post-merge review(s) never settled: ${[...pending].join(',')}`,
    )
    await delay(25)
  }
}

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-dag-train-'))
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  t.after(async () => {
    await awaitPostMergeReviews(state)
    rmSync(root, { recursive: true, force: true })
  })
  mkdirSync(repo)
  const gateTrace = join(root, 'gates')
  const env = {
    ...process.env,
    KOVO_DISPATCH_VERBOSE: '1', // asserts mid-run markers past the 2 KB compact-output cap
    GIT_AUTHOR_NAME: 'train-test',
    GIT_AUTHOR_EMAIL: 'train@test.local',
    GIT_COMMITTER_NAME: 'train-test',
    GIT_COMMITTER_EMAIL: 'train@test.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_TMPDIR: join(root, 'tmp'),
    KOVO_GATE_CACHE_BYPASS: '1',
    KOVO_POOL_OFF: '1',
    KOVO_MERGE_AUTO_PUSH: '0',
    KOVO_MERGE_AUTO_SYNC_FARM: '0',
    KOVO_MERGE_BATCH_GATE_CMD: '',
    KOVO_MERGE_REMOTE_GATE: 'local',
    KOVO_NO_OPUS_REVIEW: '0',
    KOVO_OPUS_REVIEW_CMD: 'exit 0',
    GATE_TRACE: gateTrace,
    GATE_BARRIER: '',
  }
  const git = (args: string[], input?: string) => {
    const r = spawnSync('git', args, { cwd: repo, env, input, encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  const put = (path: string, content: string) => {
    mkdirSync(dirname(join(repo, path)), { recursive: true })
    writeFileSync(join(repo, path), content)
  }
  git(['init', '-q', '-b', 'main'])
  const manifest = JSON.stringify({ version: 1, files: ['src/server/kernel/registered.ts'] })
  put('scripts/kernel-manifest.json', manifest)
  put('scripts/kovo-dispatch.mjs', '// Worker transport is provided by the test PATH shim.\n')
  put(
    'scripts/worker-gate.sh',
    // The pre-enqueue lane probe (--print-plan) is no gate run: no plan, so the check takes its full lane.
    `set -eu
[ "\${1:-}" = --print-plan ] && exit 1
files=$(git ls-tree -r --name-only HEAD src/waves | paste -sd' ' -)
printf '%s\\n' "$files" >> "$GATE_TRACE"
if [ -n "$GATE_BARRIER" ]; then read -r release < "$GATE_BARRIER"; fi
test ! -f src/waves/bad.ts
`,
  )
  git(['add', '-A'])
  const base = git(['commit-tree', git(['write-tree']), '-m', 'base'])
  git(['update-ref', 'refs/heads/main', base])
  const run = async (script: string, args: string[], expectedExit = 0) => {
    const r = await spawnAsync(t, process.execPath, [join(scripts, script), ...args], {
      cwd: repo,
      env,
      timeout: CHILD_TIMEOUT_MS,
    })
    assert.equal(r.status, expectedExit, `${r.signal ?? ''}\n${r.stdout}\n${r.stderr}`)
    assert.doesNotMatch(r.stdout + r.stderr, /BASE_MOVED/)
    return JSON.parse(r.stdout)
  }
  const branch = async (
    name: string,
    path = `src/waves/${name}.ts`,
    body = 'export const feature = true\n',
  ) => {
    git(['read-tree', base])
    const blob = git(['hash-object', '-w', '--stdin'], body)
    git(['update-index', '--add', '--cacheinfo', `100644,${blob},${path}`])
    const sha = git(['commit-tree', git(['write-tree']), '-p', base, '-m', name])
    git(['update-ref', `refs/heads/agents/${name}`, sha])
    git(['read-tree', base])
    await run('lib/merge-train-queue.mjs', [
      'enqueue',
      '--branch',
      `agents/${name}`,
      '--skip-preflight-review',
    ])
  }
  const tickets = async () =>
    (await run('lib/merge-train-queue.mjs', ['status'])).entries as {
      branch: string
      state: string
      status: string
      attempts: number
    }[]
  const drain = (expectedExit = 0): Promise<DrainSummary> =>
    run('merge-queue-daemon.mjs', ['--once', '--json'], expectedExit)
  const gates = () => readFileSync(gateTrace, 'utf8').trimEnd().split('\n')
  /** Branches of every post-merge review the train started (skipPreflightReview never skips it). */
  const reviewedBranches = () => {
    const ledger = join(state, 'post-merge-reviews.jsonl')
    if (!existsSync(ledger)) return []
    return readFileSync(ledger, 'utf8')
      .split('\n')
      .filter(Boolean)
      .map(line => JSON.parse(line) as { kind: string; landed: string[] })
      .filter(r => r.kind === 'review_started')
      .map(r => r.landed)
  }
  const mainFiles = () => git(['ls-tree', '-r', '--name-only', 'main']).split('\n')
  return {
    root,
    repo,
    env,
    branch,
    tickets,
    drain,
    gates,
    mainFiles,
    gateTrace,
    reviewedBranches,
    git,
    manifest,
  }
}

// Every case owns its temp repo + state dir and awaits its children, so the six real-process cases overlap.
describe('merge-train DAG coalesce (real processes)', { concurrency: true }, () => {
  test(
    'one real --once coalesces three DAG tickets with no review notes',
    { timeout: CASE_TIMEOUT_MS },
    async t => {
      const f = fixture(t)
      for (const name of ['first', 'second', 'third']) await f.branch(name)
      const s = await f.drain()
      assert.equal(s.status, 'DRAINED')
      assert.deepEqual(
        s.cycles.map(c => [c.dequeued, c.gateCalls, c.landings]),
        [[3, 1, 1]],
      )
      assert.deepEqual(f.gates(), ['src/waves/first.ts src/waves/second.ts src/waves/third.ts'])
      assert.deepEqual(
        (await f.tickets()).map(e => [e.state, e.status, e.attempts]),
        Array(3).fill(['landed', 'MERGED', 1]),
      )
      assert.equal(f.git(['notes', '--ref=premerge-opus-review', 'list']), '')
      assert.deepEqual(f.reviewedBranches(), [['agents/first', 'agents/second', 'agents/third']])
    },
  )

  test(
    'the same --once bisects a failed candidate and lands both healthy branches',
    { timeout: CASE_TIMEOUT_MS },
    async t => {
      const f = fixture(t)
      for (const name of ['first', 'bad', 'third']) await f.branch(name)
      const s = await f.drain(1)
      assert.equal(s.status, 'DRAINED')
      assert.deepEqual(
        s.cycles.map(c => [c.dequeued, c.settled.failed]),
        [[3, ['agents/bad']]],
      )
      assert.equal(f.gates()[0], 'src/waves/bad.ts src/waves/first.ts src/waves/third.ts')
      assert.ok(f.gates().length > 1)
      assert.deepEqual(
        (await f.tickets()).map(e => [e.branch, e.status, e.attempts]),
        [
          ['agents/first', 'MERGED', 1],
          ['agents/bad', 'GATE_FAILED', 1],
          ['agents/third', 'MERGED', 1],
        ],
      )
      assert.deepEqual(
        f.mainFiles().filter(p => p.startsWith('src/waves/')),
        ['src/waves/first.ts', 'src/waves/third.ts'],
      )
      assert.deepEqual(f.reviewedBranches(), [['agents/first', 'agents/third']])
    },
  )

  test(
    'concurrent consumers serialize and SIGTERM leaves the active verdict durable',
    { timeout: CASE_TIMEOUT_MS },
    async t => {
      const f = fixture(t)
      await f.branch('healthy')
      const fifo = join(f.root, 'release')
      assert.equal(spawnSync('mkfifo', [fifo]).status, 0)
      const release = openSync(fifo, 'r+')
      const first = spawn(
        process.execPath,
        [join(scripts, 'merge-queue-daemon.mjs'), '--once', '--json'],
        {
          cwd: f.repo,
          env: { ...f.env, GATE_BARRIER: fifo },
          stdio: ['ignore', 'pipe', 'pipe'],
        },
      )
      let stdout = ''
      let stderr = ''
      first.stdout.on('data', chunk => (stdout += chunk))
      first.stderr.on('data', chunk => (stderr += chunk))
      const closed = once(first, 'close')
      try {
        const deadline = Date.now() + CHILD_TIMEOUT_MS // a poll bound, not a sleep: returns once the gate starts
        while (!existsSync(f.gateTrace) && Date.now() < deadline) await delay(10)
        assert.ok(existsSync(f.gateTrace), stderr)
        assert.equal((await f.drain()).status, 'LOCK_BUSY')
        first.kill('SIGTERM')
      } finally {
        writeSync(release, 'finish\n')
        try {
          assert.deepEqual(await closed, [0, null], stderr)
        } finally {
          closeSync(release)
        }
      }
      assert.equal(JSON.parse(stdout).status, 'STOPPED')
      assert.deepEqual(f.gates(), ['src/waves/healthy.ts'])
      assert.deepEqual(
        (await f.tickets()).map(e => [e.status, e.attempts]),
        [['MERGED', 1]],
      )
    },
  )

  test(
    'DAG tickets for unreviewed kernel diffs fail closed before the gate',
    { timeout: CASE_TIMEOUT_MS },
    async t => {
      const f = fixture(t)
      await f.branch('kernel', 'src/server/kernel/new.ts')
      await f.branch('manifest', 'scripts/kernel-manifest.json', f.manifest + '\n')
      await f.branch('healthy')
      await f.drain(1)
      assert.deepEqual(
        (await f.tickets()).map(e => [e.branch, e.status]),
        [
          ['agents/kernel', 'BLOCKED_KERNEL_REVIEW'],
          ['agents/manifest', 'BLOCKED_KERNEL_REVIEW'],
          ['agents/healthy', 'MERGED'],
        ],
      )
      assert.deepEqual(f.gates(), ['src/waves/healthy.ts'])
      assert.deepEqual(f.reviewedBranches(), [['agents/healthy']])
    },
  )

  /** Run the real kovo-dispatch.mjs; a PATH `node` shim stands in for worker-exec (commits src/waves/<stream>.ts). */
  function dispatch(t: TestContext, f: ReturnType<typeof fixture>, args: string[]) {
    const bin = join(f.root, 'bin')
    mkdirSync(bin, { recursive: true })
    writeFileSync(join(bin, 'claude'), '#!/bin/sh\nexit 1\n', { mode: 0o755 })
    writeFileSync(
      join(bin, 'node'),
      `#!/bin/sh
set -eu
if [ "$1" != scripts/kovo-dispatch.mjs ] || [ "$2" != worker-exec ]; then
  exec "$REAL_NODE" "$@"
fi
stream=$4
base=$(git rev-parse HEAD)
export GIT_INDEX_FILE="$KOVO_TMPDIR/$stream.index"
git read-tree "$base"
blob=$(printf 'export const feature = true\\n' | git hash-object -w --stdin)
git update-index --add --cacheinfo "100644,$blob,src/waves/$stream.ts"
sha=$(git commit-tree "$(git write-tree)" -p "$base" -m "$stream")
git update-ref "refs/heads/agents/$stream" "$sha"
`,
      { mode: 0o755 },
    )
    writeFileSync(join(f.root, 'brief.md'), 'Add a fixture module.\n')
    return spawnAsync(t, process.execPath, [join(scripts, 'kovo-dispatch.mjs'), ...args], {
      cwd: f.repo,
      timeout: CHILD_TIMEOUT_MS,
      env: {
        ...f.env,
        REAL_NODE: process.execPath,
        PATH: `${bin}:${process.env.PATH}`,
        KOVO_WORKER_REGISTRY: '0',
        KOVO_POOL_LEASES_OFF: '1',
      },
    })
  }

  test(
    'the real dispatcher releases a dependent after landing and skips dependents of rejected tickets',
    { timeout: CASE_TIMEOUT_MS },
    async t => {
      const f = fixture(t)
      const dag = join(f.root, 'dag.json')
      writeFileSync(
        dag,
        JSON.stringify([
          { stream: 'healthy', promptFile: 'brief.md' },
          { stream: 'bad', promptFile: 'brief.md' },
          {
            id: 'after-healthy',
            dependsOn: ['healthy'],
            cmd: 'git merge-base --is-ancestor agents/healthy main',
          },
          { id: 'after-bad', dependsOn: ['bad'], cmd: 'exit 17' },
        ]),
      )
      const r = await dispatch(t, f, ['--dag', dag, '--auto-merge', '--pool', 'local'])
      assert.equal(r.status, 1, `${r.signal ?? ''}\n${r.stdout}\n${r.stderr}`)
      assert.match(r.stderr, /MERGE_ENQUEUED job=healthy/)
      assert.match(r.stderr, /MERGE_ENQUEUED job=bad/)
      assert.match(r.stderr, /DAG_DONE id=after-healthy exit=0/)
      assert.match(r.stderr, /DAG_SKIP id=after-bad reason=upstream-failed/)
      assert.doesNotMatch(r.stderr, /BASE_MOVED/)
    },
  )

  test(
    'single-job --stream --auto-merge lands through the SAME coalescing train (never a direct merge-stream.sh)',
    { timeout: CASE_TIMEOUT_MS },
    async t => {
      const f = fixture(t)
      const r = await dispatch(t, f, [
        '--stream',
        'solo',
        '--prompt-file',
        '../brief.md',
        '--auto-merge',
        '--pool',
        'local',
      ])
      assert.equal(r.status, 0, `${r.signal ?? ''}\n${r.stdout}\n${r.stderr}`)
      assert.match(r.stderr, /MERGE_ENQUEUED job=solo/)
      assert.match(r.stderr, /merge-train: MERGED agents\/solo/)
      assert.doesNotMatch(
        r.stderr,
        /MERGE_START|merge-stream\.sh/,
        'no direct 1-branch merge-stream gate',
      )
      assert.deepEqual(f.gates(), ['src/waves/solo.ts'])
      assert.ok(f.mainFiles().includes('src/waves/solo.ts'))
      assert.deepEqual(
        (await f.tickets()).map(e => [e.branch, e.state, e.status]),
        [['agents/solo', 'landed', 'MERGED']],
      )
      const gone = await dispatch(t, f, [
        '--stream',
        'x',
        '--prompt-file',
        '../brief.md',
        '--enqueue-merge',
        '--dry-run',
      ])
      assert.equal(gone.status, 2, 'the --enqueue-merge dual path is deleted')
      assert.match(gone.stderr, /unknown option --enqueue-merge/)
    },
  )
})
