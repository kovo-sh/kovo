// @isolated: runCliInProcess changes cwd for each invocation.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { spawnAsync } from './helpers/spawn-async.ts'
import { fastImportRepo, fixtureCommit, runFixtureDaemon } from './helpers/git-fixture-template.ts'
import { runCliInProcess } from './helpers/run-cli-in-process.ts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'
import { withReviewHostUnit } from './helpers/review-host-unit.ts'

const scripts = fileURLToPath(new URL('../scripts/', import.meta.url))
const queue = await import(pathToFileURL(join(scripts, 'lib/merge-train-queue.mjs')).href)
const daemon = await import(pathToFileURL(join(scripts, 'merge-queue-daemon.mjs')).href)
/*
 * No test-local wall clock: every case is a CPU-bound chain of children (consume, kernel-review
 * checks, gate, landing) that overlaps its siblings (describe concurrency), so its wall time scales with host
 * load. A fixed per-child / per-case cap below the harness budget killed still-progressing children under gate
 * contention (spawnSync ETIMEDOUT at 5s, SIGTERM at 12s) and passed the isolated retry. Children are bound to
 * `t.signal` instead: the harness's own case budget (`--test-timeout`, scaled on CI) is the only clock, and a
 * wedged child still surfaces its partial stdout/stderr through spawnAsync's abort rejection.
 */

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
  const env = withReviewHostUnit(t, {
    ...process.env,
    KOVO_DISPATCH_VERBOSE: '1', // asserts mid-run markers past the 2 KB compact-output cap
    GIT_AUTHOR_NAME: 'train-test',
    GIT_AUTHOR_EMAIL: 'train@test.local',
    GIT_COMMITTER_NAME: 'train-test',
    GIT_COMMITTER_EMAIL: 'train@test.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_STATE_DIR: seedThisHostTrainRecord(state),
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
  })
  const git = (args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, env, encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  const manifest = JSON.stringify({ version: 1, files: ['src/server/kernel/registered.ts'] })
  const files = {
    'scripts/kernel-manifest.json': manifest,
    'scripts/kovo-dispatch.mjs': '// Worker transport is provided by the test PATH shim.\n',
    'scripts/worker-gate.sh':
      // The pre-enqueue lane probe (--print-plan) and static registry print are no gate runs: no plan, so the check
      // takes its full lane; an empty registry, so it runs no static ratchet.
      `set -eu
[ "\${1:-}" = --print-plan ] && exit 1
[ "\${1:-}" = --print-static-checks ] && exit 0
files=$(git ls-tree -r --name-only HEAD src/waves | paste -sd' ' -)
printf '%s\\n' "$files" >> "$GATE_TRACE"
test ! -f src/waves/bad.ts
`,
  }
  fastImportRepo(fixtureCommit('main', 'base', files, { mark: 1 }) + 'done\n', repo)
  const run = async (command: 'queue' | 'daemon', args: string[], expectedExit = 0) => {
    const r =
      command === 'queue'
        ? await runCliInProcess(queue.cli, args, { cwd: repo, env })
        : await runFixtureDaemon(daemon.main, args, repo, env, t.signal)
    assert.equal(r.status, expectedExit, `${r.stdout}\n${r.stderr}`)
    assert.doesNotMatch(r.stdout + r.stderr, /BASE_MOVED/)
    return JSON.parse(r.stdout)
  }
  const tickets = async () =>
    (await run('queue', ['status'])).entries as {
      branch: string
      state: string
      status: string
      attempts: number
    }[]
  const gates = () => readFileSync(gateTrace, 'utf8').trimEnd().split('\n')
  const mainFiles = () => git(['ls-tree', '-r', '--name-only', 'main']).split('\n')
  return {
    root,
    repo,
    env,
    tickets,
    gates,
    mainFiles,
    git,
  }
}

// Every case owns its temp repo + state dir and awaits its children, so the real-process cases overlap.
describe('merge-train DAG coalesce (real processes)', { concurrency: true }, () => {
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
      signal: t.signal,
      env: {
        ...f.env,
        REAL_NODE: process.execPath,
        PATH: `${bin}:${f.env.PATH}`,
        KOVO_WORKER_REGISTRY: '0',
        KOVO_POOL_LEASES_OFF: '1',
      },
    })
  }

  test('single-job --stream --auto-merge lands through the SAME coalescing train (never a direct merge-stream.sh)', async t => {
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
  })
})
