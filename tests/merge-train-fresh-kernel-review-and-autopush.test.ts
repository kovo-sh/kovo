/**
 * Merge train: R3-05 kernel review runs in a fresh child process (never an ESM-cached checker), verified
 * landings auto-push main to origin, and rejecting verdicts persist a structured shepherd `failure` record.
 * Hermetic: temp git repos + bare origin, real merge-queue-daemon.mjs / check-kernel-review.ts processes.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { trainKernelReview } from '../scripts/lib/merge-train-kernel-review.mts'

const scripts = fileURLToPath(new URL('../scripts/', import.meta.url))
const q = await import(pathToFileURL(join(scripts, 'lib', 'merge-train-queue.mjs')).href)
const daemon = await import(pathToFileURL(join(scripts, 'merge-queue-daemon.mjs')).href)

type FailureRecord = {
  branch: string
  sha: string
  failedMainSha: string | null
  status: string
  logPath: string | null
  summary: string
}
type Entry = {
  branch: string
  sha: string
  state: string
  status: string
  failure?: FailureRecord | null
}

function tmp(t: TestContext, prefix: string) {
  const d = mkdtempSync(join(tmpdir(), prefix))
  // Landings start the detached post-merge review child, which can still be writing under state/ at teardown.
  t.after(() => rmSync(d, { recursive: true, force: true, maxRetries: 50, retryDelay: 100 }))
  return d
}

/** Fake checker module: `mode` picks the CLI verdict; its exports serve the widened-manifest child. */
function fakeChecker(mode: 'pass' | 'violations' | 'crash') {
  const cli = {
    pass: `process.stdout.write(JSON.stringify({ ok: true, kernelFilesTouched: [], violations: [] }))`,
    violations: `process.stdout.write(JSON.stringify({ ok: false, kernelFilesTouched: ['k.ts'],
      violations: ['k.ts: missing Reviewed-by trailer'] })); process.exitCode = 1`,
    crash: `process.stderr.write('SyntaxError: boom in kernel-format-equivalence\\n'); process.exitCode = 2`,
  }[mode]
  return `import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
export function loadConfirmationKernelManifest() { return { files: ['src/server/kernel/listed.ts'] } }
export function checkKernelReviewRepo({ manifestPath }) {
  const files = JSON.parse(readFileSync(manifestPath, 'utf8')).files
  return { ok: false, kernelFilesTouched: files, violations: ['widened: ' + files.join(',')] }
}
if (process.argv[1] === fileURLToPath(import.meta.url)) { ${cli} }
`
}

test('kernel review re-reads check-kernel-review from disk per call and keeps the failure note', t => {
  const dir = tmp(t, 'kovo-mt-fresh-ckr-')
  const script = join(dir, 'check-kernel-review.mjs')
  const review = (special: string[] = []) =>
    trainKernelReview({ worktree: dir, baseRef: 'HEAD~1', special, script })
  writeFileSync(script, fakeChecker('pass'))
  assert.deepEqual(review(), { ok: true, note: '' })
  // Same process, file edited on disk: an in-process cached import would still say PASS.
  writeFileSync(script, fakeChecker('violations'))
  assert.deepEqual(review(), { ok: false, note: 'k.ts: missing Reviewed-by trailer' })
  writeFileSync(script, fakeChecker('crash'))
  const crashed = review()
  assert.equal(crashed.ok, false)
  assert.match(
    crashed.note,
    /^check-kernel-review rc=2: SyntaxError: boom in kernel-format-equivalence$/,
  )
  // Unlisted kernel-lane paths re-run in the helper's own child with a widened manifest.
  writeFileSync(script, fakeChecker('pass'))
  const widened = review(['src/server/kernel/new.ts'])
  assert.deepEqual(widened, {
    ok: false,
    note: 'widened: src/server/kernel/listed.ts,src/server/kernel/new.ts',
  })
})

/** Checker that splits `special` like check-kernel-review.ts: oxfmt-only files leave kernelFilesTouched. */
function formatEquivalentChecker(formatEquivalentFiles: string[]) {
  const out = JSON.stringify({
    ok: true,
    kernelFilesTouched: [],
    formatEquivalentFiles,
    violations: [],
  })
  return `import { fileURLToPath } from 'node:url'
export function loadConfirmationKernelManifest() { return { files: [] } }
export function checkKernelReviewRepo() { return ${out} }
if (process.argv[1] === fileURLToPath(import.meta.url)) process.stdout.write(${JSON.stringify(out)})
`
}

test('kernel review counts checker-adjudicated format-equivalent kernel files as covered', t => {
  const dir = tmp(t, 'kovo-mt-fmt-eq-')
  const script = join(dir, 'check-kernel-review.mjs')
  const special = ['src/server/kernel/x.ts']
  const review = () => trainKernelReview({ worktree: dir, baseRef: 'HEAD~1', special, script })
  writeFileSync(script, formatEquivalentChecker(special))
  assert.deepEqual(review(), { ok: true, note: '' })
  // Negative twin: not adjudicated (and still unreviewed after widening) stays uncovered, fail closed.
  writeFileSync(script, formatEquivalentChecker([]))
  assert.deepEqual(review(), {
    ok: false,
    note: 'kernel-lane paths outside the R3-05 review: src/server/kernel/x.ts',
  })
})

/**
 * A `--once` drain spawns real git / node / gate children (~2-4s idle, far longer under gate-wide CPU
 * contention). The old 5s cap SIGTERMed slow-but-healthy drains mid-cycle and flaked both train tests.
 */
const DRAIN_HANG_GUARD_MS = 25_000 // x2 drains + fixtures stays under the 60s fast-test file cap

function trainFixture(t: TestContext, { withOrigin }: { withOrigin: boolean }) {
  const root = tmp(t, 'kovo-mt-autopush-')
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  mkdirSync(repo)
  const env: NodeJS.ProcessEnv = {
    ...process.env,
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
    KOVO_MERGE_BATCH_GATE_CMD: '',
    KOVO_MERGE_REMOTE_GATE: 'local',
    KOVO_NO_OPUS_REVIEW: '0',
    KOVO_OPUS_REVIEW_CMD: 'exit 1',
  }
  for (const k of ['KOVO_MERGE_AUTO_PUSH', 'KOVO_MERGE_NO_PUSH', 'KOVO_MERGE_AUTO_SYNC_FARM'])
    delete env[k]
  const git = (args: string[], input?: string, cwd = repo) => {
    const r = spawnSync('git', args, { cwd, env, input, encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  const put = (path: string, content: string) => {
    mkdirSync(dirname(join(repo, path)), { recursive: true })
    writeFileSync(join(repo, path), content)
  }
  git(['init', '-q', '-b', 'main'])
  put(
    'scripts/kernel-manifest.json',
    JSON.stringify({ version: 1, files: ['src/server/kernel/listed.ts'] }),
  )
  put('scripts/worker-gate.sh', 'set -eu\ntest ! -f src/waves/bad.ts\n')
  git(['add', '-A'])
  const base = git(['commit-tree', git(['write-tree']), '-m', 'base'])
  git(['update-ref', 'refs/heads/main', base])
  const origin = join(root, 'origin.git')
  if (withOrigin) {
    git(['init', '-q', '--bare', origin], undefined, root)
    git(['remote', 'add', 'origin', origin])
    git(['push', '-q', 'origin', 'main'])
  }
  const shas: Record<string, string> = {}
  const branch = (name: string, path = `src/waves/${name}.ts`) => {
    git(['read-tree', base])
    const blob = git(['hash-object', '-w', '--stdin'], 'export const feature = true\n')
    git(['update-index', '--add', '--cacheinfo', `100644,${blob},${path}`])
    shas[name] = git(['commit-tree', git(['write-tree']), '-p', base, '-m', name])
    git(['update-ref', `refs/heads/agents/${name}`, shas[name]])
    git(['read-tree', base])
    const r = spawnSync(
      process.execPath,
      [
        join(scripts, 'lib', 'merge-train-queue.mjs'),
        'enqueue',
        '--branch',
        `agents/${name}`,
        '--skip-preflight-review',
      ],
      { cwd: repo, env, encoding: 'utf8' },
    )
    assert.equal(r.status, 0, r.stderr)
  }
  const drain = (extraEnv: Record<string, string> = {}) => {
    const r = spawnSync(
      process.execPath,
      [join(scripts, 'merge-queue-daemon.mjs'), '--once', '--json'],
      {
        cwd: repo,
        env: { ...env, ...extraEnv },
        encoding: 'utf8',
        timeout: DRAIN_HANG_GUARD_MS,
        killSignal: 'SIGKILL',
      },
    )
    // A hang guard, never a speed bound: the daemon traps SIGTERM as a graceful stop and exits with a
    // truncated-train status, so a deadline hit must fail as itself, not as a wrong landing outcome.
    assert.equal(
      r.error,
      undefined,
      `drain hit the hang guard: ${r.error}\n${r.stdout}\n${r.stderr}`,
    )
    return r
  }
  const entries = () =>
    (
      JSON.parse(readFileSync(join(state, 'merge-train-queue.json'), 'utf8')) as {
        entries: Entry[]
      }
    ).entries
  const originMain = () => git(['rev-parse', 'main'], undefined, origin)
  return { base, branch, drain, entries, git, originMain, shas }
}

test(
  'train landings auto-push main to origin and persist structured failure records',
  { timeout: 2 * DRAIN_HANG_GUARD_MS + 5_000 },
  t => {
    const f = trainFixture(t, { withOrigin: true })
    f.branch('healthy')
    f.branch('bad')
    f.branch('kernel', 'src/server/kernel/new.ts')
    const r = f.drain()
    assert.equal(r.status, 1, `${r.stdout}\n${r.stderr}`) // --once exits 1 when a ticket failed
    const landed = f.git(['rev-parse', 'main'])
    assert.notEqual(landed, f.base)
    assert.equal(f.originMain(), landed, 'verified landing pushed to origin/main by default')
    const byBranch = new Map(f.entries().map(e => [e.branch, e]))
    assert.equal(byBranch.get('agents/healthy')?.failure, null)
    const gate = byBranch.get('agents/bad')?.failure
    assert.ok(gate, 'GATE_FAILED carries a failure record')
    assert.deepEqual(
      { ...gate, logPath: null },
      {
        branch: 'agents/bad',
        sha: f.shas.bad,
        failedMainSha: gate.failedMainSha,
        status: 'GATE_FAILED',
        logPath: null,
        summary: gate.summary,
      },
    )
    assert.match(String(gate.failedMainSha), /^[0-9a-f]{40}$/)
    assert.ok(gate.logPath && existsSync(gate.logPath), 'gate log path is recorded and on disk')
    const kernel = byBranch.get('agents/kernel')?.failure
    assert.equal(kernel?.status, 'BLOCKED_KERNEL_REVIEW')
    assert.equal(kernel?.sha, f.shas.kernel)
    assert.match(String(kernel?.failedMainSha), /^[0-9a-f]{40}$/)
    assert.ok(kernel?.summary, 'kernel review failure note is never empty')
  },
)

test(
  'KOVO_MERGE_NO_PUSH=1 opts the train out; repos without origin never try to push',
  { timeout: 2 * DRAIN_HANG_GUARD_MS + 5_000 },
  t => {
    const pinned = trainFixture(t, { withOrigin: true })
    pinned.branch('healthy')
    const r = pinned.drain({ KOVO_MERGE_NO_PUSH: '1' })
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    assert.notEqual(pinned.git(['rev-parse', 'main']), pinned.base)
    assert.equal(pinned.originMain(), pinned.base)
    const local = trainFixture(t, { withOrigin: false })
    local.branch('healthy')
    const l = local.drain()
    assert.equal(l.status, 0, `${l.stdout}\n${l.stderr}`)
    assert.doesNotMatch(l.stderr, /git push origin/)
  },
)

test('applyBatchResults: CONFLICT_DEFERRED records the failure; neutral keeps it; landing clears it', t => {
  const file = join(tmp(t, 'kovo-mt-failrec-'), 'merge-train-queue.json')
  const sha = 'c'.repeat(40)
  const mainSha = 'd'.repeat(40)
  q.enqueueBranch({ branch: 'agents/c', sha }, { file })
  const settle = (status: string, note = '') =>
    q.applyBatchResults(q.dequeueReadyBatch({ file }), [{ branch: 'agents/c', status, note }], {
      file,
      mainSha,
    })
  const entry = (): Entry & { failedMainSha: string | null } => q.readQueue(file).entries[0]
  settle('CONFLICT_DEFERRED', 'conflicts on dddddddd')
  const record = {
    branch: 'agents/c',
    sha,
    failedMainSha: mainSha,
    status: 'CONFLICT_DEFERRED',
    logPath: null,
    summary: 'conflicts on dddddddd',
  }
  assert.equal(entry().state, 'queued')
  assert.equal(entry().failedMainSha, null, 'retry buckets keep the fix-on-sight field clear')
  assert.deepEqual(entry().failure, record)
  settle('BLOCKED_RED_MAIN')
  assert.deepEqual(entry().failure, record, 'neutral re-queue keeps the last failure')
  settle('MERGED')
  assert.equal(entry().failure, null)
})

test('daemon --no-push / default push resolution', t => {
  assert.equal(daemon.parseArgs(['--drain']).push, null)
  assert.equal(daemon.parseArgs(['--drain', '--no-push']).push, false)
  assert.equal(daemon.parseArgs(['--drain', '--push']).push, true)
  const repo = tmp(t, 'kovo-mt-trainpush-')
  assert.equal(spawnSync('git', ['init', '-q', repo]).status, 0)
  assert.equal(q.trainPush({ repo, push: null }, {}), false, 'no origin remote: never push')
  assert.equal(spawnSync('git', ['-C', repo, 'remote', 'add', 'origin', repo]).status, 0)
  assert.equal(q.trainPush({ repo, push: null }, {}), true)
  assert.equal(q.trainPush({ repo, push: null }, { KOVO_MERGE_NO_PUSH: '1' }), false)
  assert.equal(q.trainPush({ repo, push: false }, {}), false)
})
