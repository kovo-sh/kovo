// @isolated: runCliInProcess changes cwd for each invocation.
/**
 * Merge train: R3-05 kernel review runs in a fresh child process (never an ESM-cached checker), verified
 * landings auto-push main to origin, and rejecting verdicts persist a structured shepherd `failure` record.
 * Hermetic: temp git repos + bare origin, real consume and check-kernel-review.ts children.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { trainKernelReview } from '../scripts/lib/merge-train-kernel-review.mts'
import {
  fastImportRepo,
  fixtureCommit,
  runFixtureDaemon,
  importFixtureBranch,
} from './helpers/git-fixture-template.ts'
import { runCliInProcess } from './helpers/run-cli-in-process.ts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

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

/** Fake checker CLI: `mode` picks the initial verdict; the widened run reports its effective manifest. */
function fakeChecker(mode: 'pass' | 'violations' | 'crash') {
  const cli = {
    pass: `process.stdout.write(JSON.stringify({ ok: true, kernelFilesTouched: [], violations: [] }))`,
    violations: `process.stdout.write(JSON.stringify({ ok: false, kernelFilesTouched: ['k.ts'],
      violations: ['k.ts: missing Reviewed-by trailer'] })); process.exitCode = 1`,
    crash: `process.stderr.write('SyntaxError: boom in kernel-format-equivalence\\n'); process.exitCode = 2`,
  }[mode]
  return `const args = process.argv.slice(2)
const extra = args.flatMap((arg, i) => arg === '--widen' ? [args[i + 1]] : [])
if (extra.length) {
  const files = ['src/server/kernel/listed.ts', ...extra]
  process.stdout.write(JSON.stringify({
    ok: false, kernelFilesTouched: files, violations: ['widened: ' + files.join(',')],
  }))
  process.exitCode = 1
} else { ${cli} }
`
}

test('kernel review re-reads check-kernel-review from disk per call and keeps the failure note', t => {
  const dir = tmp(t, 'kovo-mt-fresh-ckr-')
  const script = join(dir, 'check-kernel-review.mjs')
  const review = (special: string[] = []) =>
    trainKernelReview({ worktree: dir, baseRef: 'HEAD~1', special, script })
  writeFileSync(script, fakeChecker('pass'))
  assert.deepEqual(review(), { kind: 'pass', ok: true, note: '' })
  // Same process, file edited on disk: an in-process cached import would still say PASS.
  writeFileSync(script, fakeChecker('violations'))
  assert.deepEqual(review(), {
    kind: 'violation',
    ok: false,
    note: 'k.ts: missing Reviewed-by trailer',
  })
  writeFileSync(script, fakeChecker('crash'))
  const crashed = review()
  assert.equal(crashed.ok, false)
  assert.match(
    crashed.note,
    /^check-kernel-review rc=2: SyntaxError: boom in kernel-format-equivalence$/,
  )
  // Unlisted kernel-lane paths re-run in the checker CLI with a widened manifest.
  writeFileSync(script, fakeChecker('pass'))
  const widened = review(['src/server/kernel/new.ts'])
  assert.deepEqual(widened, {
    kind: 'violation',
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
  return `process.stdout.write(${JSON.stringify(out)})
`
}

test('kernel review counts checker-adjudicated format-equivalent kernel files as covered', t => {
  const dir = tmp(t, 'kovo-mt-fmt-eq-')
  const script = join(dir, 'check-kernel-review.mjs')
  const special = ['src/server/kernel/x.ts']
  const review = () => trainKernelReview({ worktree: dir, baseRef: 'HEAD~1', special, script })
  writeFileSync(script, formatEquivalentChecker(special))
  assert.deepEqual(review(), { kind: 'pass', ok: true, note: '' })
  // Negative twin: not adjudicated (and still unreviewed after widening) stays uncovered, fail closed.
  writeFileSync(script, formatEquivalentChecker([]))
  assert.deepEqual(review(), {
    kind: 'violation',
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
    KOVO_STATE_DIR: seedThisHostTrainRecord(state),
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
    env[k] = undefined
  const git = (args: string[], cwd = repo) => {
    const r = spawnSync('git', args, { cwd, env, encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  const files = {
    'scripts/kernel-manifest.json': JSON.stringify({
      version: 1,
      files: ['src/server/kernel/listed.ts'],
    }),
    'scripts/worker-gate.sh': 'set -eu\ntest ! -f src/waves/bad.ts\n',
  }
  const { marks } = fastImportRepo(
    fixtureCommit('main', 'base', files, { mark: 1 }) + 'done\n',
    repo,
  )
  const base = marks.get(1)!
  const origin = join(root, 'origin.git')
  if (withOrigin) {
    git(['init', '-q', '--bare', origin], root)
    git(['remote', 'add', 'origin', origin])
    git(['push', '-q', 'origin', 'main'])
  }
  const shas: Record<string, string> = {}
  const branch = async (name: string, path = `src/waves/${name}.ts`) => {
    shas[name] = importFixtureBranch(repo, base, `agents/${name}`, name, {
      [path]: 'export const feature = true\n',
    })
    const r = await runCliInProcess(
      q.cli,
      ['enqueue', '--branch', `agents/${name}`, '--skip-preflight-review'],
      { cwd: repo, env },
    )
    assert.equal(r.status, 0, r.stderr)
  }
  const drain = async (extraEnv: Record<string, string> = {}) => {
    const r = await runFixtureDaemon(
      daemon.main,
      ['--once', '--json'],
      repo,
      { ...env, ...extraEnv },
      AbortSignal.any([t.signal, AbortSignal.timeout(DRAIN_HANG_GUARD_MS)]),
    ).then(
      res => ({ ok: true as const, res }),
      (error: unknown) => ({ ok: false as const, error }),
    )
    assert.equal(
      r.ok ? undefined : r.error,
      undefined,
      `drain hit the hang guard: ${r.ok ? '' : String(r.error)}`,
    )
    if (!r.ok) throw r.error
    return r.res
  }
  const entries = () =>
    (
      JSON.parse(readFileSync(join(state, 'merge-train-queue.json'), 'utf8')) as {
        entries: Entry[]
      }
    ).entries
  const originMain = () => git(['rev-parse', 'main'], origin)
  return { base, branch, drain, entries, git, originMain, shas }
}

// The two train tests own independent fixture roots (repo, bare origin, state dir), with serialized CLI calls.
describe('merge train drains (independent fixture roots)', { concurrency: true }, () => {
  test(
    'train landings auto-push main to origin and persist structured failure records',
    { timeout: 2 * DRAIN_HANG_GUARD_MS + 5_000 },
    async t => {
      const f = trainFixture(t, { withOrigin: true })
      await f.branch('healthy')
      await f.branch('bad')
      await f.branch('kernel', 'src/server/kernel/new.ts')
      const r = await f.drain()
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
          failedTests: [], // the fixture gate fails before any fast-test file verdict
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
    async t => {
      const pinned = trainFixture(t, { withOrigin: true })
      await pinned.branch('healthy')
      const local = trainFixture(t, { withOrigin: false })
      await local.branch('healthy')
      const [r, l] = await Promise.all([pinned.drain({ KOVO_MERGE_NO_PUSH: '1' }), local.drain()])
      assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
      assert.notEqual(pinned.git(['rev-parse', 'main']), pinned.base)
      assert.equal(pinned.originMain(), pinned.base)
      assert.equal(l.status, 0, `${l.stdout}\n${l.stderr}`)
      assert.doesNotMatch(l.stderr, /git push origin/)
    },
  )
})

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
    failedTests: [],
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
