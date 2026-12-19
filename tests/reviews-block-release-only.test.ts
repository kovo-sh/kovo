/**
 * REVIEW-LIMIT-2 (a + b + c): async reviews block release cuts only, and review runs scale with pool capacity.
 *   - (a) the async kernel lane stamps `Post-review: pending` and hands its head to enqueue however many pending IDs
 *     are already open on main (no landing circuit);
 *   - (b) the flip gate (`scripts/verify-flip-gates.sh`) runs neither review check, while the release path
 *     (`release-kovo`) still runs `check-kernel-review.ts --fail-on-pending` and
 *     `check-post-merge-review.mts --fail-on-open`;
 *   - (c) N post-merge review runs started together all begin at once (no host run slot; heavy steps are pool-placed).
 * Real git, the real check-kernel-review.ts, real `verify-flip-gates.sh` / `kernel-post-merge-review.mts` processes;
 * only the pool scheduler is a loopback stand-in.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { runPostMergeKernelLane } from '../scripts/lib/kernel-async-post-review.mts'
import { spawnDisposable } from './helpers/disposable.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CHECKER = join(REPO_ROOT, 'scripts/check-kernel-review.ts')
const REVIEW = join(REPO_ROOT, 'scripts/lib/kernel-post-merge-review.mts')
const FLIP = join(REPO_ROOT, 'scripts/verify-flip-gates.sh')
const RELEASE_SKILL = join(REPO_ROOT, '.agents/room-skills/release-kovo/SKILL.md')
const FAKE_POOL = join(REPO_ROOT, 'tests/helpers/fake-pool-scheduler.mts')
const IMPL = 'src/server/kernel/oracles/alpha-oracle.ts'
const OPEN_PENDING = 9
/** Per real-process child; a hang guard, not a latency budget. */
const CHILD_HANG_GUARD_MS = 30_000
const CHECK_WRAPPER = `import { spawnSync } from 'node:child_process'
const argv = [${JSON.stringify(CHECKER)}, ...process.argv.slice(2), '--root', process.cwd()]
process.exitCode = spawnSync(process.execPath, argv, { stdio: 'inherit' }).status ?? 1
`

const tmp = (t: TestContext, prefix: string): string => {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function gitEnv(root: string): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    GIT_AUTHOR_NAME: 'r305',
    GIT_AUTHOR_EMAIL: 'r305@test.local',
    GIT_COMMITTER_NAME: 'r305',
    GIT_COMMITTER_EMAIL: 'r305@test.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    HOME: join(root, 'home'),
    KOVO_STATE_DIR: join(root, 'state'),
    KOVO_GATE_STATE_DIR: join(root, 'state'),
    KOVO_R305_POOL_SCHEDULER_BIN: FAKE_POOL,
    KOVO_FAKE_POOL_PICK: 'local',
  }
  for (const k of [
    'GIT_DIR',
    'GIT_WORK_TREE',
    'GIT_INDEX_FILE',
    'NODE_TEST_CONTEXT',
    'CI',
    'KOVO_COMPUTE_POOL',
  ])
    delete env[k]
  for (const d of ['home', 'state']) mkdirSync(join(root, d), { recursive: true })
  return env
}

function gitIn(env: NodeJS.ProcessEnv) {
  return (cwd: string, ...args: string[]): string => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
}

const write = (cwd: string, file: string, body: string): void => {
  mkdirSync(dirname(join(cwd, file)), { recursive: true })
  writeFileSync(join(cwd, file), body)
}

test('(a) with 9 open pending kernel reviews the async lane still stamps and enqueues', t => {
  const root = tmp(t, 'kovo-review-limit-a-')
  const env = gitEnv(root)
  const git = gitIn(env)
  const repo = join(root, 'repo')
  const fn = (n: number) => `export function alpha(n: number): boolean {\n  return n > ${n}\n}\n`
  mkdirSync(repo)
  git(repo, 'init', '-q', '-b', 'main')
  write(repo, 'scripts/kernel-manifest.json', JSON.stringify({ version: 1, files: [IMPL] }))
  write(repo, 'scripts/check-kernel-review.ts', CHECK_WRAPPER)
  write(
    repo,
    'tests/kernel-property-fn-fp-fuzzer.test.ts',
    "import { test } from 'node:test'\ntest('fuzz', () => {})\n",
  )
  write(repo, IMPL, fn(0))
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'base')
  for (let i = 1; i <= OPEN_PENDING; i++) {
    write(repo, IMPL, fn(i))
    git(
      repo,
      'commit',
      '-q',
      '-am',
      `feat(kernel): boundary ${i}\n\nPost-review: pending earlier-review-${i}`,
    )
  }
  const listed = spawnSync(
    process.execPath,
    ['scripts/check-kernel-review.ts', '--list-pending', '--json'],
    {
      cwd: repo,
      env,
      encoding: 'utf8',
      timeout: CHILD_HANG_GUARD_MS,
    },
  )
  assert.equal(listed.status, 0, listed.stderr)
  assert.equal(
    (JSON.parse(listed.stdout) as { open: unknown[] }).open.length,
    OPEN_PENDING,
    listed.stdout,
  )

  const wt = join(root, 'wt')
  git(repo, 'worktree', 'add', '-q', '-b', 'agents/feat-z', wt, 'main')
  write(wt, IMPL, fn(100))
  git(wt, 'commit', '-q', '-am', 'feat: kernel boundary z')
  const lines: string[] = []
  const job = {
    stream: 'feat-z',
    branch: 'agents/feat-z',
    localWorktree: wt,
    baseSha: git(repo, 'rev-parse', 'main'),
  }
  const r = runPostMergeKernelLane(job, { repoRoot: repo, env, say: l => void lines.push(l) })
  const log = lines.join('\n')
  assert.ok(r.ok && r.postReviewId, `${JSON.stringify(r)}\n${log}`)
  assert.equal(r.head, git(wt, 'rev-parse', 'HEAD'), 'enqueue binds the stamped head')
  assert.match(
    git(wt, 'log', '-1', '--format=%B'),
    new RegExp(`Post-review: pending ${r.postReviewId}`),
  )
  assert.match(log, /KERNEL_POST_REVIEW_PENDING job=feat-z /)
  assert.doesNotMatch(log, /CIRCUIT/)
})

test('(b) the flip gate invokes neither review check; the release path still invokes both', t => {
  const dir = tmp(t, 'kovo-review-limit-b-')
  const marker = join(dir, 'review-checks.log')
  mkdirSync(join(dir, 'scripts', 'lib'), { recursive: true })
  mkdirSync(join(dir, 'src', 'server'), { recursive: true })
  writeFileSync(join(dir, 'scripts', 'verify-flip-gates.sh'), readFileSync(FLIP), { mode: 0o755 })
  for (const rel of ['scripts/lib/prefer-mise-node.sh', 'scripts/lib/node-runtime-pin.mts'])
    writeFileSync(join(dir, rel), readFileSync(join(REPO_ROOT, rel)))
  writeFileSync(join(dir, 'mise.toml'), `[tools]\nnode = "${process.version.slice(1)}"\n`)
  // Stand-ins that record any invocation and fail: were either still called, the verdict would show it.
  for (const file of ['check-kernel-review.ts', 'check-post-merge-review.mts'])
    writeFileSync(
      join(dir, 'scripts', file),
      `import { appendFileSync } from 'node:fs'\nappendFileSync(${JSON.stringify(marker)}, ` +
        `${JSON.stringify(file)} + ' ' + process.argv.slice(2).join(' ') + '\\n')\nprocess.exitCode = 1\n`,
    )
  const r = spawnSync(
    'bash',
    [join(dir, 'scripts', 'verify-flip-gates.sh'), '--dry-run', '--layer1'],
    {
      cwd: dir,
      env: { ...process.env, TMPDIR: dir },
      encoding: 'utf8',
      timeout: CHILD_HANG_GUARD_MS,
    },
  )
  assert.equal(r.status, 0, r.stderr)
  const verdict = JSON.parse(r.stdout.trim().split('\n').at(-1) ?? '{}') as Record<string, unknown>
  assert.equal('kernelPostReview' in verdict, false)
  assert.equal('postMergeReview' in verdict, false)
  assert.equal(existsSync(marker), false, existsSync(marker) ? readFileSync(marker, 'utf8') : '')

  const release = readFileSync(RELEASE_SKILL, 'utf8')
  assert.match(release, /node scripts\/check-kernel-review\.ts --fail-on-pending/)
  assert.match(release, /node scripts\/check-post-merge-review\.mts --fail-on-open/)
})

test('(c) N queued post-merge review runs all start at once, none waits for a slot', async t => {
  const root = tmp(t, 'kovo-review-limit-c-')
  const env = gitEnv(root)
  const git = gitIn(env)
  const [repo, state] = [join(root, 'repo'), join(root, 'state')]
  mkdirSync(repo)
  git(repo, 'init', '-q', '-b', 'main')
  write(repo, 'tests/kernel-property-fn-fp-fuzzer.test.ts', '// stub\n')
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'landing')
  const head = git(repo, 'rev-parse', 'HEAD')
  // A live process holding the retired slot-0 lock file must not hold anything up.
  const holder = spawnDisposable(t, 'sleep', ['20'], { stdio: 'ignore' }).child
  writeFileSync(
    join(state, 'kernel-post-merge-review-run.0.lock'),
    `${holder.pid}:held-by-another-loop`,
  )
  const ids = ['k-run-a', 'k-run-b', 'k-run-c']
  const runOne = (id: string) =>
    new Promise<{ code: number | null; stderr: string }>((done, fail) => {
      const args = ['run', '--review-id', id, '--pending-sha', head, '--base', head, '--head', head]
      const { child } = spawnDisposable(
        t,
        process.execPath,
        [REVIEW, ...args, '--repo-dir', repo, '--state-dir', state],
        { cwd: repo, env, stdio: ['ignore', 'ignore', 'pipe'] },
      )
      let stderr = ''
      child.stderr!.setEncoding('utf8').on('data', (d: string) => void (stderr += d))
      const guard = setTimeout(() => child.kill('SIGKILL'), CHILD_HANG_GUARD_MS)
      child.on('error', fail)
      child.on('close', code => {
        clearTimeout(guard)
        done({ code, stderr })
      })
    })
  const runs = await Promise.all(ids.map(runOne))
  runs.forEach((r, i) => {
    assert.equal(r.code, 1, r.stderr)
    assert.match(
      r.stderr,
      new RegExp(`R305_POST_MERGE_FUZZ_INFRA id=${ids[i]}`),
      'reached the pool-placed fuzz',
    )
    assert.doesNotMatch(r.stderr, /RUN_WAIT|RUN_SLOT/)
  })
  const picks = readdirSync(state).filter(
    f =>
      f.startsWith('kernel-post-merge-review-run.') && f !== 'kernel-post-merge-review-run.0.lock',
  )
  assert.deepEqual(picks, [], 'no run-slot lock files are claimed')
})
