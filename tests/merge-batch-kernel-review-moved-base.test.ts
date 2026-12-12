/**
 * scripts/merge-batch.mjs binds the R3-05 kernel review to the exact tip that lands. The preflight reviews each
 * branch on the start base; when the base moves while the gate runs (an external push), `land()` re-merges and
 * re-gates on the new base, and the kernel review must run again over (new base..new tip) with the manifest read
 * from the new tip's tree. Here the moved base lists the branch's file in `scripts/kernel-manifest.json`, so the
 * branch becomes a kernel-lane change only on the tip that would land.
 *
 * Hermetic: real temp git repo, injected gate (simulates the external push) and landing checks. The last case runs
 * the real `defaultKernelReview` (child `check-kernel-review.ts` process) end to end; clean twin lands.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const mb = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'merge-batch.mjs')).href)

const MANIFEST = 'scripts/kernel-manifest.json'
const LISTED = 'src/server/kernel/listed-oracle.ts'
const TOUCHED = 'src/server/verify/promoted-helper.ts'
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'moved-base-test',
  GIT_AUTHOR_EMAIL: 'moved@test.local',
  GIT_COMMITTER_NAME: 'moved-base-test',
  GIT_COMMITTER_EMAIL: 'moved@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

type Repo = { repo: string; stateDir: string; git: (...a: string[]) => string }
type Review = { ok: boolean; note?: string }
type ReviewCall = { base: string; head: string; manifest: string; branch: string }

function setup(t: TestContext): Repo {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-moved-base-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-moved-base-state-'))
  t.after(() => [repo, stateDir].forEach(d => rmSync(d, { recursive: true, force: true })))
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const put = (rel: string, body: string) => {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), body)
  }
  git('init', '-q', '-b', 'main')
  put(MANIFEST, `${JSON.stringify({ version: 1, files: [LISTED] })}\n`)
  put(LISTED, 'export function evaluateListedOracle(): boolean {\n  return false\n}\n')
  put(TOUCHED, 'export function promotedHelper(): number {\n  return 1\n}\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  git('checkout', '-q', '-b', 'b1', 'main')
  put(TOUCHED, 'export function promotedHelper(): number {\n  return 2\n}\n')
  git('commit', '-q', '-am', 'feat: change helper without review trailer')
  git('checkout', '-q', 'main')
  return { repo, stateDir, git }
}

/** External push while the first gate runs: main now lists the branch's file in the kernel manifest. */
function moveBaseOnFirstGate(env: Repo) {
  let gates = 0
  return async () => {
    gates += 1
    if (gates === 1) {
      const manifest = { version: 1, files: [LISTED, TOUCHED] }
      writeFileSync(join(env.repo, MANIFEST), `${JSON.stringify(manifest)}\n`)
      env.git('commit', '-q', '-am', 'promote helper into kernel')
    }
    return { ok: true }
  }
}

async function runBatch(
  env: Repo,
  kernelReview?: (o: { worktree: string; base: string; branch: string }) => Review,
) {
  return mb.runMergeBatch(
    {
      repo: env.repo,
      base: 'main',
      remoteGate: 'off',
      stateDir: env.stateDir,
      branches: ['b1'],
      opusReview: false,
    },
    {
      gate: moveBaseOnFirstGate(env),
      ...(kernelReview ? { kernelReview } : {}),
      landingChecks: async () => ({ ok: true }),
      rerunOnBase: async () => ({ ok: true, failedCases: {}, error: '' }),
      postMergeReview: () => ({ started: false, skipped: 'test' }),
      skipSync: true,
    },
  )
}

function recordingReview(verdict: (c: ReviewCall) => Review) {
  const calls: ReviewCall[] = []
  const review = ({
    worktree,
    base,
    branch,
  }: {
    worktree: string
    base: string
    branch: string
  }) => {
    const head = spawnSync('git', ['-C', worktree, 'rev-parse', 'HEAD'], {
      encoding: 'utf8',
    }).stdout.trim()
    const call = { base, head, branch, manifest: readFileSync(join(worktree, MANIFEST), 'utf8') }
    calls.push(call)
    return verdict(call)
  }
  return { calls, review }
}

describe('merge-batch re-runs the R3-05 kernel review on the exact tip that lands', () => {
  test('a moved base re-runs the review over (new base..new tip) with the new tip manifest', async t => {
    const env = setup(t)
    const startBase = env.git('rev-parse', 'main')
    const { calls, review } = recordingReview(() => ({ ok: true }))
    const s = await runBatch(env, review)
    const movedBase = env.git('rev-parse', 'main^')
    assert.notEqual(movedBase, startBase, 'the external push moved main before the landing')
    assert.deepEqual(s.merged, ['b1'])
    const landing = calls.at(-1)!
    assert.equal(calls[0]!.base, startBase, 'preflight reviewed the start base')
    assert.doesNotMatch(calls[0]!.manifest, /promoted-helper/)
    assert.equal(landing.base, movedBase, 'landing review diffs the moved base')
    assert.equal(landing.head, env.git('rev-parse', 'main'), 'landing review ran on the landed tip')
    assert.match(landing.manifest, /promoted-helper/, 'manifest read from the new tip tree')
    assert.equal(landing.branch, 'b1')
  })

  test('fail closed: a landing-tip review rejection blocks the landing and leaves main on the moved base', async t => {
    const env = setup(t)
    const { review } = recordingReview(c =>
      c.manifest.includes(TOUCHED) ? { ok: false, note: 'R3-05 review missing' } : { ok: true },
    )
    const s = await runBatch(env, review)
    const row = s.results.find((r: { branch: string }) => r.branch === 'b1')
    assert.equal(row.status, 'BLOCKED_KERNEL_REVIEW')
    assert.match(row.note, /landing tip .* R3-05 review missing/)
    assert.equal(env.git('log', '-1', '--format=%s', 'main'), 'promote helper into kernel')
  })

  test('real checker: the moved-base manifest turns the change into an unreviewed kernel edit', async t => {
    const env = setup(t)
    const s = await runBatch(env)
    const row = s.results.find((r: { branch: string }) => r.branch === 'b1')
    assert.equal(row.status, 'BLOCKED_KERNEL_REVIEW', `real checker must block: ${row.note}`)
    assert.equal(env.git('log', '-1', '--format=%s', 'main'), 'promote helper into kernel')
  })

  test('clean twin: the real checker lands the same change when the base does not move', async t => {
    const env = setup(t)
    const s = await mb.runMergeBatch(
      {
        repo: env.repo,
        base: 'main',
        remoteGate: 'off',
        stateDir: env.stateDir,
        branches: ['b1'],
        opusReview: false,
      },
      {
        gate: async () => ({ ok: true }),
        landingChecks: async () => ({ ok: true }),
        rerunOnBase: async () => ({ ok: true, failedCases: {}, error: '' }),
        postMergeReview: () => ({ started: false, skipped: 'test' }),
        skipSync: true,
      },
    )
    assert.deepEqual(s.merged, ['b1'])
  })
})
