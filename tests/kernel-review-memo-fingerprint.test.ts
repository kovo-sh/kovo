/**
 * scripts/lib/kernel-review-memo.mts + its wiring in scripts/lib/kovo-dispatch-kernel-review.mjs: a passing R3-05
 * kernel review is reused ONLY when the kernel-diff fingerprint (current head vs CURRENT main merge-base) is
 * byte-identical AND both check-kernel-review gates still pass; every other state runs a fresh review.
 * Hermetic: GIT_DIR-isolated temp repos, a temp KOVO_GATE_STATE_DIR, real git, and a spawn shim that records
 * (never runs) the reviewer / gate processes.
 */
import { after, describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync, type SpawnSyncOptions } from 'node:child_process'
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { kernelReviewMemoPath } from '../scripts/lib/kernel-review-memo.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
type ChainResult = { ok: boolean; skipped?: boolean; kernelFiles?: string[] }
type ChainDeps = {
  repoRoot: string
  env: NodeJS.ProcessEnv
  say: (l: string) => void
  spawnSync: (cmd: string, args: string[], opts: SpawnSyncOptions) => unknown
  exists: () => boolean
}
const krv = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-kernel-review.mjs')).href
)) as { runKernelReviewChain: (job: object, deps: ChainDeps) => ChainResult }

const K1 = 'src/server/evidence-provenance.ts'
const K2 = 'src/server/host-fact-log.ts'
const MANIFEST = 'scripts/kernel-manifest.json'
const TRAILER = 'Reviewed-by: claude-opus-5-5 fp-memo-case'
const lines = (tag: string) =>
  Array.from({ length: 10 }, (_, i) => `export const l${i} = '${tag}'`).join('\n')

/** The branch's reviewed K1 bytes (line 0 changed; main edits line 9 so rebases stay clean). */
const FEAT_K1 = lines('base').replace("l0 = 'base'", "l0 = 'feat'")

function gitEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    GIT_AUTHOR_NAME: 'memo-test',
    GIT_AUTHOR_EMAIL: 'memo@test.local',
    GIT_COMMITTER_NAME: 'memo-test',
    GIT_COMMITTER_EMAIL: 'memo@test.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
  }
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE']) delete env[k]
  return env
}

/** Real git in `repo` under `env`; every call must exit 0. */
function gitIn(repo: string, env: NodeJS.ProcessEnv) {
  return (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
}

/**
 * main (manifest {K1,K2}) + agents/feat editing K1 line 0, with the reviewer's Reviewed-by commit, built ONCE with real
 * git (shared immutable fixture). Every test copies it byte-for-byte (same commit SHAs) into its own temp root.
 */
let template: string | null = null
after(() => {
  if (template) rmSync(dirname(template), { recursive: true, force: true })
})
function templateRepo(): string {
  if (template) return template
  const repo = join(mkdtempSync(join(tmpdir(), 'kovo-krmemo-tpl-')), 'repo')
  const { git, write, commit } = repoOps(repo, gitEnv())
  mkdirSync(repo)
  git('init', '-q', '-b', 'main')
  write(MANIFEST, JSON.stringify({ files: [K1, K2] }))
  write(K1, lines('base'))
  write(K2, 'export const k2 = 0\n')
  write('README.md', 'base\n')
  commit('base')
  git('checkout', '-q', '-b', 'agents/feat')
  write(K1, FEAT_K1)
  commit('feat: kernel change')
  git('commit', '-q', '--allow-empty', '-m', `review: pin fp case\n\n${TRAILER}`)
  return (template = repo)
}

function repoOps(repo: string, env: NodeJS.ProcessEnv) {
  const git = gitIn(repo, env)
  const write = (file: string, body: string) => {
    mkdirSync(dirname(join(repo, file)), { recursive: true })
    writeFileSync(join(repo, file), body)
  }
  const commit = (msg: string) => {
    git('add', '-A')
    git('commit', '-q', '-m', msg)
  }
  return { git, write, commit }
}

/** A private copy of the template repo plus its own temp KOVO_GATE_STATE_DIR. */
function setup(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-krmemo-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const env = { ...gitEnv(), KOVO_GATE_STATE_DIR: join(root, 'state') }
  cpSync(templateRepo(), repo, { recursive: true })
  const job = { stream: 'feat', branch: 'agents/feat', localWorktree: repo, baseSha: '' }
  return { repo, env, ...repoOps(repo, env), job, memo: kernelReviewMemoPath(env) }
}

type Repo = ReturnType<typeof setup>

/** Real git; format-equivalence says "behavioral"; reviewer / gate spawns are recorded, status from `gate`. */
function run(s: Repo, gate: (n: number) => number = () => 0) {
  const reviewers: string[] = []
  const gates: string[] = []
  const say: string[] = []
  const spawn = (cmd: string, args: string[], opts: SpawnSyncOptions) => {
    const line = [cmd, ...args].join(' ')
    if (cmd === 'git') return spawnSync(cmd, args, { ...opts, env: s.env })
    if (line.includes('kernel-format-equivalence.ts')) return { status: 1, stdout: '', stderr: '' }
    if (line.includes('scripts/dispatch-worker.mjs')) reviewers.push(line)
    else if (line.includes('scripts/check-kernel-review.ts')) {
      gates.push(line)
      return { status: gate(gates.length), stdout: '', stderr: 'gate says no' }
    }
    return { status: 0, stdout: '', stderr: '' }
  }
  const r = krv.runKernelReviewChain(s.job, {
    repoRoot: s.repo,
    env: s.env,
    say: l => say.push(l),
    spawnSync: spawn,
    exists: () => true,
  })
  return { r, reviewers, gates, log: say.join('\n') }
}

/** Fresh review that records the memo (fingerprint over the reviewed head). */
function reviewed(t: TestContext) {
  const s = setup(t)
  const first = run(s)
  assert.equal(first.r.ok, true)
  assert.equal(first.reviewers.length, 1, 'first run spawns the reviewer')
  assert.match(first.log, /KERNEL_REVIEW_MEMO_RECORDED job=feat fingerprint=[0-9a-f]{64}/)
  const rec = JSON.parse(readFileSync(s.memo, 'utf8').trim())
  assert.deepEqual([rec.branch, rec.reviewerId], ['agents/feat', 'claude-opus-5-5 fp-memo-case'])
  assert.equal(rec.headSha, s.git('rev-parse', 'agents/feat'))
  assert.equal(statSync(s.memo).mode & 0o777, 0o600)
  return s
}

function assertHit(s: Repo) {
  const res = run(s)
  assert.equal(res.r.ok, true)
  assert.deepEqual(res.reviewers, [], 'memo hit spawns no reviewer')
  assert.equal(res.gates.length, 2, 'memo hit still re-runs both check-kernel-review gates')
  assert.match(
    res.log,
    /KERNEL_REVIEW_MEMO_HIT job=feat fingerprint=[0-9a-f]{64} reviewer=claude-opus-5-5 fp-memo-case/,
  )
}

function assertMiss(s: Repo, reason?: RegExp) {
  const res = run(s)
  assert.equal(res.reviewers.length, 1, 'memo miss spawns a fresh reviewer')
  assert.doesNotMatch(res.log, /KERNEL_REVIEW_MEMO_HIT/)
  assert.match(res.log, reason ?? /KERNEL_REVIEW_MEMO_MISS job=feat/)
}

const onBranch = (s: Repo, edit: () => void, msg: string) => {
  edit()
  s.commit(msg)
}
const onMain = (s: Repo, edit: () => void, msg: string) => {
  s.git('checkout', '-q', 'main')
  edit()
  s.commit(msg)
  s.git('checkout', '-q', 'agents/feat')
}

describe('kernel review memo fingerprint', () => {
  test('(i) rebase onto a main that changed only non-kernel files -> same fingerprint -> hit', t => {
    const s = reviewed(t)
    onMain(s, () => s.write('README.md', 'main moved\n'), 'docs')
    s.git('rebase', '-q', 'main')
    assertHit(s)
  })

  test('(ii) branch edits a test file only -> hit', t => {
    const s = reviewed(t)
    onBranch(s, () => s.write('tests/x.test.ts', 'export {}\n'), 'test only')
    assertHit(s)
  })

  test('(iii) one byte changed in a touched kernel file -> miss', t => {
    const s = reviewed(t)
    onBranch(s, () => s.write(K1, `${FEAT_K1} `), 'kernel byte')
    assertMiss(s, /KERNEL_REVIEW_MEMO_MISS job=feat \(no memo for fingerprint/)
  })

  test('(iv) main changed a kernel file the branch touches (base blob moved) -> miss', t => {
    const s = reviewed(t)
    const k1Main = () => s.write(K1, lines('base').replace("l9 = 'base'", "l9 = 'main'"))
    onMain(s, k1Main, 'main kernel edit')
    assertMiss(s) // not rebased yet: the main-tip blob of a touched kernel file moved
    s.git('rebase', '-q', 'main')
    assertMiss(s) // rebased: the merge-base blob moved
  })

  test('(v) branch newly touches a second kernel file -> miss', t => {
    const s = reviewed(t)
    onBranch(s, () => s.write(K2, 'export const k2 = 1\n'), 'second kernel file')
    assertMiss(s)
  })

  test('(vi) manifest edit -> miss', t => {
    const s = reviewed(t)
    onBranch(
      s,
      () => s.write(MANIFEST, JSON.stringify({ files: [K1, K2, 'src/x.ts'] })),
      'manifest',
    )
    assertMiss(s)
  })

  test('(vi-b) main-tip manifest newly lists a non-kernel file the branch touched -> miss', t => {
    const s = setup(t)
    onBranch(s, () => s.write('src/x.ts', 'export const x = 1\n'), 'branch edits x')
    s.git('commit', '-q', '--allow-empty', '-m', `review again\n\n${TRAILER}`)
    assert.match(run(s).log, /KERNEL_REVIEW_MEMO_RECORDED/)
    const addX = () => s.write(MANIFEST, JSON.stringify({ files: [K1, K2, 'src/x.ts'] }))
    onMain(s, addX, 'main promotes src/x.ts into the kernel')
    assertMiss(s) // not rebased: merge-base + head manifests unchanged, only the main tip lists src/x.ts
  })

  test('(vii) corrupt memo -> miss + fresh review', t => {
    const s = reviewed(t)
    writeFileSync(s.memo, '{not json\n\u0000\u0001garbage\n')
    assertMiss(s, /malformed memo line\(s\) ignored/)
  })

  test('(viii) failing check-kernel-review -> no hit even with a matching memo', t => {
    const s = reviewed(t)
    const res = run(s, n => (n === 2 ? 1 : 0)) // memo re-check: --fail-on-pending fails
    assert.match(
      res.log,
      /KERNEL_REVIEW_MEMO_MISS job=feat \(gate failed: scripts\/check-kernel-review.ts --fail-on-pending --base main --range-only exit=1/,
    )
    assert.doesNotMatch(res.log, /KERNEL_REVIEW_MEMO_HIT/)
    assert.equal(res.reviewers.length, 1, 'fresh reviewer spawned')
  })

  test('Reviewed-by followed by a separate Co-Authored-By paragraph is still memoized', t => {
    const s = setup(t)
    s.git('reset', '-q', '--hard', 'HEAD~1')
    const coAuthor = 'Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>'
    s.git('commit', '-q', '--allow-empty', '-m', `review: pin fp case\n\n${TRAILER}\n\n${coAuthor}`)
    const res = run(s)
    assert.equal(res.r.ok, true)
    assert.match(res.log, /KERNEL_REVIEW_MEMO_RECORDED job=feat/)
    assert.equal(
      JSON.parse(readFileSync(s.memo, 'utf8').trim()).reviewerId,
      'claude-opus-5-5 fp-memo-case',
    )
  })

  test('a pass without a Reviewed-by trailer is never memoized', t => {
    const s = setup(t)
    s.git('reset', '-q', '--hard', 'HEAD~1')
    const res = run(s)
    assert.equal(res.r.ok, true)
    assert.match(res.log, /KERNEL_REVIEW_MEMO_SKIPPED job=feat \(no Reviewed-by trailer in range\)/)
    assert.throws(() => statSync(s.memo))
  })
})
