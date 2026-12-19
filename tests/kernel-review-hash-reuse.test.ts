/**
 * Cross-branch R3-05 PASS reuse (scripts/lib/kernel-review-memo.mts `kernelDiffHash` / `lookupKernelHashReuse` + its
 * wiring in scripts/lib/kovo-dispatch-kernel-review.mjs): an `-r2` retry branch whose confirmation-kernel-lane and
 * parity-pin entries are byte-identical to an already-passed branch reuses that PASS (both check-kernel-review gates
 * still re-run); one byte in a kernel file, any manifest edit, any parity-pin edit / removal, a dirty worktree, an
 * expired or other-family PASS, or KOVO_FORCE_KERNEL_REVIEW=1 runs a fresh review.
 * Hermetic: temp repos, a temp KOVO_GATE_STATE_DIR, real git, and a spawn shim that records (never runs) the
 * reviewer / gate processes.
 */
import { after, before, describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync, type SpawnSyncOptions } from 'node:child_process'
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  FORCE_KERNEL_REVIEW_ENV,
  KERNEL_REVIEW_HASH_REUSE_TTL_MS,
  kernelDiffHash,
  kernelReviewMemoPath,
  lookupKernelHashReuse,
  type MemoSpawnSync,
} from '../scripts/lib/kernel-review-memo.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
type ChainResult = { ok: boolean; skipped?: boolean }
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
const K3 = 'src/server/kernel/unrelated.ts'
const MANIFEST = 'scripts/kernel-manifest.json'
const PIN = 'tests/parity/corpus/feat-fp.json'
const MAIN_PIN = 'tests/parity/corpus/main-fp.json'
const SIG = 'tests/parity/pin-signatures/feat-fp.json'
const TRAILER = 'Reviewed-by: claude-opus-5-5 feat-fp'
const OPUS = 'claude-opus-5-5'
const HEX64 = /^[0-9a-f]{64}$/

function gitEnv(root: string): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    GIT_AUTHOR_NAME: 'hash-test',
    GIT_AUTHOR_EMAIL: 'hash@test.local',
    GIT_COMMITTER_NAME: 'hash-test',
    GIT_COMMITTER_EMAIL: 'hash@test.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_GATE_STATE_DIR: join(root, 'state'),
  }
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', FORCE_KERNEL_REVIEW_ENV])
    delete env[k]
  return env
}

/**
 * main (manifest {K1,K2}, one parity pin) + agents/feat: a K1 edit, then the reviewer commit adding its rejecting
 * FP pin + pin signature with `Reviewed-by:`. The r2 branch cherry-picks both onto main (`retry()`).
 * `template`: copy a root this function already built (repo + gate state dir) instead of re-creating it.
 */
function setup(t: TestContext, template?: string) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-krhash-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  return setupAt(root, template)
}
function setupAt(root: string, template?: string) {
  const repo = join(root, 'repo')
  const env = gitEnv(root)
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const write = (file: string, body: string) => {
    mkdirSync(dirname(join(repo, file)), { recursive: true })
    writeFileSync(join(repo, file), body)
  }
  const commit = (msg: string) => {
    git('add', '-A')
    git('commit', '-q', '-m', msg)
  }
  if (template !== undefined) cpSync(template, root, { recursive: true })
  else {
    mkdirSync(repo)
    git('init', '-q', '-b', 'main')
    write(MANIFEST, JSON.stringify({ files: [K1, K2] }))
    write(K1, "export const k1 = 'base'\n")
    write(K2, 'export const k2 = 0\n')
    write(MAIN_PIN, '{"case":"main"}\n')
    write('README.md', 'base\n')
    commit('base')
    git('checkout', '-q', '-b', 'agents/feat')
    write(K1, "export const k1 = 'feat'\n")
    commit('feat: kernel change')
    write(PIN, '{"case":"feat-fp"}\n')
    write(SIG, '{"sig":"feat-fp"}\n')
    commit(`review: pin feat-fp\n\n${TRAILER}`)
  }
  const run: MemoSpawnSync = (cmd, args, opts) => spawnSync(cmd, args, { ...opts, env })
  const ctx = (branch: string, kernel = [K1, K2]) => ({
    repoRoot: repo,
    branch,
    base: 'main',
    env,
    spawnSync: run,
    kernel: new Set(kernel),
  })
  return { root, repo, env, git, write, commit, ctx, memo: kernelReviewMemoPath(env) }
}
type Repo = ReturnType<typeof setupAt>

const job = (s: Repo, branch: string, extra: object = {}) => ({
  stream: branch.slice('agents/'.length),
  branch,
  localWorktree: s.repo,
  baseSha: '',
  ...extra,
})

/** Real git; format-equivalence says "behavioral"; reviewer / gate spawns are recorded and succeed. */
function chain(s: Repo, j: object, env: NodeJS.ProcessEnv = s.env) {
  const reviewers: string[] = []
  const gates: string[] = []
  const say: string[] = []
  const spawn = (cmd: string, args: string[], opts: SpawnSyncOptions) => {
    const line = [cmd, ...args].join(' ')
    if (cmd === 'git') return spawnSync(cmd, args, { ...opts, env })
    if (line.includes('kernel-format-equivalence.ts')) return { status: 1, stdout: '', stderr: '' }
    if (line.includes('scripts/dispatch-worker.mjs')) reviewers.push(line)
    else if (line.includes('scripts/check-kernel-review.ts')) gates.push(line)
    return { status: 0, stdout: '', stderr: '' }
  }
  const r = krv.runKernelReviewChain(j, {
    repoRoot: s.repo,
    env,
    say: l => say.push(l),
    spawnSync: spawn,
    exists: () => true,
  })
  return { r, reviewers, gates, log: say.join('\n') }
}

/**
 * Every case starts from the SAME r1 fresh review on the same fixture: it runs once into a template root (repo + the
 * memo holding the PASS, which carries only SHAs, branch names and the attestation) and each case copies it.
 */
let template: { readonly root: string; readonly first: ReturnType<typeof chain> } | undefined
before(() => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-krhash-template-'))
  const s = setupAt(root)
  template = { root, first: chain(s, job(s, 'agents/feat')) }
})
after(() => {
  if (template) rmSync(template.root, { recursive: true, force: true })
})

/** The r1 branch passes a fresh review, which records the PASS with its kernelDiffHash attestation. */
function passed(t: TestContext) {
  if (!template) throw new Error('r1 template missing (before() did not run)')
  const s = setup(t, template.root)
  const { first } = template
  assert.equal(first.r.ok, true, first.log)
  assert.equal(first.reviewers.length, 1, 'r1 spawns the reviewer')
  assert.match(
    first.log,
    /KERNEL_REVIEW_MEMO_RECORDED job=feat fingerprint=\S+ kernel_hash=[0-9a-f]{64}/,
  )
  const rec = JSON.parse(readFileSync(s.memo, 'utf8').trim())
  assert.equal(rec.headSha, s.git('rev-parse', 'agents/feat'))
  assert.match(rec.kernelHash.kernelDiffHash, HEX64)
  assert.equal(rec.kernelHash.reviewerModel, OPUS)
  assert.match(rec.kernelHash.reviewSession, /^[0-9a-f]{40}\.\.[0-9a-f]{40}$/)
  assert.ok(Number.isSafeInteger(rec.kernelHash.reviewMs))
  return { s, rec }
}

/** agents/feat-r2: the r1 commits cherry-picked onto the current main, then `edit` committed on top. */
function retry(s: Repo, edit: (() => void) | null, msg = 'r2 edit') {
  s.git('checkout', '-q', '-b', 'agents/feat-r2', 'main')
  s.git('commit', '-q', '--allow-empty', '-m', 'r2: retry start')
  s.git('cherry-pick', 'main..agents/feat')
  if (edit) {
    edit()
    s.commit(msg)
  }
  return job(s, 'agents/feat-r2')
}

function assertReuse(s: Repo, origSha: string, j: object = job(s, 'agents/feat-r2')) {
  const res = chain(s, j)
  assert.equal(res.r.ok, true, res.log)
  assert.deepEqual(res.reviewers, [], 'kernel-hash reuse spawns no reviewer')
  assert.equal(res.gates.length, 2, 'reuse still re-runs both check-kernel-review gates')
  const re = new RegExp(
    `KERNEL_REVIEW_REUSE_KERNEL_HASH job=feat-r2 hash=[0-9a-f]{64} orig_sha=${origSha} ` +
      `orig_branch=agents/feat reviewer=${OPUS} session=[0-9a-f]{40}\\.\\.[0-9a-f]{40} saved_ms=\\d+`,
  )
  assert.match(res.log, re)
}

function assertFresh(s: Repo, reason: RegExp, env: NodeJS.ProcessEnv = s.env) {
  const res = chain(s, job(s, 'agents/feat-r2'), env)
  assert.equal(res.reviewers.length, 1, `a miss spawns a fresh reviewer:\n${res.log}`)
  assert.doesNotMatch(res.log, /KERNEL_REVIEW_REUSE_KERNEL_HASH|KERNEL_REVIEW_MEMO_HIT/)
  assert.match(res.log, reason)
}

describe('kernelDiffHash reuse across r2 retries (real git)', () => {
  test('r2 editing only a non-kernel test file reuses the PASS', t => {
    const { s, rec } = passed(t)
    retry(s, () => s.write('tests/path-parity.test.ts', 'export {}\n'), 'r2: test only')
    assertReuse(s, rec.headSha)
  })

  test('r2 editing only a reject-codes source file reuses the PASS', t => {
    const { s, rec } = passed(t)
    const rc = 'src/server/verify/leads/reject-codes/extra.ts'
    retry(s, () => s.write(rc, 'export const x = 1\n'), 'r2: reject code')
    assertReuse(s, rec.headSha)
  })

  test('r2 on a main that moved unrelated files and listed an unrelated kernel file still reuses', t => {
    const { s, rec } = passed(t)
    s.git('checkout', '-q', 'main')
    s.write('README.md', 'main moved\n')
    s.write(K3, 'export const k3 = 0\n')
    s.write(MANIFEST, JSON.stringify({ files: [K1, K2, K3] }))
    s.commit('main: unrelated kernel file')
    retry(s, null)
    assertReuse(s, rec.headSha, job(s, 'agents/feat-r2'))
  })

  test('one byte in a manifest-listed kernel file misses', t => {
    const { s } = passed(t)
    retry(s, () => s.write(K1, "export const k1 = 'feat' \n"), 'r2: kernel byte')
    assertFresh(s, /KERNEL_REVIEW_MEMO_MISS job=feat-r2 \(.*no PASS for kernel hash/)
  })

  test('one byte in the kernel manifest misses', t => {
    const { s } = passed(t)
    retry(s, () => s.write(MANIFEST, `${JSON.stringify({ files: [K1, K2] })}\n`), 'r2: manifest')
    assertFresh(s, /no PASS for kernel hash/)
  })

  test('r2 newly touching a second kernel file misses', t => {
    const { s } = passed(t)
    retry(s, () => s.write(K2, 'export const k2 = 1\n'), 'r2: second kernel file')
    assertFresh(s, /no PASS for kernel hash/)
  })

  test('main moving a touched kernel file misses (base blob differs)', t => {
    const { s } = passed(t)
    s.git('checkout', '-q', 'main')
    s.write(K1, "export const k1 = 'base'\nexport const m = 1\n")
    s.commit('main: kernel edit')
    s.git('checkout', '-q', '-b', 'agents/feat-r2', 'main')
    s.write(K1, "export const k1 = 'feat'\nexport const m = 1\n")
    s.commit('feat again')
    s.write(PIN, '{"case":"feat-fp"}\n')
    s.write(SIG, '{"sig":"feat-fp"}\n')
    s.commit(`review: pin feat-fp\n\n${TRAILER}`)
    assertFresh(s, /no PASS for kernel hash/)
  })

  test('modifying the reviewer parity pin misses', t => {
    const { s } = passed(t)
    retry(s, () => s.write(PIN, '{"case":"weaker"}\n'), 'r2: weaken pin')
    assertFresh(s, /no PASS for kernel hash/)
  })

  test('modifying a pin signature misses', t => {
    const { s } = passed(t)
    retry(s, () => s.write(SIG, '{"sig":"other"}\n'), 'r2: pin signature')
    assertFresh(s, /no PASS for kernel hash/)
  })

  test('dropping the reviewer parity pin misses', t => {
    const { s } = passed(t)
    retry(s, () => s.git('rm', '-q', PIN), 'r2: drop pin')
    assertFresh(s, /no PASS for kernel hash/)
  })

  test('deleting an existing main parity pin fails closed', t => {
    const { s } = passed(t)
    retry(s, () => s.git('rm', '-q', MAIN_PIN), 'r2: drop main pin')
    assertFresh(s, new RegExp(`parity pin removed: ${MAIN_PIN}`))
  })

  test(`${FORCE_KERNEL_REVIEW_ENV}=1 bypasses reuse`, t => {
    const { s } = passed(t)
    retry(s, null)
    assertFresh(s, /KOVO_FORCE_KERNEL_REVIEW=1/, { ...s.env, [FORCE_KERNEL_REVIEW_ENV]: '1' })
  })

  test('an untracked kernel-lane file in the worktree fails closed', t => {
    const { s } = passed(t)
    retry(s, null)
    s.write('src/server/kernel/stray.ts', 'export const stray = 1\n')
    assertFresh(s, /uncommitted\/untracked kernel-lane path\(s\): src\/server\/kernel\/stray\.ts/)
  })

  test('an expired PASS misses', t => {
    const { s, rec } = passed(t)
    const old = new Date(Date.now() - KERNEL_REVIEW_HASH_REUSE_TTL_MS - 60_000).toISOString()
    writeFileSync(s.memo, `${JSON.stringify({ ...rec, ts: old })}\n`, { mode: 0o600 })
    retry(s, null)
    assertFresh(s, /1 PASS\(es\) for kernel hash [0-9a-f]{12} expired or outside reviewer policy/)
  })
})

describe('lookupKernelHashReuse policy (real git)', () => {
  const policy = (s: Repo, reviewerModels: readonly string[], nowMs = Date.now()) => ({
    worktree: s.repo,
    reviewerModels,
    nowMs,
  })

  test('reviewer family outside the policy, a future-dated PASS, or a malformed attestation miss', t => {
    const { s, rec } = passed(t)
    retry(s, null)
    const ctx = s.ctx('agents/feat-r2')
    assert.equal(lookupKernelHashReuse(ctx, policy(s, [OPUS])).kind, 'hit')
    const neonOnly = lookupKernelHashReuse(ctx, policy(s, ['gemini-4-neon-high']))
    assert.equal(neonOnly.kind, 'miss')
    const past = Date.parse(rec.ts) - 1000
    assert.equal(lookupKernelHashReuse(ctx, policy(s, [OPUS], past)).kind, 'miss')
    const bad = { ...rec, kernelHash: { ...rec.kernelHash, reviewMs: -1 } }
    writeFileSync(s.memo, `${JSON.stringify(bad)}\n`)
    const malformed = lookupKernelHashReuse(ctx, policy(s, [OPUS]))
    assert.deepEqual(malformed.kind, 'miss')
  })

  test('the hash is branch-independent and the worktree must sit on the branch head', t => {
    const { s, rec } = passed(t)
    retry(s, null)
    const r2 = kernelDiffHash(s.ctx('agents/feat-r2'), s.repo)
    assert.ok(r2.ok)
    assert.equal(r2.hash, rec.kernelHash.kernelDiffHash)
    const wrongWt = kernelDiffHash(s.ctx('agents/feat'), s.repo)
    assert.deepEqual(wrongWt.ok, false)
    assert.match(!wrongWt.ok ? wrongWt.reason : '', /worktree HEAD [0-9a-f]{40} is not/)
  })

  test('a caller kernel path absent from every manifest is a manifest mismatch', t => {
    const { s } = passed(t)
    retry(s, null)
    const h = kernelDiffHash(s.ctx('agents/feat-r2', [K1, K2, 'src/server/ghost.ts']), s.repo)
    assert.equal(h.ok, false)
    assert.match(
      !h.ok ? h.reason : '',
      /manifest mismatch: caller kernel lists src\/server\/ghost\.ts/,
    )
  })
})
