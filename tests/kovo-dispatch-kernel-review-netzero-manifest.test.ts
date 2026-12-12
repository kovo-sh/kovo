/**
 * Train-parity coverage is computed on the reviewed head's NET diff (scripts/lib/kovo-dispatch-kernel-review.mjs
 * `runKernelReviewChain` -> `trainParityGap`). A kernel-lane path that a review round reverted to its merge-base
 * bytes (net diff 0) is no longer a coverage gap, while every path with a non-zero net diff (including one a
 * review round introduced) still fails closed with KERNEL_REVIEW_COVERAGE_GAP. Real git temp repo, real
 * check-kernel-review gates, real `train-parity` child; only the Opus reviewer session is scripted.
 */
import assert from 'node:assert/strict'
import { spawnSync, type SpawnSyncOptions } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const krv = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-kernel-review.mjs')).href
)
const CHECKER = join(REPO_ROOT, 'scripts/check-kernel-review.ts')

const MANIFEST = 'scripts/kernel-manifest.json'
const IMPL = 'src/server/kernel/oracles/alpha-oracle.ts'
const SEAM = 'src/server/kernel/support/oracle-port.ts'
const CASE_ID = 'fp-netzero-manifest-case'
const BASE_MANIFEST = JSON.stringify({ version: 1, files: [IMPL] })
const fn = (op: string) => `export function alpha(n: number): boolean {\n  return n ${op} 0\n}\n`

type Res = { status: number | null; stdout?: string; stderr?: string }

function tmp(t: TestContext, prefix: string) {
  const d = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

/** main (manifest {IMPL}) + agents/feat: commit 1 edits IMPL AND the manifest (a manifest-tracked hunk). */
function setup(t: TestContext) {
  const repo = tmp(t, 'kovo-netzero-')
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    GIT_AUTHOR_NAME: 'netzero-test',
    GIT_AUTHOR_EMAIL: 'netzero@test.local',
    GIT_COMMITTER_NAME: 'netzero-test',
    GIT_COMMITTER_EMAIL: 'netzero@test.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_GATE_STATE_DIR: tmp(t, 'kovo-netzero-state-'),
  }
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE']) delete env[k]
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const write = (file: string, body: string) => {
    mkdirSync(dirname(join(repo, file)), { recursive: true })
    writeFileSync(join(repo, file), body)
  }
  git('init', '-q', '-b', 'main')
  write('tsconfig.json', readFileSync(join(REPO_ROOT, 'tsconfig.json'), 'utf8'))
  write(MANIFEST, BASE_MANIFEST)
  write(IMPL, fn('>'))
  write(SEAM, 'export interface OraclePort {\n  id: string\n}\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  git('checkout', '-q', '-b', 'agents/feat')
  write(IMPL, fn('>='))
  write(MANIFEST, `${JSON.stringify({ version: 1, files: [IMPL] }, null, 2)}\n`)
  git('add', '-A')
  git('commit', '-q', '-m', 'feat: kernel change + manifest regen')
  const job = { stream: 'feat', mode: 'implement', branch: 'agents/feat', localWorktree: repo }
  return { repo, env, git, write, job }
}
type Repo = ReturnType<typeof setup>

/** The scripted reviewer: optional edits (e.g. revert the manifest hunk), a rejecting FP pin, R3-05 trailers. */
function reviewerCommits(s: Repo, edits: Record<string, string> = {}) {
  for (const [file, body] of Object.entries(edits)) s.write(file, body)
  s.write(
    `tests/parity/corpus/${CASE_ID}.json`,
    JSON.stringify({ id: CASE_ID, side: 'fp', expected: { confirmed: false } }),
  )
  s.git('add', '-A')
  const trailers = `Reviewed-by: claude-opus-5-5 ${CASE_ID}\nAuthor-model: claude-opus-5-5`
  s.git('commit', '-q', '-m', `review: pin ${CASE_ID}\n\n${trailers}`)
}

/** A train-parity checker that certifies only IMPL (every other lane path stays unreviewed). */
function implOnlyChecker(t: TestContext) {
  const script = join(tmp(t, 'kovo-netzero-checker-'), 'check-kernel-review.mjs')
  const verdict = {
    ok: true,
    kernelFilesTouched: [IMPL],
    formatEquivalentFiles: [],
    violations: [],
  }
  writeFileSync(
    script,
    `import { fileURLToPath } from 'node:url'
export function loadConfirmationKernelManifest() { return { files: [] } }
export function checkKernelReviewRepo() { return ${JSON.stringify(verdict)} }
if (process.argv[1] === fileURLToPath(import.meta.url)) {
  process.stdout.write(JSON.stringify(checkKernelReviewRepo()))
}
`,
  )
  return script
}

/** Runs the real chain: real git, real gates, real train-parity child (optionally on `checker`). */
function runChain(s: Repo, reviewer: (n: number) => void, checker?: string) {
  const order: string[] = []
  const lines: string[] = []
  const spawn = (cmd: string, args: string[], opts: SpawnSyncOptions): Res => {
    const line = [cmd, ...args].join(' ')
    const real = (c: string, a: string[]) =>
      spawnSync(c, a, { ...opts, env: s.env, encoding: 'utf8' })
    if (cmd === 'git') return real(cmd, args)
    if (line.includes('kernel-format-equivalence.ts')) return { status: 1, stdout: '', stderr: '' }
    if (line.includes('scripts/dispatch-worker.mjs')) {
      order.push('reviewer')
      reviewer(order.filter(o => o === 'reviewer').length)
      return { status: 0, stdout: '[dispatch-worker] DONE status=clean exit=0\n', stderr: '' }
    }
    if (args[0] === 'scripts/check-kernel-review.ts') {
      order.push('gate')
      return real(cmd, [CHECKER, ...args.slice(1), '--root', s.repo])
    }
    if (args.includes('train-parity')) {
      order.push('parity')
      return real(cmd, checker ? [...args, '--script', checker] : args)
    }
    return { status: 0, stdout: '', stderr: '' }
  }
  const r = krv.runKernelReviewChain(s.job, {
    repoRoot: s.repo,
    env: s.env,
    say: (l: string) => lines.push(l),
    spawnSync: spawn,
    exists: () => true,
  })
  return { r, order, log: lines.join('\n') }
}

describe('kernel review train parity uses the NET diff against merge-base', () => {
  test('(a) manifest modified then reverted by the review round (net diff 0): no coverage gap', t => {
    const s = setup(t)
    const res = runChain(s, n => n === 1 && reviewerCommits(s, { [MANIFEST]: BASE_MANIFEST }))
    assert.equal(s.git('diff', '--name-only', 'main...HEAD', '--', MANIFEST), '')
    assert.equal(res.r.ok, true, res.log)
    assert.deepEqual(res.order, ['reviewer', 'gate', 'gate', 'parity'])
    assert.match(res.log, new RegExp(`KERNEL_REVIEW_NET_ZERO job=feat dropped=${MANIFEST}`))
    assert.doesNotMatch(res.log, /KERNEL_REVIEW_COVERAGE_GAP/)
    assert.match(res.log, /KERNEL_REVIEW_PASS job=feat/)
  })

  test('(b) unreviewed non-zero net manifest diff still fails closed with KERNEL_REVIEW_COVERAGE_GAP', t => {
    const s = setup(t)
    const res = runChain(s, n => n === 1 && reviewerCommits(s), implOnlyChecker(t))
    const log = res.log
    assert.equal(res.r.ok, false, log)
    assert.equal(res.r.detail, krv.KERNEL_REVIEW_FAILED)
    assert.match(log, new RegExp(`KERNEL_REVIEW_COVERAGE_GAP job=feat missing=${MANIFEST}\\n`))
    assert.match(
      log,
      new RegExp(
        `KERNEL_REVIEW_FAILED job=feat KERNEL_REVIEW_COVERAGE_GAP missing=${MANIFEST} after`,
      ),
    )
    assert.doesNotMatch(log, /KERNEL_REVIEW_NET_ZERO|KERNEL_REVIEW_PASS/)
    const full = ['reviewer', 'gate', 'gate', 'parity']
    assert.deepEqual(res.order, [...full, ...full])
  })

  test('(c) a lane path a review round adds (non-zero net) is required even when the manifest nets to 0', t => {
    const s = setup(t)
    const seam = 'export interface OraclePort {\n  id: string\n  label: string\n}\n'
    const res = runChain(
      s,
      n => n === 1 && reviewerCommits(s, { [MANIFEST]: BASE_MANIFEST, [SEAM]: seam }),
      implOnlyChecker(t),
    )
    assert.equal(res.r.ok, false, res.log)
    assert.match(res.log, new RegExp(`KERNEL_REVIEW_NET_ZERO job=feat dropped=${MANIFEST}`))
    assert.match(res.log, new RegExp(`KERNEL_REVIEW_COVERAGE_GAP job=feat missing=${SEAM}\\n`))
    assert.match(res.log, new RegExp(`KERNEL_REVIEW_COVERAGE_GAP missing=${SEAM} after`))
    assert.doesNotMatch(res.log, /KERNEL_REVIEW_PASS/)
  })
})
