/**
 * `kovo-dispatch --kernel-review` own-range pending gate (ENCODE-SPRINT-PRACTICES d): the dispatch chain runs
 * `check-kernel-review.ts --fail-on-pending --base <base> --range-only`, which counts ONLY post-review obligations
 * opened in `<base>..HEAD` (and closes them only from in-range commits). Unrelated open reviews already on base stay
 * the job of the GLOBAL `--fail-on-pending` (flip / release backstop), which this test proves unchanged.
 * Real temp git repos + the real checker subprocess.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CHECKER = join(REPO_ROOT, 'scripts/check-kernel-review.ts')
const krv = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-kernel-review.mjs')).href
)

const IMPL = 'src/server/kernel/oracles/alpha-oracle.ts'
const CASE_ID = 'fp-own-range-pending-case'
const MODEL = krv.KERNEL_REVIEW_MODEL as string

function setup(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-own-range-pending-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    GIT_AUTHOR_NAME: 'own-range-test',
    GIT_AUTHOR_EMAIL: 'own-range@test.local',
    GIT_COMMITTER_NAME: 'own-range-test',
    GIT_COMMITTER_EMAIL: 'own-range@test.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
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
  const commit = (msg: string) => {
    git('add', '-A')
    git('commit', '-q', '--allow-empty', '-m', msg)
  }
  const checker = (...args: string[]) => {
    const r = spawnSync(process.execPath, [CHECKER, ...args, '--root', repo], {
      cwd: repo,
      env,
      encoding: 'utf8',
    })
    return { status: r.status, stdout: r.stdout, stderr: r.stderr }
  }
  git('init', '-q', '-b', 'main')
  write('scripts/kernel-manifest.json', JSON.stringify({ version: 1, files: [IMPL] }))
  write(IMPL, 'export const alpha = (n: number): boolean => n > 0\n')
  commit('base')
  write(IMPL, 'export const alpha = (n: number): boolean => n > 1\n')
  commit('kernel: optimistic\n\nPost-review: pending r305-unrelated')
  git('checkout', '-q', '-b', 'agents/feat')
  /** The branch's R3-05-approved kernel fix: rejecting FP corpus pin + concrete `Reviewed-by:`. */
  const approvedFix = () => {
    write(IMPL, 'export const alpha = (n: number): boolean => n >= 1\n')
    write(
      `tests/parity/corpus/${CASE_ID}.json`,
      JSON.stringify({ id: CASE_ID, side: 'fp', expected: { confirmed: false } }),
    )
    commit(`fix: kernel boundary\n\nFixes: OWN-RANGE\nReviewed-by: ${MODEL} ${CASE_ID}`)
  }
  return { git, write, commit, checker, approvedFix }
}

const RANGE = ['--fail-on-pending', '--base', 'main', '--range-only'] as const

describe('check-kernel-review --fail-on-pending --range-only (own-branch pending gate)', () => {
  test('unrelated open review on main: range-only exits 0, global still exits 1', t => {
    const s = setup(t)
    s.approvedFix()
    const range = s.checker(...RANGE, '--json')
    assert.equal(range.status, 0, range.stderr)
    const scan = JSON.parse(range.stdout) as { window: string; open: unknown[] }
    assert.deepEqual([scan.window, scan.open], ['main..HEAD', []])
    const global = s.checker('--fail-on-pending', '--json')
    assert.equal(global.status, 1)
    const open = (JSON.parse(global.stdout) as { open: Array<{ reviewId: string }> }).open
    assert.deepEqual(
      open.map(o => o.reviewId),
      ['r305-unrelated'],
    )
    // `--base` without `--range-only` keeps the scan GLOBAL (the merge-train manifest-conflict caller).
    assert.equal(s.checker('--fail-on-pending', '--base', 'main').status, 1)
  })

  test('the branch own unclosed pending review fails closed', t => {
    const s = setup(t)
    s.approvedFix()
    s.commit('kernel: branch optimistic\n\nPost-review: pending r305-branch-own')
    const r = s.checker(...RANGE, '--json')
    assert.equal(r.status, 1)
    const open = (JSON.parse(r.stdout) as { open: Array<{ reviewId: string }> }).open
    assert.deepEqual(
      open.map(o => o.reviewId),
      ['r305-branch-own'],
    )
    assert.equal(s.checker(...RANGE).status, 1)
  })

  test('a branch Expedited-kernel-fix obligation fails closed until closed in range', t => {
    const s = setup(t)
    s.commit('kernel: expedited\n\nExpedited-kernel-fix: OWN-RANGE prod outage hotfix')
    const expeditedId = `expedited-${s.git('rev-parse', 'HEAD').slice(0, 12)}`
    const open = s.checker(...RANGE, '--json')
    assert.equal(open.status, 1, open.stdout)
    assert.deepEqual(
      (JSON.parse(open.stdout) as { open: Array<{ reviewId: string }> }).open.map(o => o.reviewId),
      [expeditedId],
    )
    s.write(
      `tests/parity/corpus/${CASE_ID}.json`,
      JSON.stringify({ id: CASE_ID, side: 'fp', expected: { confirmed: false } }),
    )
    s.commit(`test: close\n\nCloses-post-review: ${expeditedId}\nReviewed-by: ${MODEL} ${CASE_ID}`)
    const closed = s.checker(...RANGE)
    assert.equal(closed.status, 0, closed.stderr)
  })

  test('--range-only without --base (or without a pending mode) is a usage error', t => {
    const s = setup(t)
    const noBase = s.checker('--fail-on-pending', '--range-only')
    assert.equal(noBase.status, 2)
    assert.match(noBase.stderr, /--range-only requires/)
    assert.equal(s.checker('--base', 'main', '--range-only').status, 2)
    assert.equal(s.checker('--fail-on-pending', '--base', 'no-such-ref', '--range-only').status, 1)
  })

  test('kovo-dispatch builds the own-range pending gate on the job base', () => {
    const [, pending] = krv.buildKernelCheckCommands('main') as string[][]
    assert.deepEqual(pending!.slice(1), ['scripts/check-kernel-review.ts', ...RANGE])
  })
})
