/**
 * Governance gates fail closed when a verdict-bearing git read fails (`scripts/lib/gate-git.mts`).
 *
 * A commit whose diff exceeds `GATE_GIT_MAX_BUFFER_BYTES` (e.g. a re-recorded cassette landing beside a
 * kernel verdict edit) used to be scanned as an EMPTY diff, so an un-trailered verdict flip or tunable
 * edit passed. Real-process twins: the oversized repo must exit `GATE_GIT_READ_FAILED_EXIT` with a
 * `git read failed:` message; the clean twin (same edit, no oversized file) keeps today's exit-1 verdict.
 * The oversized file sits on a path the gate inspects (pathspec diffing skips uninspected paths, so an
 * oversized file elsewhere no longer overflows: `tests/gate-pathspec-diff.test.ts`).
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { GATE_GIT_MAX_BUFFER_BYTES, GATE_GIT_READ_FAILED_EXIT } from '../scripts/lib/gate-git.mts'

const ROOT = resolve(import.meta.dirname, '..')
const VERDICT_FLIP = join(ROOT, 'scripts/check-verdict-flip.ts')
const CONTRACT_CHANGE = join(ROOT, 'scripts/check-contract-change.ts')
const KERNEL_TEST = 'tests/receipt-oracle.test.ts'
const TUNABLE = 'src/server/widget-budgets.ts'

function makeRepo(t: { after: (fn: () => void) => void }): {
  repo: string
  write: (rel: string, content: string) => void
  commit: (message: string) => string
} {
  const repo = mkdtempSync(join(tmpdir(), 'gate-git-read-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const git = (...args: string[]) =>
    execFileSync('git', args, {
      cwd: repo,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim()
  const write = (rel: string, content: string) => {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), content)
  }
  git('init', '-q', '-b', 'main')
  git('config', 'user.email', 'gate-git-read@example.invalid')
  git('config', 'user.name', 'Gate Git Read Tester')
  git('config', 'commit.gpgsign', 'false')
  write(
    'scripts/kernel-manifest.json',
    `${JSON.stringify({ version: 1, files: ['src/server/kernel/oracle-core.ts'] })}\n`,
  )
  write(KERNEL_TEST, "import assert from 'node:assert/strict'\nassert.equal(res.confirmed, true)\n")
  write(TUNABLE, 'export const MAX_WIDGET_ROWS = 5\n')
  const commit = (message: string) => {
    git('add', '-A')
    git('commit', '-q', '-m', message)
    return git('rev-parse', 'HEAD')
  }
  commit('init')
  git('checkout', '-q', '-b', 'feature')
  return { repo, write, commit }
}

/** Text (so `git show` renders it as a diff) just past the gate's stdout ceiling. */
function oversizedText(): string {
  const line = `${'cassette-frame '.repeat(15)}\n`
  return line.repeat(Math.ceil((GATE_GIT_MAX_BUFFER_BYTES + 1024) / line.length))
}

function runGate(script: string, repo: string, base: string) {
  return spawnSync(process.execPath, [script, '--root', repo, '--base', base], { encoding: 'utf8' })
}

for (const oversized of [false, true]) {
  const label = oversized ? 'oversized diff fails closed' : 'clean twin keeps the exit-1 verdict'

  test(`check-verdict-flip: un-trailered kernel verdict flip — ${label}`, t => {
    const { repo, write, commit } = makeRepo(t)
    write(
      KERNEL_TEST,
      "import assert from 'node:assert/strict'\nassert.equal(res.confirmed, false)\n",
    )
    if (oversized) write('tests/cassette-replay.test.ts', oversizedText())
    commit('test: re-record cassette')
    const res = runGate(VERDICT_FLIP, repo, 'main')
    if (oversized) {
      assert.equal(res.status, GATE_GIT_READ_FAILED_EXIT, res.stderr)
      assert.match(
        res.stderr,
        /check-verdict-flip: FAIL git read failed: git .*show .*GATE_GIT_MAX_BUFFER_BYTES/,
      )
    } else {
      assert.equal(res.status, 1, res.stdout + res.stderr)
      assert.match(res.stderr, /Verdict-flip/)
      assert.doesNotMatch(res.stderr, /git read failed/)
    }
  })

  test(`check-contract-change: un-trailered tunable edit — ${label}`, t => {
    const { repo, write, commit } = makeRepo(t)
    write(TUNABLE, 'export const MAX_WIDGET_ROWS = 50\n')
    if (oversized) write('src/server/cassette-table.ts', oversizedText())
    commit('feat: widen widget rows')
    const res = runGate(CONTRACT_CHANGE, repo, 'main')
    if (oversized) {
      assert.equal(res.status, GATE_GIT_READ_FAILED_EXIT, res.stderr)
      assert.match(
        res.stderr,
        /contract-change: FAIL git read failed: git .*diff .*GATE_GIT_MAX_BUFFER_BYTES/,
      )
    } else {
      assert.equal(res.status, 1, res.stdout + res.stderr)
      assert.match(res.stderr, /MAX_WIDGET_ROWS/)
      assert.doesNotMatch(res.stderr, /git read failed/)
    }
  })
}

test('check-verdict-flip: an unresolvable range read fails closed instead of scanning zero commits', t => {
  const { repo, write, commit } = makeRepo(t)
  write(
    KERNEL_TEST,
    "import assert from 'node:assert/strict'\nassert.equal(res.confirmed, false)\n",
  )
  commit('test: flip')
  // Corrupt the object store under HEAD's commit so `rev-list` itself errors.
  const head = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: repo, encoding: 'utf8' }).trim()
  rmSync(join(repo, '.git/objects', head.slice(0, 2), head.slice(2)))
  const res = runGate(VERDICT_FLIP, repo, 'main')
  assert.equal(res.status, GATE_GIT_READ_FAILED_EXIT, res.stdout + res.stderr)
  assert.match(res.stderr, /git read failed: git rev-list/)
})
