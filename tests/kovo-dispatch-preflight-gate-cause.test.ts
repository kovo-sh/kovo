/**
 * PREFLIGHT_GATE_CAUSE: a failing preflight gate always names its cause on the dispatch log right after the
 * `PREFLIGHT_REVIEW ... gate=FAIL` line (first failed phase, first failing test file / static check, persisted gate
 * log path), or the last 20 lines of gate output when nothing parses. Real processes: the fixture gate runs through
 * KOVO_PREFLIGHT_GATE_CMD (bash) and the seam review through the real opus-diff-review CLI with a stub reviewer.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = (rel: string) => import(pathToFileURL(join(REPO_ROOT, rel)).href)
const pr = await load('scripts/lib/kovo-dispatch-preflight-review.mjs')
const cause = await load('scripts/lib/preflight-gate-cause.mts')

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'pgc-test',
  GIT_AUTHOR_EMAIL: 'pgc@test.local',
  GIT_COMMITTER_NAME: 'pgc-test',
  GIT_COMMITTER_EMAIL: 'pgc@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

const PHASE = 'fast behavioral suites (preflight affected)'
const GATE_FIXTURE = [
  '== static checks',
  'FAILED: function growth (check-function-growth.ts) (exit 1)',
  '== fast behavioral suites',
  '  FAIL tests/zeta-widget.test.ts (1 unlisted / 3 cases, 120ms) — AssertionError: expected 2',
  '  FAIL tests/alpha-widget.test.ts (1 unlisted / 2 cases, 80ms) — AssertionError: expected 1',
  '== phase summary',
  '  PASS        1.0s  static: oxfmt changed-files format gate',
  '  ABORTED     0.5s  typecheck',
  `  FAIL        2.0s  ${PHASE}`,
  `worker-gate: FAILED_PHASES=typecheck; ${PHASE}`,
  `-- FAIL ${PHASE} (last 12 log lines)`,
  '   | FAIL tests/zeta-widget.test.ts (1 unlisted / 3 cases, 120ms)',
  'worker-gate: FAIL (3s)',
].join('\n')

function tmp(t: TestContext, prefix: string) {
  const d = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

/** main + agents/<stream> in its own worktree, one commit ahead; the gate prints `gateOut` and exits 1. */
function setup(t: TestContext, gateOut: string) {
  const repo = tmp(t, 'kovo-pgc-repo-')
  const state = tmp(t, 'kovo-pgc-state-')
  const wt = join(tmp(t, 'kovo-pgc-wt-'), 'feat')
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  }
  const commit = (cwd: string, file: string, body: string) => {
    mkdirSync(dirname(join(cwd, file)), { recursive: true })
    writeFileSync(join(cwd, file), body)
    git(cwd, 'add', '-A')
    git(cwd, 'commit', '-q', '-m', `touch ${file}`)
  }
  git(repo, 'init', '-q', '-b', 'main')
  commit(repo, 'README.md', 'base\n')
  git(repo, 'worktree', 'add', '-q', '-b', 'agents/feat', wt, 'main')
  commit(wt, 'scripts/feature.mjs', 'export const x = 1\n')
  const fixture = join(state, 'gate-output.txt')
  writeFileSync(fixture, gateOut)
  const reviewer = join(state, 'reviewer.sh')
  writeFileSync(
    reviewer,
    `#!/usr/bin/env bash\ncat >/dev/null\necho '{"verdict":"PASS","findings":[]}'\n`,
  )
  chmodSync(reviewer, 0o755)
  const kovoTmp = join(state, 'kovo-tmp')
  const env = {
    ...GIT_ENV,
    KOVO_POOL_OFF: '1',
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_TMPDIR: kovoTmp,
    KOVO_OPUS_REVIEW_CMD: reviewer,
    KOVO_REVIEW_QUEUE_FILE: join(state, 'review-queue.json'),
    KOVO_PREFLIGHT_GATE_CMD: `cat '${fixture}'; exit 1`,
  }
  const job = { stream: 'feat', mode: 'implement', branch: 'agents/feat', localWorktree: wt }
  const lines: string[] = []
  // Only the repair session is stubbed (fails): the gate + review are the real default runners.
  const runRepair = () => ({ ok: false, exit: 1, infra: null })
  const out = pr.runPreflightReviewChain(job, {
    repoRoot: repo,
    env,
    say: (l: string) => lines.push(l),
    runRepair,
  })
  return { out, lines, logPath: join(kovoTmp, 'preflight-gate', 'feat.log') }
}

describe('PREFLIGHT_GATE_CAUSE on the dispatch log', () => {
  test('a failing gate names its first FAIL phase, first failing test file, static check and log path', t => {
    const { out, lines, logPath } = setup(t, GATE_FIXTURE)
    assert.equal(out.ok, false)
    const at = lines.findIndex(l =>
      /PREFLIGHT_REVIEW job=feat .* gate=FAIL review=PASS findings=0/.test(l),
    )
    assert.ok(at >= 0, lines.join('\n'))
    const line = lines[at + 1]
    assert.match(line, /^\[kovo-dispatch\] PREFLIGHT_GATE_CAUSE job=feat /)
    // The real FAIL phase beats fail-fast ABORTED collateral; the first test is in output order, not sorted.
    assert.ok(line.includes(`phase=${JSON.stringify(PHASE)}`), line)
    assert.ok(line.includes('test=tests/zeta-widget.test.ts'), line)
    assert.ok(line.includes('check="function growth (check-function-growth.ts) (exit 1)"'), line)
    assert.ok(line.endsWith(` log=${logPath}`), line)
    assert.equal(readFileSync(logPath, 'utf8'), GATE_FIXTURE)
  })

  test('unparseable gate output prints its last 20 lines instead of nothing', t => {
    const noise = Array.from({ length: 30 }, (_, i) => `opaque gate line ${i + 1}`).join('\n')
    const { out, lines, logPath } = setup(t, noise)
    assert.equal(out.ok, false)
    const at = lines.findIndex(l => l.includes('PREFLIGHT_GATE_CAUSE job=feat'))
    assert.ok(at > 0 && /gate=FAIL/.test(lines[at - 1]), lines.join('\n'))
    assert.equal(
      lines[at],
      `[kovo-dispatch] PREFLIGHT_GATE_CAUSE job=feat unparsed log=${logPath} last 20 lines:`,
    )
    const tail = lines.slice(at + 1, at + 21)
    assert.deepEqual(
      tail,
      Array.from({ length: 20 }, (_, i) => `[kovo-dispatch]   | opaque gate line ${i + 11}`),
    )
    assert.ok(!lines.some(l => l.includes('opaque gate line 10')), 'only the last 20 lines')
  })

  test('empty gate output still prints a cause line', () => {
    const env = { KOVO_TMPDIR: join(tmpdir(), 'kovo-pgc-unused-never-written-\0') }
    const lines = cause.preflightGateCauseLines({ stream: 'feat', output: '', env })
    assert.match(lines[0], /PREFLIGHT_GATE_CAUSE job=feat unparsed log=unwritten\(/)
    assert.equal(lines[1], '[kovo-dispatch]   | (no gate output captured)')
  })
})
