/**
 * MAIN_RED base re-run: a runner that exits non-zero without a per-file verdict (crashed loader, missing deps)
 * proves nothing about base, so the re-run is `inconclusive` (merge-infra-verdict.mts), never "0 failures":
 * merge-batch reports GATE_UNAVAILABLE, writes no main-red.lock and never blames the branch.
 * Local (rerunTestsOnBase, real temp repo + stub runner) and remote (parseRemoteRerun) paths alike.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseMergeBatchResultV1 } from '../scripts/lib/harness-contracts.mts'
import { rerunTestsOnBase, scopedRerunCases } from '../scripts/lib/merge-batch-main-red.mts'
import { BASE_RERUN_SENTINEL, parseRemoteRerun } from '../scripts/lib/merge-batch-remote-rerun.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const X = 'tests/main-wide.test.ts'
const Y = 'tests/other.test.ts'
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t.local',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

/** Temp repo whose base `scripts/run-fast-tests.sh` is `runner`, with X and Y present on base. */
function repoWithRunner(t: TestContext, runner: string) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-rerun-noverdict-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  for (const [f, body] of Object.entries({
    'scripts/run-fast-tests.sh': `#!/usr/bin/env bash\n${runner}\n`,
    [X]: '// x\n',
    [Y]: '// y\n',
  })) {
    mkdirSync(dirname(join(repo, f)), { recursive: true })
    writeFileSync(join(repo, f), body)
  }
  git('init', '-q', '-b', 'main')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  return { repo, git, base: git('rev-parse', 'HEAD') }
}

test('scopedRerunCases: non-zero exit needs a per-file verdict for every file', () => {
  assert.equal(scopedRerunCases(1, 'Error: Cannot find module tsx\n', [X]), null)
  assert.equal(scopedRerunCases(1, `TEST_FAIL ${X}: 1 of 1 test(s) failed: a\n`, [X, Y]), null)
  assert.deepEqual(
    scopedRerunCases(1, `TEST_FAIL ${X}: 1 of 1 test(s) failed: a\nPASS ${Y}: 2 test(s)\n`, [X, Y]),
    {
      [X]: ['a'],
    },
  )
  assert.deepEqual(scopedRerunCases(0, '', [X]), {}, 'a clean exit is a conclusive pass')
})

test('rerunTestsOnBase: runner crash with no per-file verdict is inconclusive, never 0 failures', async t => {
  const { repo, base } = repoWithRunner(t, 'echo "loader crashed" >&2; exit 1')
  const r = await rerunTestsOnBase({
    repo,
    baseSha: base,
    files: [X],
    scope: { kind: 'any' as const },
    ranOn: () => {},
  })
  assert.equal(r.kind, 'inconclusive')
  assert.ok(r.kind === 'inconclusive' && r.fault === 'no_verdict', JSON.stringify(r))
})

test('rerunTestsOnBase clean twin: a named TEST_FAIL verdict is conclusive', async t => {
  const { repo, base } = repoWithRunner(
    t,
    `echo "TEST_FAIL ${X}: 1 of 1 test(s) failed: a"; exit 1`,
  )
  const r = await rerunTestsOnBase({
    repo,
    baseSha: base,
    files: [X],
    scope: { kind: 'any' as const },
    ranOn: () => {},
  })
  assert.deepEqual(r, { kind: 'conclusive', value: { [X]: ['a'] } })
})

test('parseRemoteRerun: rc!=0 with no per-file verdict is inconclusive; a named verdict is conclusive', () => {
  const bare = parseRemoteRerun(`node: bad option\n${BASE_RERUN_SENTINEL}1\n`, [X], 'w1')
  assert.ok(bare.kind === 'inconclusive' && bare.fault === 'no_verdict', JSON.stringify(bare))
  const named = parseRemoteRerun(`PASS ${X}: 1 test(s)\n${BASE_RERUN_SENTINEL}1\n`, [X], 'w1')
  assert.deepEqual(named, { kind: 'conclusive', value: {} })
  const killed = parseRemoteRerun(`${BASE_RERUN_SENTINEL}137\n`, [X], 'w1')
  assert.ok(killed.kind === 'inconclusive' && killed.fault === 'crash', JSON.stringify(killed))
})

/** Real merge-batch CLI: the gate fails X on the tip, the base runner is `runner`. */
function cliRun(t: TestContext, runner: string) {
  const env = repoWithRunner(t, runner)
  const state = mkdtempSync(join(tmpdir(), 'kovo-rerun-noverdict-state-'))
  t.after(() => rmSync(state, { recursive: true, force: true }))
  env.git('checkout', '-q', '-b', 'b1')
  writeFileSync(join(env.repo, 'b1.txt'), 'b1')
  env.git('add', '-A')
  env.git('commit', '-q', '-m', 'b1')
  env.git('checkout', '-q', 'main')
  const r = spawnSync(
    process.execPath,
    [join(ROOT, 'scripts', 'merge-batch.mjs'), 'b1', '--remote-gate', 'off', '--json'],
    {
      cwd: env.repo,
      encoding: 'utf8',
      timeout: 20_000,
      env: {
        ...GIT_ENV,
        KOVO_TMPDIR: state,
        KOVO_GATE_STATE_DIR: state,
        KOVO_GATE_CACHE_BYPASS: '1',
        KOVO_MERGE_BATCH_GATE_CMD: `echo "  FAIL ${X} (1 unlisted / 1 cases, 5ms) — boom"; exit 1`,
        KOVO_NO_OPUS_REVIEW: '1',
        KOVO_MERGE_LOCK_WAIT_SEC: '0',
      },
    },
  )
  const parsed = parseMergeBatchResultV1(r.stdout)
  assert.ok(parsed.ok, parsed.ok ? '' : `${parsed.reason}\n${r.stderr}`)
  const status = parsed.value.results.map(row => [row.branch, row.status])
  return { status, stderr: r.stderr, locked: existsSync(join(state, 'main-red.lock')) }
}

test('CLI: base runner exits 1 with no verdict -> GATE_UNAVAILABLE, no lock, no blame', t => {
  const r = cliRun(t, 'echo "loader crashed" >&2; exit 1')
  assert.deepEqual(r.status, [['b1', 'GATE_UNAVAILABLE']])
  assert.match(
    r.stderr,
    /base re-run on \w{8} inconclusive \(no_verdict: base re-run: exited 1 without a verdict/,
  )
  assert.equal(r.locked, false)
})

test('CLI clean twin: base runner conclusively passes X -> the branch keeps GATE_FAILED blame', t => {
  const r = cliRun(t, `echo "PASS ${X}: 1 test(s)"; exit 0`)
  assert.deepEqual(r.status, [['b1', 'GATE_FAILED']])
  assert.equal(r.locked, false)
})
