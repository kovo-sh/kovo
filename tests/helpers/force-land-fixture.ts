/**
 * Hermetic force-land fixture: a temp repo with a bare `origin`, a queue dir naming this host the train host, a gate
 * state dir holding a red gate log for `X` and an open FLAKY ledger record of `X`. `head(name, files)` commits a
 * branch off main with a passing pre-enqueue receipt; `cli(...)` spawns the real `merge-train-queue.mjs force-land`,
 * with KOVO_NO_OPUS_REVIEW=1: a landing's review is ledgered as skipped, never started.
 */
import './private-sources.ts'
import type { TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { hostname, tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { appendFlakyRows } from '../../scripts/lib/flaky-test-ledger.mts'
import { recordPreEnqueueVerdict } from '../../scripts/lib/pre-enqueue-deferral.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..')
export const QUEUE_CLI = join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')
export const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t.local',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
export const X = 'tests/sometimes-red.test.ts'
const PASSED = {
  ok: true as const,
  tsc: 'ok',
  elapsedMs: 1,
  selected: 1,
  deferredBuild: 0,
  selection: 's',
}
const CASE = 'settles the async queue'

export function forceLandFixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-force-land-fx-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const origin = join(root, 'origin.git')
  const queueDir = join(root, 'queue')
  const stateDir = join(root, 'gate')
  for (const d of [repo, queueDir, stateDir]) mkdirSync(d, { recursive: true })
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Record<string, string>, msg: string) => {
    for (const [f, c] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, f)), { recursive: true })
      writeFileSync(join(repo, f), c)
    }
    git(repo, 'add', '-A')
    git(repo, 'commit', '-q', '-m', msg)
  }
  git(root, 'init', '-q', '--bare', '-b', 'main', origin)
  git(repo, 'init', '-q', '-b', 'main')
  commit(
    {
      'README.md': 'base\n',
      'scripts/kernel-manifest.json': `${JSON.stringify({ version: 1, files: ['src/server/kernel/k.ts'] })}\n`,
      'scripts/tool.mts': 'export const a = 1\n',
      'tests/tool.test.ts': "import { a } from '../scripts/tool.mts'\nconsole.log(a)\n",
      [X]: 'export {}\n',
    },
    'base',
  )
  git(repo, 'remote', 'add', 'origin', origin)
  git(repo, 'push', '-q', 'origin', 'main')
  writeFileSync(
    join(queueDir, 'merge-train-host.json'),
    `${JSON.stringify({ host: hostname(), ssh: 'localhost', repo })}\n`,
  )
  const redLog = join(stateDir, 'gate.log')
  writeFileSync(
    redLog,
    `  FAIL ${X} (1 unlisted / 3 cases, 12ms) — boom\n    - [unlisted] ${CASE} (${X}:9:3)\n      expected 1\n`,
  )
  appendFlakyRows(stateDir, [
    {
      kind: 'flaky_test',
      origin: 'gate_rerun',
      id: 'flaky-prior',
      test: X,
      cases: [CASE],
      baseSha: 'c'.repeat(40),
      fails: 1,
      runs: 3,
      cause: 'unknown',
      log: '',
      quarantine: 'not-landed',
      ts: new Date().toISOString(),
    },
  ])
  /** A passed pre-enqueue verdict for `sha`. */
  const receipt = (branch: string, sha: string) =>
    recordPreEnqueueVerdict(queueDir, {
      branch,
      sha,
      result: PASSED,
      askedAt: new Date().toISOString(),
    })
  /** Branch `name` off main changing `files`, with a passed pre-enqueue verdict for its head. */
  const head = (name: string, files: Record<string, string>): string => {
    git(repo, 'checkout', '-q', '-b', name, 'main')
    commit(files, `work on ${name}`)
    git(repo, 'checkout', '-q', 'main')
    const sha = git(repo, 'rev-parse', name)
    receipt(name, sha)
    return sha
  }
  const env = {
    ...GIT_ENV,
    ...{ KOVO_STATE_DIR: queueDir, KOVO_GATE_STATE_DIR: stateDir, KOVO_NO_OPUS_REVIEW: '1' },
  }
  const cli = (branch: string) =>
    spawnSync(
      process.execPath,
      [
        QUEUE_CLI,
        'force-land',
        '--repo',
        repo,
        '--branch',
        branch,
        '--by',
        'oncall',
        '--reason',
        'r',
      ],
      { cwd: repo, encoding: 'utf8', env, timeout: 30_000 },
    )
  const queueFile = join(queueDir, 'merge-train-queue.json')
  return { repo, origin, queueDir, stateDir, queueFile, redLog, env, git, head, receipt, cli }
}
