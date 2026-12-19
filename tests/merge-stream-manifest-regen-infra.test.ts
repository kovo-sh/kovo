/**
 * QA aa7824a8a: a generated-JSON conflict resolution that named no verdict (an `infra_fault`: unplaced offload, spawn
 * error, timeout, INFRA_FAULT_EXIT) is never a branch conflict. The resolver CLI exits INFRA_FAULT_EXIT for it (1 only
 * for a `violation`), and merge-stream.sh reports GATE_UNAVAILABLE exit 75 (retried) instead of CONFLICT; in a train it
 * aborts as GATE_UNAVAILABLE instead of ejecting the branch. Real processes on a temp repo whose only conflict is the
 * fast-test timing seed; the row's check command is a stub exiting 75 (infra) or 1 (violation).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { TIMINGS_SEED_REL } from '../scripts/lib/fast-test-timings-refresh.mts'
import { INFRA_FAULT_EXIT } from '../scripts/lib/merge-infra-verdict.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const MERGE_STREAM_SH = join(REPO_ROOT, 'scripts/merge-stream.sh')
const RESOLVER = join(REPO_ROOT, 'scripts/lib/merge-train-manifest-conflict.mts')
const seed = (files: Record<string, number>) =>
  `${JSON.stringify({ version: 1, files }, null, 1)}\n`

function setup(t: TestContext, checkExit: number) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-ms-regen-infra-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  mkdirSync(join(dir, 'tmp'))
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t.local',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_GATE_STATE_DIR: join(dir, 'state'),
    KOVO_TMPDIR: join(dir, 'tmp'),
    KOVO_MANIFEST_TIMINGS_CHECK_CMD: JSON.stringify(['bash', '-c', `exit ${checkExit}`]),
    KOVO_MANIFEST_REVIEW_CMD: JSON.stringify(['true']),
  }
  for (const k of [
    'KOVO_STATE_DIR',
    'KOVO_MERGE_LOG_DIR',
    'KOVO_GATE_FULL',
    'KOVO_MAIN_GUARD_OVERRIDE',
    'TMPDIR',
  ])
    delete env[k]
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const write = (files: Record<string, number>) => {
    mkdirSync(dirname(join(repo, TIMINGS_SEED_REL)), { recursive: true })
    writeFileSync(join(repo, TIMINGS_SEED_REL), seed(files))
    git('add', '-A')
  }
  mkdirSync(repo)
  git('init', '-q', '-b', 'main')
  git('config', 'core.hooksPath', '/dev/null')
  mkdirSync(join(repo, 'tests'))
  writeFileSync(join(repo, 'tests/a.test.ts'), 'a\n')
  write({ 'tests/a.test.ts': 100 })
  git('commit', '-q', '-m', 'base')
  git('checkout', '-q', '-b', 'feat/x')
  write({ 'tests/a.test.ts': 500 })
  git('commit', '-q', '-m', 'branch weight')
  git('checkout', '-q', 'main')
  write({ 'tests/a.test.ts': 300 })
  git('commit', '-q', '-m', 'main weight')
  return { dir, repo, env, git }
}

function mergeStream(f: ReturnType<typeof setup>, args: readonly string[]) {
  return spawnSync(
    'bash',
    [
      MERGE_STREAM_SH,
      ...args,
      '--base',
      'main',
      '--gate-cmd',
      'true',
      '--remote-gate',
      'local',
      '--skip-ci-check',
      '--no-warm-slot',
      '--skip-kernel-review',
    ],
    { cwd: f.repo, env: f.env, encoding: 'utf8', timeout: 60_000 },
  )
}

/** The final `merge-stream: <STATUS>` line (stdout on success, stderr on failure). */
const statusLine = (r: { readonly stdout: string; readonly stderr: string }) =>
  `${r.stdout}\n${r.stderr}`
    .split('\n')
    .filter(l => l.startsWith('merge-stream: '))
    .at(-1) ?? ''

describe('generated-JSON regen: an infra fault is no conflict verdict', () => {
  test('resolver CLI: infra_fault exits INFRA_FAULT_EXIT, a violation exits 1', t => {
    for (const [checkExit, want] of [
      [75, INFRA_FAULT_EXIT],
      [1, 1],
    ] as const) {
      const f = setup(t, checkExit)
      const wt = join(f.dir, 'wt')
      f.git('worktree', 'add', '-q', '--detach', wt, 'main')
      const m = spawnSync('git', ['merge', '--no-edit', '-q', 'feat/x'], { cwd: wt, env: f.env })
      assert.notEqual(m.status, 0, 'fixture merge must conflict')
      const base = f.git('rev-parse', 'main')
      const r = spawnSync(
        process.execPath,
        [RESOLVER, '--worktree', wt, '--base', base, '--branch', 'feat/x', '--deps-source', f.repo],
        { cwd: wt, encoding: 'utf8', env: f.env },
      )
      assert.equal(r.status, want, `check exit ${checkExit}: ${r.stderr}`)
    }
  })

  test('merge-stream: regen infra fault -> GATE_UNAVAILABLE exit 75, never CONFLICT', t => {
    const f = setup(t, 75)
    const before = f.git('rev-parse', 'main')
    const r = mergeStream(f, ['feat/x'])
    assert.equal(r.status, 75, `${r.stdout}\n${r.stderr}`)
    assert.match(
      statusLine(r),
      /^merge-stream: GATE_UNAVAILABLE — generated-JSON conflict regen .*named no verdict/,
    )
    assert.doesNotMatch(r.stdout + r.stderr, /CONFLICT —/)
    assert.equal(f.git('rev-parse', 'main'), before)
  })

  test('merge-stream: regen violation is still CONFLICT', t => {
    const f = setup(t, 1)
    const r = mergeStream(f, ['feat/x'])
    assert.equal(r.status, 1, `${r.stdout}\n${r.stderr}`)
    assert.match(statusLine(r), /^merge-stream: CONFLICT — /)
  })

  test('train: regen infra fault aborts GATE_UNAVAILABLE (exit 75), never ejects the branch', t => {
    const f = setup(t, 75)
    const r = mergeStream(f, ['--train', 'feat/x'])
    assert.equal(r.status, 75, `${r.stdout}\n${r.stderr}`)
    assert.doesNotMatch(r.stdout, /TRAIN_CONFLICT=feat\/x/)
    assert.doesNotMatch(r.stderr, /TRAIN_EJECT_CONFLICT/)
  })
})
