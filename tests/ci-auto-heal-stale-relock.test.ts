// ci-auto-heal must never (re-)write main-red.lock for a failed run on an ancestor of the origin tip
// whose newer CI run is not yet listed, yet must still lock when the origin tip itself concluded red or
// when the newer run is merely queued/in_progress (the merge train keeps one pending almost always). Real process: spawns scripts/ci-auto-heal.mjs against a real local
// git origin and a PATH-free `gh` shim (KOVO_GH_BIN).
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'ci-auto-heal.mjs')

const JOBS = {
  jobs: [
    {
      name: 'fast-tests (1)',
      conclusion: 'failure',
      steps: [{ name: 'Run fast hermetic unit suites', conclusion: 'failure' }],
    },
  ],
}
const LOG =
  'fast-tests (1)\tRun fast hermetic unit suites\t2026-12-10T22:30:00.000Z   ' +
  'FAIL tests/widget.test.ts (1 unlisted / 4 cases, 120ms) — exit 1\n' +
  'fast-tests (1)\tRun fast hermetic unit suites\t2026-12-10T22:30:00.000Z       ' +
  'AssertionError: expected 1 to equal 2'

function setup(t: { after: (fn: () => void) => void }) {
  const dir = mkdtempSync(join(tmpdir(), 'ci-heal-relock-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const root = join(dir, 'repo')
  const origin = join(dir, 'origin.git')
  const git = (cwd: string, ...args: string[]) =>
    execFileSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', ...args], {
      cwd,
      encoding: 'utf8',
      input: '',
    }).trim()
  execFileSync('git', ['init', '-q', '--bare', '-b', 'main', origin])
  execFileSync('git', ['init', '-q', '-b', 'main', root])
  git(root, 'commit', '-q', '--allow-empty', '-m', 'broken')
  const ancestorSha = git(root, 'rev-parse', 'HEAD')
  git(root, 'commit', '-q', '--allow-empty', '-m', 'ci fix')
  const fixSha = git(root, 'rev-parse', 'HEAD')
  git(root, 'remote', 'add', 'origin', origin)
  const stateDir = join(dir, 'state')
  const gh = join(dir, 'fake-gh')
  const listFile = join(dir, 'runs.json')
  writeFileSync(
    gh,
    [
      `#!${process.execPath}`,
      "const fs = require('node:fs')",
      'const a = process.argv.slice(2)',
      `if (a[1] === 'list') process.stdout.write(fs.readFileSync(${JSON.stringify(listFile)}, 'utf8'))`,
      `else if (a.includes('--log-failed')) process.stdout.write(${JSON.stringify(LOG)})`,
      `else if (a.includes('jobs')) process.stdout.write(${JSON.stringify(JSON.stringify(JOBS))})`,
      'else process.exit(1)',
    ].join('\n'),
    { mode: 0o755 },
  )
  const lockFile = join(stateDir, 'main-red.lock')
  const runCheck = (originTip: string, runs: unknown[]) => {
    git(root, 'push', '-q', '--force', 'origin', `${originTip}:refs/heads/main`)
    writeFileSync(listFile, JSON.stringify(runs))
    const env = {
      ...process.env,
      KOVO_GH_BIN: gh,
      KOVO_CI_HEAL_STATE_DIR: stateDir,
      KOVO_GATE_STATE_DIR: stateDir,
      KOVO_CI_HEAL_PROMPT_DIR: join(dir, 'prompts'),
    }
    const res = spawnSync(process.execPath, [SCRIPT, '--root', root, '--check', '--json'], {
      env,
      encoding: 'utf8',
      timeout: 4_000,
    })
    assert.equal(res.error, undefined)
    return { status: res.status, json: JSON.parse(res.stdout.trim().split('\n').at(-1) ?? '{}') }
  }
  return { ancestorSha, fixSha, lockFile, runCheck }
}

const failed = (id: number, headSha: string, createdAt: string) => ({
  databaseId: id,
  headSha,
  status: 'completed',
  conclusion: 'failure',
  createdAt,
  url: `https://example.invalid/runs/${id}`,
  attempt: 1,
})

describe('ci-auto-heal stale ancestor re-lock', () => {
  it('origin tip ahead of the failed ancestor (newer run unlisted): no main-red.lock', t => {
    const { ancestorSha, fixSha, lockFile, runCheck } = setup(t)
    const oldRed = failed(48659994131, ancestorSha, '2026-12-10T22:00:00Z')
    // Newer run on the fix commit not yet listed by `gh run list` (the observed 3s race).
    const unlisted = runCheck(fixSha, [oldRed])
    assert.equal(unlisted.status, 0)
    assert.equal(unlisted.json.status, 'NOOP_SUPERSEDED')
    assert.equal(unlisted.json.supersededBy.headSha, fixSha)
    assert.equal(existsSync(lockFile), false, 'never re-lock main for an ancestor failure')
  })

  it('origin tip ahead with its newer run in_progress: the completed failure still locks (no starvation)', t => {
    const { ancestorSha, fixSha, lockFile, runCheck } = setup(t)
    const oldRed = failed(48659994131, ancestorSha, '2026-12-10T22:00:00Z')
    const running = { ...oldRed, databaseId: 48664285646, headSha: fixSha, status: 'in_progress' }
    const inProgress = runCheck(fixSha, [
      { ...running, conclusion: null, createdAt: '2026-12-10T22:37:40Z' },
      oldRed,
    ])
    assert.equal(inProgress.status, 1)
    assert.equal(inProgress.json.status, 'FAILED')
    assert.equal(inProgress.json.runId, '48659994131')
    assert.deepEqual(inProgress.json.newerInProgress, {
      runId: '48664285646',
      headSha: fixSha,
      status: 'in_progress',
    })
    assert.ok(readFileSync(lockFile, 'utf8').split('\n').includes(`sha=${ancestorSha}`))
  })

  it('origin tip itself concluded red: fails closed and writes main-red.lock', t => {
    const { fixSha, lockFile, runCheck } = setup(t)
    const res = runCheck(fixSha, [failed(48700000001, fixSha, '2026-12-10T22:50:00Z')])
    assert.equal(res.status, 1)
    assert.equal(res.json.status, 'FAILED')
    const lock = readFileSync(lockFile, 'utf8')
    assert.ok(lock.split('\n').includes(`sha=${fixSha}`), lock)
    assert.match(lock, /^source=ci_auto_heal$/m)
  })
})
