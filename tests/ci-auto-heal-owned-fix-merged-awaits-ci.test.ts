/**
 * ci-auto-heal (real process): a merged OWNED fix job heals its red run exactly like a merged heal attempt. While the
 * fix's CI run is still queued on the new origin tip, the failed run is NOOP_AWAITING_CI: main-red.lock is never
 * (re-)written for it. Hermetic: sandbox git repo + bare origin, `gh` shim; no network.
 */
import { after, test } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'ci-auto-heal.mjs')
const RUN_ID = 49995804077
const IDENTITY = {
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t',
}
const roots: string[] = []
after(() => roots.forEach(d => rmSync(d, { recursive: true, force: true })))

const JOBS = {
  jobs: [
    {
      name: 'typecheck',
      conclusion: 'failure',
      steps: [{ name: 'Run tsc', conclusion: 'failure' }],
    },
  ],
}
const LOG =
  "typecheck\tRun tsc\t2026-12-16T17:45:00.000Z src/a.ts(1,1): error TS2322: Type 'x' is not assignable"

function tick(ownedFix: object | null) {
  const dir = mkdtempSync(join(tmpdir(), 'ci-heal-owned-merged-'))
  roots.push(dir)
  const root = join(dir, 'repo')
  mkdirSync(join(root, 'scripts'), { recursive: true })
  writeFileSync(join(root, 'scripts', 'kernel-manifest.json'), '{"version":1,"files":[]}')
  writeFileSync(join(root, 'fix.txt'), 'base\n')
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', root, ...args], {
      encoding: 'utf8',
      env: { ...process.env, ...IDENTITY },
    }).trim()
  git('init', '-q', '-b', 'main')
  git('add', '-A')
  git('commit', '-q', '-m', 'red head')
  const redHead = git('rev-parse', 'HEAD')
  // The owned fix job landed on main; its CI run is queued.
  writeFileSync(join(root, 'fix.txt'), 'owned fix\n')
  git('commit', '-q', '-am', 'fix(ci): owned')
  const fixHead = git('rev-parse', 'HEAD')
  execFileSync('git', ['init', '-q', '--bare', join(dir, 'origin.git')])
  git('remote', 'add', 'origin', join(dir, 'origin.git'))
  git('push', '-q', 'origin', 'main')
  git('fetch', '-q', 'origin')
  const failed = {
    databaseId: RUN_ID,
    headSha: redHead,
    status: 'completed',
    conclusion: 'failure',
    createdAt: '2026-12-16T17:45:00Z',
    url: `https://example.invalid/runs/${RUN_ID}`,
    attempt: 1,
  }
  const queued = {
    ...failed,
    databaseId: RUN_ID + 1,
    headSha: fixHead,
    status: 'queued',
    conclusion: '',
    createdAt: '2026-12-16T18:10:00Z',
  }
  const replies = {
    list: JSON.stringify([queued, failed]),
    jobs: JSON.stringify(JOBS),
    '--log-failed': LOG,
  }
  const gh = join(dir, 'fake-gh')
  writeFileSync(
    gh,
    [
      `#!${process.execPath}`,
      `const replies = ${JSON.stringify(replies)}`,
      "const key = process.argv[3] === 'list' ? 'list' : process.argv.at(-1)",
      'process.stdout.write(replies[key])',
    ].join('\n'),
    { mode: 0o755 },
  )
  const state = join(dir, 'state')
  mkdirSync(state)
  const attempts = [{ attempt: 1, outcome: 'rejected' }]
  const rs = { headSha: redHead, firstSeenAt: failed.createdAt, rerunCount: 0, attempts }
  const run = ownedFix ? { ...rs, ownedFix } : rs
  const healState = { version: 1, consecutive: 1, runs: { [RUN_ID]: run }, lastGreen: null }
  writeFileSync(join(state, 'ci-heal-state.json'), JSON.stringify(healState))
  const r = spawnSync(process.execPath, [SCRIPT, '--root', root, '--check', '--json'], {
    cwd: root,
    env: {
      ...process.env,
      ...IDENTITY,
      KOVO_GH_BIN: gh,
      KOVO_CI_HEAL_STATE_DIR: state,
      KOVO_GATE_STATE_DIR: state,
      KOVO_CI_HEAL_PROMPT_DIR: join(dir, 'prompts'),
    },
    encoding: 'utf8',
    timeout: 30_000,
  })
  assert.equal(r.error, undefined)
  const json = JSON.parse(r.stdout.trim().split('\n').pop()!)
  return { r, json, fixHead, locked: existsSync(join(state, 'main-red.lock')) }
}

const owner = { stream: 'ci-heal-owned', host: 'h', pid: 1, startedAt: '2026-12-16T18:00:00Z' }

test('a merged owned fix awaits CI on the new origin tip: no main-red.lock', () => {
  const merged = { ...owner, status: 'merged', endedAt: '2026-12-16T18:09:00Z', detail: 'merged' }
  const t = tick(merged)
  assert.equal(t.json.status, 'NOOP_AWAITING_CI', t.r.stderr)
  assert.equal(t.json.originHead, t.fixHead)
  assert.equal(t.r.status, 0)
  assert.equal(t.locked, false, 'main-red.lock rewritten while the merged owned fix awaits CI')
})

test('negative control: an owned fix that failed keeps the run red and locked', () => {
  const failed = { ...owner, status: 'failed', endedAt: '2026-12-16T18:09:00Z', detail: 'rejected' }
  const t = tick(failed)
  assert.equal(t.json.status, 'FAILED', t.r.stderr)
  assert.equal(t.locked, true)
})
