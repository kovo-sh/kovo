/**
 * QA 9bbe1d4c0 P2 (runCiAutoHeal): a failed `gh run view --json jobs` was swallowed by an empty catch, so the heal
 * built an empty dossier (a vacuous job_missing check) and graded the run on it. A gh read that gives no answer
 * (non-zero exit, output that is no jobs document) is a fault: exit 75 (EXIT.FAULT), status FAULT, nothing recorded
 * for the run, no heal dispatch; the next tick retries and, once gh answers, proceeds on a real dossier.
 * Real process: scripts/ci-auto-heal.mjs --heal with a `gh` shim, no network.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { it, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CI_HEAL = join(REPO_ROOT, 'scripts', 'ci-auto-heal.mjs')
const RUN_ID = 50377221447
const JOBS = { jobs: [{ name: 'test', conclusion: 'failure', steps: [] }] }

const baseEnv = () =>
  Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('KOVO_')))

function sandbox(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'ci-heal-gh-view-fault-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const root = join(dir, 'repo')
  const state = join(dir, 'state')
  mkdirSync(join(root, 'scripts'), { recursive: true })
  mkdirSync(state)
  const dispatchLog = join(dir, 'dispatch.log')
  writeFileSync(
    join(root, 'scripts', 'kovo-dispatch.mjs'),
    `import { appendFileSync } from 'node:fs'\nappendFileSync(${JSON.stringify(dispatchLog)}, 'x\\n')\nprocess.exit(1)\n`,
  )
  const git = (...args: string[]) =>
    execFileSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', '-C', root, ...args], {
      encoding: 'utf8',
    }).trim()
  git('init', '-q', '-b', 'main')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const run = {
    databaseId: RUN_ID,
    headSha: git('rev-parse', 'HEAD'),
    status: 'completed',
    conclusion: 'failure',
    createdAt: '2026-12-18T20:08:00Z',
    url: `https://example.invalid/runs/${RUN_ID}`,
    attempt: 1,
  }
  // `jobsMode` file: `fail` (exit 1 + stderr), `garbage` (exit 0, not JSON), else the real jobs document.
  const jobsMode = join(dir, 'jobs-mode')
  const replies = {
    list: JSON.stringify([run]),
    jobs: JSON.stringify(JOBS),
    '--log-failed': '',
    '--failed': '',
  }
  const gh = join(dir, 'fake-gh')
  writeFileSync(
    gh,
    [
      `#!${process.execPath}`,
      "const fs = require('node:fs')",
      `const replies = ${JSON.stringify(replies)}`,
      "const key = process.argv[3] === 'list' ? 'list' : process.argv.at(-1)",
      `const mode = fs.existsSync(${JSON.stringify(jobsMode)}) ? fs.readFileSync(${JSON.stringify(jobsMode)}, 'utf8') : ''`,
      "if (key === 'jobs' && mode === 'fail') { process.stderr.write('HTTP 502: Bad Gateway\\n'); process.exit(1) }",
      "if (key === 'jobs' && mode === 'garbage') { process.stdout.write('<html>'); process.exit(0) }",
      'if (!(key in replies)) process.exit(1)',
      'process.stdout.write(replies[key])',
    ].join('\n'),
    { mode: 0o755 },
  )
  const env = {
    ...baseEnv(),
    KOVO_GH_BIN: gh,
    KOVO_CI_HEAL_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_CI_HEAL_PROMPT_DIR: join(dir, 'prompts'),
  }
  const heal = (mode: string) => {
    writeFileSync(jobsMode, mode)
    const r = spawnSync(
      process.execPath,
      [CI_HEAL, '--root', root, '--heal', '--max-attempts', '1', '--json'],
      { env, encoding: 'utf8', timeout: 15_000 },
    )
    assert.equal(r.error, undefined)
    return {
      code: r.status,
      stderr: r.stderr,
      json: JSON.parse(r.stdout.trim().split('\n').at(-1) ?? '{}') as Record<string, unknown>,
    }
  }
  const events = (type: string) => {
    const log = join(state, 'ci-heal-log.jsonl')
    if (!existsSync(log)) return []
    return readFileSync(log, 'utf8')
      .trim()
      .split('\n')
      .map(l => JSON.parse(l) as Record<string, unknown>)
      .filter(e => e.type === type)
  }
  const runState = () => {
    const file = join(state, 'ci-heal-state.json')
    if (!existsSync(file)) return undefined
    return (JSON.parse(readFileSync(file, 'utf8')) as { runs?: Record<string, unknown> }).runs?.[
      String(RUN_ID)
    ]
  }
  return { heal, events, runState, dispatched: () => existsSync(dispatchLog) }
}

for (const mode of ['fail', 'garbage'] as const) {
  it(`a gh run view --json jobs ${mode} is a fault (exit 75), nothing recorded; the next tick retries`, t => {
    const sb = sandbox(t)
    const r = sb.heal(mode)
    assert.equal(r.code, 75, r.stderr)
    assert.deepEqual(
      [r.json.status, r.json.reason],
      ['FAULT', 'gh_run_view_failed'],
      JSON.stringify(r.json),
    )
    assert.match(r.stderr, /CI_GH_RUN_VIEW_FAULT run=\d+ gh run view --json jobs: /)
    if (mode === 'fail') assert.match(String(r.json.detail), /exit 1: HTTP 502: Bad Gateway/)
    assert.equal(sb.events('gh_run_view_fault').length, 1)
    assert.equal(
      sb.runState(),
      undefined,
      'no dossier, no run entry: nothing graded on an empty jobs list',
    )
    assert.deepEqual(sb.events('ci_log_unreadable'), [])
    assert.equal(sb.dispatched(), false)
    // gh answers on the next tick: the run is graded on its real jobs (a lost runner: one transient rerun).
    const next = sb.heal('ok')
    assert.equal(next.code, 0, next.stderr)
    assert.deepEqual([next.json.status, next.json.reason], ['RERUN_TRANSIENT', 'runner_lost'])
  })
}
