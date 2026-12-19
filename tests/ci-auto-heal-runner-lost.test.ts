/**
 * QA b6536c6c8 P2 (runCiAutoHeal): a runner that lost its job before any step failed writes NO `--log-failed` line.
 * buildDossier names that empty log runner_lost, but the empty read was then classified unreadable and the
 * runner_lost verdict was always cleared, so the branch was unreachable. Now an empty log of a run whose failed jobs
 * report no failed step stays runner_lost: one failed-jobs rerun (RERUN_TRANSIENT), alert-only, never a lock on main,
 * no ci_log_unreadable row and no heal dispatch. Control: an empty log whose failed job names a failed step is still
 * unreadable (the real-failure path). Real process: scripts/ci-auto-heal.mjs --heal with a `gh` shim, no network.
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
const RUN_ID = 50377221446

const baseEnv = () =>
  Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('KOVO_')))

function sandbox(t: TestContext, jobs: object) {
  const dir = mkdtempSync(join(tmpdir(), 'ci-heal-runner-lost-'))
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
  const head = git('rev-parse', 'HEAD')
  const run = {
    databaseId: RUN_ID,
    headSha: head,
    status: 'completed',
    conclusion: 'failure',
    createdAt: '2026-12-18T20:08:00Z',
    url: `https://example.invalid/runs/${RUN_ID}`,
    attempt: 1,
  }
  // `--log-failed` prints nothing (the runner wrote no log); `run rerun … --failed` succeeds.
  const replies = {
    list: JSON.stringify([run]),
    jobs: JSON.stringify(jobs),
    '--log-failed': '',
    '--failed': '',
  }
  const gh = join(dir, 'fake-gh')
  const ghLog = join(dir, 'gh.log')
  writeFileSync(
    gh,
    [
      `#!${process.execPath}`,
      `require('node:fs').appendFileSync(${JSON.stringify(ghLog)}, process.argv.slice(2).join(' ') + '\\n')`,
      `const replies = ${JSON.stringify(replies)}`,
      "const key = process.argv[3] === 'list' ? 'list' : process.argv.at(-1)",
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
  const heal = () => {
    const r = spawnSync(
      process.execPath,
      [CI_HEAL, '--root', root, '--heal', '--max-attempts', '1', '--json'],
      {
        env,
        encoding: 'utf8',
        timeout: 15_000,
      },
    )
    assert.equal(r.error, undefined)
    return {
      code: r.status,
      stderr: r.stderr,
      json: JSON.parse(r.stdout.trim().split('\n').at(-1) ?? '{}'),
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
  const reruns = () =>
    (existsSync(ghLog) ? readFileSync(ghLog, 'utf8').trim().split('\n') : []).filter(a =>
      a.startsWith('run rerun'),
    )
  return {
    heal,
    events,
    reruns,
    lockFile: join(state, 'main-red.lock'),
    dispatched: () => existsSync(dispatchLog),
  }
}

it('an empty log of a lost runner yields runner_lost: one rerun, alert-only, no lock, no heal', t => {
  const sb = sandbox(t, { jobs: [{ name: 'test', conclusion: 'failure', steps: [] }] })
  const r = sb.heal()
  assert.equal(r.code, 0, r.stderr)
  assert.deepEqual(
    [r.json.status, r.json.reason],
    ['RERUN_TRANSIENT', 'runner_lost'],
    JSON.stringify(r.json),
  )
  assert.equal(sb.reruns().length, 1)
  assert.deepEqual(
    sb.events('rerun_transient').map(e => e.reason),
    ['runner_lost'],
  )
  assert.deepEqual(sb.events('ci_log_unreadable'), [])
  assert.equal(existsSync(sb.lockFile), false, 'GitHub red never locks main')
  assert.equal(sb.dispatched(), false, 'a lost runner is no code failure: no heal dispatch')
})

it('control: an empty log of a job with a failed step is still unreadable (real-failure path)', t => {
  const steps = [{ name: 'Run tests', conclusion: 'failure' }]
  const sb = sandbox(t, { jobs: [{ name: 'test', conclusion: 'failure', steps }] })
  const r = sb.heal()
  assert.notEqual(r.json.status, 'RERUN_TRANSIENT', JSON.stringify(r.json))
  assert.deepEqual(
    sb.events('ci_log_unreadable').map(e => e.reason),
    ['empty'],
  )
  assert.equal(sb.reruns().length, 0)
  assert.equal(existsSync(sb.lockFile), false)
})
