/**
 * systemic-cbbb688870 P2-3: the DAG landing wait's one-shot `--once` drain (merge-train-dag-train.mts `createDagMergeTrain`
 * `kick` -> merge-train-once-kick.mts `runOnceDrain`) streams the child's output, never buffers it.
 *
 * Real path: a DAG train enqueues a branch in a temp repo + queue state dir with no standing consumer, so its waiter
 * kicks `merge-queue-daemon.mjs --once`. The kicked child is faked at the process edge (a `NODE_OPTIONS --require`
 * preload in the train's env, active only in that child): it writes 2 MiB of stderr — past execFile's 1 MiB default
 * `maxBuffer`, which SIGTERMed the drain mid-output — then marks its drain finished and prints an `IDLE` summary.
 * Every drain finishes, its stderr reaches the train's log line by line, and its summary is read (never CYCLE_FAILED).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { DEFAULT_LANDING } from '../scripts/lib/merge-batch-ticket-landing.mts'
import { runOnceDrain } from '../scripts/lib/merge-train-once-kick.mts'
import { createDagMergeTrain } from '../scripts/lib/merge-train-dag-train.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const LINE = 'x'.repeat(1023) // 1 KiB with its newline
const LINES = 2048 // 2 MiB of stderr
const BRANCH = 'agents/once-kick-output'

/** The fake `--once` drain: only the kicked daemon child runs it (every other node child is left alone). */
const PRELOAD = `
const fs = require('node:fs')
if (process.argv.some(a => a.endsWith('merge-queue-daemon.mjs')) && process.argv.includes('--once')) {
  const line = ${JSON.stringify(`${LINE}\n`)}
  for (let i = 0; i < ${LINES}; i++) fs.writeSync(2, line)
  fs.writeSync(2, 'drain finished\\n')
  fs.appendFileSync(process.env.KICK_MARKER, 'finished\\n')
  fs.writeSync(1, JSON.stringify({ status: 'IDLE' }) + '\\n')
  process.exit(0)
}
`

function fixture(t: TestContext) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'once-kick-output-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  const git = (...args: string[]) => {
    const env = { ...process.env, GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1' }
    const r = spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  }
  const id = ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'commit.gpgsign=false']
  spawnSync('git', ['init', '-q', '-b', 'main', repo])
  git(...id, 'commit', '-q', '--allow-empty', '-m', 'base')
  git('checkout', '-q', '-b', BRANCH)
  writeFileSync(join(repo, 'work.txt'), 'work\n')
  git('add', 'work.txt')
  git(...id, 'commit', '-q', '-m', 'work')
  const preload = join(dir, 'fake-once-drain.cjs')
  writeFileSync(preload, PRELOAD)
  const marker = join(dir, 'drains')
  const state = seedThisHostTrainRecord(join(dir, 'state'))
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    NODE_OPTIONS: `--require ${preload}`,
    KICK_MARKER: marker,
  }
  const drains = () =>
    existsSync(marker) ? readFileSync(marker, 'utf8').split('\n').filter(Boolean).length : 0
  return { repo, env, drains }
}

test(
  'a kicked --once drain writing 2 MiB of stderr runs to its end and its summary is read',
  { timeout: 20_000 },
  async t => {
    const fx = fixture(t)
    const said: string[] = []
    const train = createDagMergeTrain({
      repo: fx.repo,
      env: fx.env,
      say: (l: string) => said.push(l),
      lockTimeoutMs: 1500,
      lockPollMs: 50,
    })
    const r = await train.enqueue(BRANCH, {
      stream: 'once-kick',
      preflightVerified: false,
      priority: 'normal',
      drum: null,
      landing: DEFAULT_LANDING,
    })
    const log = () => said.filter(l => l !== LINE).join('\n')
    assert.equal(r.status, 'STILL_QUEUED', log()) // the fake drain lands nothing: the waiter times out honestly
    assert.ok(fx.drains() >= 1, `no kicked drain ran to its end:\n${log()}`)
    assert.equal(
      said.filter(l => l === LINE).length,
      LINES * fx.drains(),
      'every stderr line of every drain reached the log',
    )
    assert.equal(said.filter(l => l === 'drain finished').length, fx.drains())
    assert.doesNotMatch(
      log(),
      /CYCLE_FAILED|maxBuffer/,
      'the drain summary was read, never a killed cycle',
    )
  },
)

test('a drain that exits non-zero with no summary is CYCLE_FAILED naming its exit and last stderr line', async () => {
  const child = `process.stderr.write(${JSON.stringify(`${LINE}\n`)}.repeat(${LINES}) + 'drain finished\\n'); process.exitCode = 3`
  const r = await runOnceDrain(process.execPath, ['-e', child], {
    cwd: process.cwd(),
    env: process.env,
    say: () => {},
  })
  assert.deepEqual(r, {
    status: 'CYCLE_FAILED',
    error: 'merge-queue-daemon --once exit 3: drain finished',
  })
})
