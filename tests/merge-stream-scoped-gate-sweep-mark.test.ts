/**
 * QA aa7824a8a: a direct merge-stream.sh landing after a scoped merged-tree gate owes the post-merge full sweep exactly
 * like a merge-batch landing (post-merge-full-sweep-mark.mts `markScopedGatePass` + post-merge-full-sweep.mts
 * `scheduleFullSweepAfterLanding`). Real process: the actual merge-stream.sh on a temp repo whose own
 * scripts/worker-gate.sh (the default gate command) prints the FAST_LANE banner; the sweep command is `true`.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { NOTES_REF, SCOPED_GATE_LANE } from '../scripts/lib/post-merge-full-sweep-mark.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const MERGE_STREAM_SH = join(REPO_ROOT, 'scripts/merge-stream.sh')
const LEDGER = 'post-merge-full-sweep.jsonl'

/** The merged tree's worker-gate.sh: `--print-plan` answers the plan probe, a run prints the lane banner. */
const WORKER_GATE = `[[ "\${1:-}" == --print-plan ]] && { echo '{"fastTestMode":"full"}'; exit 0; }
echo "worker-gate: FAST_LANE=\${FIXTURE_LANE:?}"
`

function setup(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-ms-sweep-'))
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 5 }))
  const repo = join(dir, 'repo')
  const stateDir = join(dir, 'state')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  mkdirSync(join(dir, 'tmp'))
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  git('config', 'user.email', 't@example.com')
  git('config', 'user.name', 'T')
  git('config', 'core.hooksPath', '/dev/null')
  writeFileSync(join(repo, 'scripts/worker-gate.sh'), WORKER_GATE)
  git('add', '.')
  git('commit', '-q', '-m', 'init')
  for (const b of ['feat/x', 'feat/y']) {
    git('checkout', '-q', '-b', b, 'main')
    mkdirSync(join(repo, 'docs'), { recursive: true })
    writeFileSync(join(repo, `docs/${b.slice(5)}.md`), `${b}\n`)
    git('add', '.')
    git('commit', '-q', '-m', `docs: ${b}`)
  }
  git('checkout', '-q', 'main')
  const ledger = () => {
    const f = join(stateDir, LEDGER)
    return existsSync(f) ? readFileSync(f, 'utf8') : ''
  }
  const note = (sha: string) =>
    spawnSync('git', ['notes', `--ref=${NOTES_REF}`, 'show', sha], { cwd: repo, encoding: 'utf8' })
  return { dir, repo, stateDir, git, ledger, note }
}

function run(f: ReturnType<typeof setup>, args: readonly string[], lane: string) {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_GATE_STATE_DIR: f.stateDir,
    KOVO_TMPDIR: join(f.dir, 'tmp'),
    KOVO_POST_MERGE_SWEEP_CMD: 'true',
    FIXTURE_LANE: lane,
  }
  for (const k of [
    'KOVO_STATE_DIR',
    'KOVO_MERGE_LOG_DIR',
    'KOVO_MERGE_STREAM_VERBOSE',
    'KOVO_GATE_FULL',
    'KOVO_MAIN_GUARD_OVERRIDE',
    'KOVO_COMPUTE_POOL',
    'TMPDIR',
  ])
    delete env[k]
  return spawnSync(
    'bash',
    [
      MERGE_STREAM_SH,
      ...args,
      '--base',
      'main',
      '--remote-gate',
      'local',
      '--skip-ci-check',
      '--no-warm-slot',
      '--skip-kernel-review',
    ],
    { cwd: f.repo, env, encoding: 'utf8', timeout: 60_000 },
  )
}

/** The detached sweep runner's log reports DONE; wait so the temp repo outlives it. Returns the ledger. */
async function settled(f: ReturnType<typeof setup>, sha: string): Promise<string> {
  const log = join(f.stateDir, 'merge-logs', `post-merge-full-sweep-runner-${sha.slice(0, 12)}.log`)
  for (
    let i = 0;
    i < 200 && !(existsSync(log) && /POST_MERGE_FULL_SWEEP_DONE/.test(readFileSync(log, 'utf8')));
    i++
  )
    await sleep(25)
  assert.match(readFileSync(log, 'utf8'), /POST_MERGE_FULL_SWEEP_DONE outcome=passed/)
  return f.ledger()
}

describe('merge-stream.sh: a scoped-gate landing owes the post-merge full sweep', () => {
  test('scoped lane PASS: tip marked SCOPED_GATE, landing ledgers and runs the sweep', async t => {
    const f = setup(t)
    const res = run(f, ['feat/x'], 'graph')
    assert.equal(res.status, 0, `${res.stdout}\n${res.stderr}`)
    const tip = f.git('rev-parse', 'main')
    const mark = f.note(tip)
    assert.equal(mark.status, 0, `no sweep mark on landed tip ${tip}: ${res.stderr}`)
    assert.deepEqual(
      { lane: JSON.parse(mark.stdout).lane, fastLane: JSON.parse(mark.stdout).fastLane },
      { lane: SCOPED_GATE_LANE, fastLane: 'graph' },
    )
    const rows = await settled(f, tip)
    assert.match(
      rows,
      new RegExp(`"sha":"${tip}".*"event":"scheduled"|"event":"scheduled".*"sha":"${tip}"`),
    )
  })

  test('full lane PASS: no mark, no sweep owed', t => {
    const f = setup(t)
    const res = run(f, ['feat/x'], 'full')
    assert.equal(res.status, 0, `${res.stdout}\n${res.stderr}`)
    assert.notEqual(
      f.note(f.git('rev-parse', 'main')).status,
      0,
      'a full-lane landing must stay unmarked',
    )
    assert.equal(f.ledger(), '')
  })

  test('train: each scoped landing is marked and ledgered', async t => {
    const f = setup(t)
    const res = run(f, ['--train', 'feat/x', 'feat/y'], 'scripts')
    assert.equal(res.status, 0, `${res.stdout}\n${res.stderr}`)
    const tip = f.git('rev-parse', 'main')
    assert.equal(JSON.parse(f.note(tip).stdout).lane, SCOPED_GATE_LANE)
    assert.match(await settled(f, tip), new RegExp(tip))
  })
})
