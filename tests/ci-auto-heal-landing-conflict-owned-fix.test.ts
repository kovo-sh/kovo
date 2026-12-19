/**
 * ci-auto-heal (real process): a landing CONFLICT never burns the heal budget, and exhaustion has ONE owner.
 *
 * Failure class (GHRED-1 c): both heal attempts for a red main died on "merge conflict merging agents/ci-heal-...
 * onto main" (main moved while the heal worker ran), then COORDINATOR_ESCALATE repeated every tick, owned by nobody.
 *   - a CONFLICT from merge-stream merges main into the heal branch and lands once more in the same attempt;
 *   - a conflict with the heal's own change stays a rejection; exhaustion then starts ONE owned fix job;
 *   - while that job's owner is alive nothing escalates; a dead owner escalates.
 * Hermetic: sandbox git repo + bare origin, `gh` shim, stub kovo-dispatch.mjs / merge-stream.sh; no network.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { hostname, tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'ci-auto-heal.mjs')
const RUN_ID = 49995804076
const IDENTITY = {
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t',
}
const roots: string[] = []
after(() => roots.forEach(d => rmSync(d, { recursive: true, force: true })))

// A typecheck (non-test) failure: no worker re-run, main locks, the ladder goes straight to the Opus heal.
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

/**
 * Stub dispatcher: branches `agents/<stream>` off main with `fix.txt`. Its FIRST call also lands a commit on main
 * meanwhile, touching `moved` (`other.txt`: a clean merge; `fix.txt`: a real conflict with the heal's change).
 */
const DISPATCH = (calls: string, moved: string) => `
import { appendFileSync, existsSync, writeFileSync } from 'node:fs'
import { execFileSync } from 'node:child_process'
const stream = process.argv[process.argv.indexOf('--stream') + 1]
const first = !existsSync(${JSON.stringify(calls)})
appendFileSync(${JSON.stringify(calls)}, 'dispatch ' + process.argv.slice(2).join(' ') + '\\n')
const git = (...a) => execFileSync('git', a, { encoding: 'utf8' }).trim()
const main = git('rev-parse', 'main')
git('checkout', '-q', '-b', 'agents/' + stream, main)
writeFileSync('fix.txt', 'heal ' + stream + '\\n')
git('add', 'fix.txt'); git('commit', '-q', '-m', 'fix(ci): ' + stream)
git('checkout', '-q', 'main')
if (first) {
  writeFileSync(${JSON.stringify(moved)}, 'landed meanwhile\\n')
  git('add', ${JSON.stringify(moved)}); git('commit', '-q', '-m', 'landed meanwhile')
}
`

/** Stub merge-stream.sh: CONFLICT unless the branch contains main, else fast-forwards main onto it (MERGED). */
const MERGE_STREAM = (calls: string) => `
echo "merge $1" >> '${calls}'
if git merge-base --is-ancestor main "$1"; then
  git merge -q --ff-only "$1"
  echo '{"ok":true,"status":"MERGED"}'
else
  echo "{\\"ok\\":false,\\"status\\":\\"CONFLICT\\",\\"reason\\":\\"merge conflict merging '$1' onto 'main'; base untouched\\"}"
  exit 1
fi
`

function sandbox(moved = 'other.txt') {
  const dir = mkdtempSync(join(tmpdir(), 'ci-heal-landing-conflict-'))
  roots.push(dir)
  const root = join(dir, 'repo')
  const calls = join(dir, 'calls.log')
  mkdirSync(join(root, 'scripts'), { recursive: true })
  writeFileSync(
    join(root, 'scripts', 'kernel-manifest.json'),
    JSON.stringify({ version: 1, files: [] }),
  )
  writeFileSync(join(root, 'scripts', 'kovo-dispatch.mjs'), DISPATCH(calls, moved))
  writeFileSync(join(root, 'scripts', 'merge-stream.sh'), MERGE_STREAM(calls))
  writeFileSync(join(root, 'fix.txt'), 'base\n')
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', root, ...args], {
      encoding: 'utf8',
      env: { ...process.env, ...IDENTITY },
    }).trim()
  git('init', '-q', '-b', 'main')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const head = git('rev-parse', 'HEAD')
  execFileSync('git', ['init', '-q', '--bare', join(dir, 'origin.git')])
  git('remote', 'add', 'origin', join(dir, 'origin.git'))
  git('push', '-q', 'origin', 'main')
  const run = {
    databaseId: RUN_ID,
    headSha: head,
    status: 'completed',
    conclusion: 'failure',
    createdAt: '2026-12-16T17:45:00Z',
    url: `https://example.invalid/runs/${RUN_ID}`,
    attempt: 1,
  }
  const replies = { list: JSON.stringify([run]), jobs: JSON.stringify(JOBS), '--log-failed': LOG }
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
  const env = {
    ...process.env,
    ...IDENTITY,
    KOVO_GH_BIN: gh,
    KOVO_CI_HEAL_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_CI_HEAL_PROMPT_DIR: join(dir, 'prompts'),
  }
  const tick = (maxAttempts: number) => {
    const r = spawnSync(
      process.execPath,
      [SCRIPT, '--root', root, '--heal', '--max-attempts', String(maxAttempts), '--json'],
      { cwd: root, env, encoding: 'utf8', timeout: 30_000 },
    )
    assert.equal(r.error, undefined)
    return {
      code: r.status,
      json: JSON.parse(r.stdout.trim().split('\n').pop() || '{}'),
      stderr: r.stderr,
    }
  }
  const stateFile = join(state, 'ci-heal-state.json')
  const readState = () => JSON.parse(readFileSync(stateFile, 'utf8'))
  const eventLog = join(state, 'ci-heal-log.jsonl')
  const events = () =>
    existsSync(eventLog)
      ? readFileSync(eventLog, 'utf8')
          .trim()
          .split('\n')
          .map(l => JSON.parse(l))
      : []
  const log = () => (existsSync(calls) ? readFileSync(calls, 'utf8').trim().split('\n') : [])
  return {
    root,
    git,
    tick,
    stateFile,
    readState,
    events,
    log,
    lockFile: join(state, 'main-red.lock'),
  }
}

describe('ci-auto-heal landing conflict (real process)', () => {
  it('main moved during the heal: merges main into the heal branch and lands once more, same attempt', () => {
    const sb = sandbox('other.txt')
    const r = sb.tick(1)
    assert.equal(r.code, 0, r.stderr)
    assert.equal(r.json.status, 'HEALED', JSON.stringify(r.json))
    assert.equal(r.json.attempt, 1)
    const branch = `agents/ci-heal-${RUN_ID}`
    assert.deepEqual(
      sb.log().filter(l => l.startsWith('merge ')),
      [`merge ${branch}`, `merge ${branch}`],
    )
    assert.equal(
      sb.log().filter(l => l.startsWith('dispatch ')).length,
      1,
      'no second attempt, no owned fix',
    )
    const state = sb.readState()
    assert.equal(state.consecutive, 1, 'the conflict retry is not an attempt')
    assert.deepEqual(
      state.runs[RUN_ID].attempts.map((a: { outcome: string }) => a.outcome),
      ['merged'],
    )
    const sync = sb.events().find(e => e.type === 'heal_landing_conflict_sync')
    assert.equal(sync?.sync.kind, 'merged')
    assert.equal(
      sb.git('rev-list', '--parents', '-n', '1', branch).split(' ').length,
      3,
      'a merge commit',
    )
    assert.equal(sb.git('show', 'main:other.txt'), 'landed meanwhile')
    assert.equal(sb.git('show', 'main:fix.txt'), `heal ci-heal-${RUN_ID}`)
    assert.equal(
      sb.git('rev-parse', 'main'),
      sb.git('ls-remote', 'origin', 'refs/heads/main').split('\t')[0],
    )
    assert.equal(existsSync(sb.lockFile), false)
  })

  it('a real conflict with the heal change is rejected; exhaustion runs ONE owned fix job that lands', () => {
    const sb = sandbox('fix.txt')
    const r = sb.tick(1)
    assert.equal(r.code, 0, r.stderr)
    assert.equal(r.json.status, 'HEALED', JSON.stringify(r.json))
    assert.equal(r.json.attempt, 'owned')
    const streams = sb
      .log()
      .filter(l => l.startsWith('dispatch '))
      .map(l => /--stream (\S+)/.exec(l)![1])
    assert.deepEqual(streams, [`ci-heal-${RUN_ID}`, `ci-heal-${RUN_ID}-owned`])
    assert.ok(
      sb
        .log()
        .find(l => l.includes('-owned'))!
        .includes('--merge-priority critical'),
    )
    const state = sb.readState()
    assert.equal(state.consecutive, 1)
    assert.equal(state.runs[RUN_ID].attempts[0].outcome, 'merge_rejected')
    assert.equal(state.runs[RUN_ID].ownedFix.status, 'merged')
    assert.equal(state.runs[RUN_ID].ownedFix.pid > 0, true)
    assert.equal(
      sb.events().find(e => e.type === 'heal_landing_conflict_sync')?.sync.kind,
      'conflict',
    )
    assert.equal(
      sb.events().some(e => e.type === 'escalate'),
      false,
    )
  })
})

describe('ci-auto-heal owned fix ownership (real process)', () => {
  const seed = (sb: ReturnType<typeof sandbox>, pid: number) => {
    const owner = {
      stream: `ci-heal-${RUN_ID}-owned`,
      host: hostname(),
      pid,
      startedAt: '2026-12-16T18:00:00Z',
    }
    const attempts = [1, 2].map(n => ({
      n,
      at: `2026-12-16T17:5${n}:00Z`,
      outcome: 'merge_rejected',
    }))
    const run = {
      headSha: sb.git('rev-parse', 'main'),
      rerunCount: 0,
      attempts,
      ownedFix: { ...owner, status: 'running' },
    }
    mkdirSync(dirname(sb.stateFile), { recursive: true })
    writeFileSync(
      sb.stateFile,
      JSON.stringify({ version: 1, consecutive: 2, runs: { [RUN_ID]: run }, lastGreen: null }),
    )
  }

  it('a live owner: no escalation and no second job; a dead owner escalates', () => {
    const sb = sandbox()
    seed(sb, process.pid)
    const alive = sb.tick(2)
    assert.equal(alive.code, 0, alive.stderr)
    assert.equal(alive.json.status, 'OWNED_FIX_IN_PROGRESS', JSON.stringify(alive.json))
    assert.deepEqual(sb.log(), [], 'nothing dispatched')
    assert.equal(
      sb.events().some(e => e.type === 'escalate'),
      false,
    )

    const gone = spawnSync(process.execPath, ['-e', ''])
    seed(sb, gone.pid!)
    const dead = sb.tick(2)
    assert.equal(dead.code, 2)
    assert.equal(dead.json.status, 'COORDINATOR_ESCALATE')
    assert.equal(
      dead.json.reason,
      `max_attempts_exhausted(2);owned_fix=ci-heal-${RUN_ID}-owned:owner_died`,
    )
    assert.deepEqual(
      sb.log(),
      [],
      'one owned fix per run: a dead owner is never replaced by a second job',
    )
  })
})
