/**
 * Real-process E2E for `scripts/post-land-orchestrator.mts` (script-tests-real-process rule 1/3): spawns the actual
 * CLI entry so its `process.exitCode` mapping, SIGTERM handler (`sigtermSeen` + `terminateActiveChildren`) and fatal
 * path run end to end. Loopback only: a temp git repo, a sandboxed state root, an unreachable 127.0.0.1 Pino URL.
 * Black-box on purpose: the CLI is driven only through argv, env, its state files and a POSIX `sh` driver.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { type TestContext, test } from 'node:test'
import { fileURLToPath } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(ROOT, 'scripts', 'post-land-orchestrator.mts')
const IDENTITY = {
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@example.invalid',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@example.invalid',
}

interface Fixture {
  readonly root: string
  readonly state: string
  readonly verifyQueue: string
  readonly env: NodeJS.ProcessEnv
  readonly argv: readonly string[]
}

/** A one-commit repo (touching a verify-scope path when `inScope`), a sandboxed state root and an empty trigger list. */
function fixture(t: TestContext, inScope: boolean): Fixture {
  const root = mkdtempSync(join(tmpdir(), 'kovo-post-land-real-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  mkdirSync(repo)
  mkdirSync(state)
  const verifyQueue = join(root, 'verify-queue.json')
  // No inherited KOVO_* (landing sha/event, state overrides): every state location resolves into the sandbox.
  const inherited = Object.entries(process.env).filter(([k]) => !k.startsWith('KOVO_'))
  const env: NodeJS.ProcessEnv = {
    ...Object.fromEntries(inherited),
    ...IDENTITY,
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_VERIFY_QUEUE_PATH: verifyQueue,
  }
  execFileSync('git', ['init', '-q', '-b', 'main'], { cwd: repo, env })
  if (inScope) {
    mkdirSync(join(repo, 'src/server/kernel'), { recursive: true })
    writeFileSync(join(repo, 'src/server/kernel/x.ts'), 'export {}\n')
    execFileSync('git', ['add', '-A'], { cwd: repo, env })
  }
  execFileSync('git', ['commit', '-q', '--allow-empty', '-m', 'base'], { cwd: repo, env })
  writeFileSync(
    join(state, 'post-land-triggers.json'),
    JSON.stringify({ schema: 'kovo.post-land-triggers/v2', triggers: [] }),
  )
  const argv = [
    SCRIPT,
    '--json',
    '--state-dir',
    state,
    '--repo-dir',
    repo,
    '--pino-url',
    'http://127.0.0.1:9',
  ]
  return { root, state, verifyQueue, env, argv }
}

const runCli = (f: Fixture, extra: readonly string[] = []) =>
  spawnSync(process.execPath, [...f.argv, ...extra], { env: f.env, encoding: 'utf8' })

test('real CLI: an empty trigger list runs, exits 0 and releases the run lock', t => {
  const f = fixture(t, false)
  const r = runCli(f)
  assert.equal(r.status, 0, r.stderr)
  const report = JSON.parse(r.stdout) as { action: string; sha: string; outcomes: unknown[] }
  assert.equal(report.action, 'run')
  assert.match(report.sha, /^[0-9a-f]{40}$/)
  assert.deepEqual(report.outcomes, [])
  assert.equal(existsSync(join(f.state, 'post-land-orchestrator.lock')), false)
})

test('real CLI: an unknown flag maps to exit 2 with the usage text', t => {
  const r = runCli(fixture(t, false), ['--bogus'])
  assert.equal(r.status, 2)
  assert.match(r.stderr, /usage: node scripts\/post-land-orchestrator\.mts/)
})

test('real CLI: an unresolvable sha maps to exit 1 with a typed error report', t => {
  const r = runCli(fixture(t, false), ['--sha', 'no-such-ref'])
  assert.equal(r.status, 1, r.stderr)
  const report = JSON.parse(r.stdout) as { action: string; reason: string }
  assert.equal(report.action, 'error')
  assert.match(report.reason, /^unresolvable_sha: no-such-ref/)
})

/**
 * POSIX driver: background the CLI, wait for its verify-queue write (after both git children, before the run-lock
 * wait, so the SIGTERM handler is installed and no git child is in flight), send SIGTERM, print the exit status.
 * The CLI polls the lock every 1s; a watchdog SIGKILLs it after 3s so a handler that never sets `sigtermSeen` fails
 * as status 137 instead of waiting out the hour-long lock wait.
 */
const SIGTERM_DRIVER = `
q=$1; out=$2; err=$3; shift 3
"$@" >"$out" 2>"$err" & pid=$!
while [ ! -e "$q" ]; do
  kill -0 "$pid" 2>/dev/null || { wait "$pid"; echo "early:$?"; exit 0; }
  sleep 0.02
done
kill -TERM "$pid"
( sleep 3; kill -KILL "$pid" 2>/dev/null ) & dog=$!
wait "$pid"; rc=$?
kill "$dog" 2>/dev/null
echo "exit:$rc"
`

test('real CLI: SIGTERM while waiting on a live run lock takes the fatal path, exits 143 and keeps the holder lock', t => {
  const f = fixture(t, true)
  const lock = join(f.state, 'post-land-orchestrator.lock')
  // A live, freshly written holder: this test process.
  const holder = JSON.stringify({ pid: process.pid, nonce: 'n' })
  writeFileSync(lock, holder)
  const out = join(f.root, 'cli.out')
  const err = join(f.root, 'cli.err')
  const r = spawnSync(
    'sh',
    ['-c', SIGTERM_DRIVER, 'driver', f.verifyQueue, out, err, process.execPath, ...f.argv],
    { env: f.env, encoding: 'utf8' },
  )
  const stderr = existsSync(err) ? readFileSync(err, 'utf8') : ''
  assert.equal(r.status, 0, r.stderr)
  // 143 alone could be a default signal death; the fatal line proves the handler ran and mapped the exit code.
  assert.equal(r.stdout.trim(), 'exit:143', stderr)
  assert.match(
    stderr,
    /\[post-land-orchestrator\] fatal: Error: SIGTERM while waiting for the run lock/,
  )
  assert.equal(readFileSync(out, 'utf8'), '')
  assert.equal(
    readFileSync(lock, 'utf8'),
    holder,
    "the waiter never touches the live holder's lock",
  )
})
