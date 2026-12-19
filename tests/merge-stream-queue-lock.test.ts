/**
 * merge-stream.sh x merge-train queue lock (hermetic real-process, < 3s): merge-stream.sh takes the
 * same `<state-dir>/merge-queue.lock` flock that merge-queue-daemon / rolling merge-batch cycles hold
 * (lib/merge-train-queue.mjs acquireQueueLock) around its merge + gate + land, so merge-batch can never
 * fast-forward the base underneath a gating merge-stream (BASE_MOVED). Covers: acquisition (held during
 * the gate, never leaked into gate children), serialization behind a live foreign holder that lands
 * first, bounded-wait LOCK_TIMEOUT, and release on gate failure and on SIGKILL of merge-stream itself.
 * Inheritance from a holder (the daemon) needs its explicit lease: tests/merge-queue-lock-token.test.ts.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawn, spawnSync, type ChildProcess } from 'node:child_process'
import { once } from 'node:events'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { createInterface } from 'node:readline'
import { describe, test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const MERGE_STREAM_SH = join(REPO_ROOT, 'scripts/merge-stream.sh')
const QUEUE_MODULE = pathToFileURL(join(REPO_ROOT, 'scripts/lib/merge-train-queue.mjs')).href

type TestCtx = { after: (fn: () => void | Promise<void>) => void }
interface RunResult {
  status: number | null
  stdout: string
  stderr: string
}

const MS_ARGS = ['feat/x', '--base', 'main', '--skip-ci-check', '--skip-kernel-review', '--json']
// merge-stream.sh announces this once its queue-lock holder's non-blocking flock found a foreign holder.
const WAITING_RE =
  /waiting for merge lock \S+merge-queue\.lock \(merge-train queue; held by pid \d+\)/

// Hermetic child env: an allowlist (never a spread of process.env, which would leak a concurrent gate's or
// the operator's KOVO_* / GIT_* / NODE_OPTIONS into merge-stream.sh) plus a per-test HOME / TMPDIR, so every
// `${HOME}` / `${TMPDIR}` fallback in merge-stream.sh lands inside the test sandbox.
const HOST_ENV_KEYS = ['PATH', 'LANG', 'LC_ALL', 'NODE_COMPILE_CACHE'] as const
function hermeticEnv(root: string): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {}
  for (const k of HOST_ENV_KEYS) if (process.env[k] !== undefined) env[k] = process.env[k]
  for (const dir of ['home', 'tmp']) mkdirSync(join(root, dir), { recursive: true })
  return { ...env, HOME: join(root, 'home'), TMPDIR: join(root, 'tmp') }
}

// The gate records whether the queue lock is held while it runs, and whether the gate process itself
// has the lock file open (it must not: only the dedicated holder process may pin the flock).
const PROBE_GATE = [
  'lock="$KOVO_GATE_STATE_DIR/merge-queue.lock"',
  'if flock -n "$lock" true; then s=free; else s=held; fi',
  'leak=no; if [ -d /proc/$$/fd ] && ls -l /proc/$$/fd | grep -q merge-queue.lock; then leak=yes; fi',
  'echo "gate lock=$s leak=$leak at=$(date +%s%3N)" >> "$GATE_TRACE"',
].join('; ')

function makeRepo(t: TestCtx) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-ms-queue-lock-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  const base = hermeticEnv(root)
  const git = (...args: string[]) =>
    execFileSync('git', args, {
      cwd: repo,
      env: base,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim()
  execFileSync('git', ['init', '-q', '-b', 'main', repo], { env: base })
  git('config', 'user.email', 'queue-lock-test@example.invalid')
  git('config', 'user.name', 'Queue Lock Tester')
  git('config', 'commit.gpgsign', 'false')
  writeFileSync(join(repo, 'base.txt'), 'base\n')
  git('add', '.')
  git('commit', '-q', '-m', 'initial')
  const baseSha = git('rev-parse', 'HEAD')
  git('switch', '-q', '-c', 'feat/x')
  writeFileSync(join(repo, 'x.txt'), 'x\n')
  git('add', '.')
  git('commit', '-q', '-m', 'x: add x.txt')
  git('switch', '-q', '-c', 'feat/batch', baseSha)
  writeFileSync(join(repo, 'batch.txt'), 'batch\n')
  git('add', '.')
  git('commit', '-q', '-m', 'batch: landed by the queue holder')
  git('switch', '-q', '--detach', baseSha)
  const env: NodeJS.ProcessEnv = {
    ...base,
    KOVO_GATE_STATE_DIR: state,
    KOVO_MERGE_WARM_SLOTS: '0',
    KOVO_NO_REMOTE_SYNC: '1',
    KOVO_MERGE_STREAM_VERBOSE: '1',
    KOVO_MERGE_LOCK_DIR: 'off',
    KOVO_SERIALIZE_MAIN_GATE: '1',
    KOVO_TSC_CACHE_FILE: join(state, 'seed.tsbuildinfo'),
    GATE_TRACE: join(root, 'gate-trace'),
  }
  const lock = join(state, 'merge-queue.lock')
  const trace = () =>
    existsSync(env.GATE_TRACE!) ? readFileSync(env.GATE_TRACE!, 'utf8').trim().split('\n') : []
  const lockFree = () => spawnSync('flock', ['-n', lock, 'true']).status === 0
  return {
    root,
    repo,
    git,
    env,
    lock,
    baseSha,
    trace,
    lockFree,
    batchSha: git('rev-parse', 'feat/batch'),
  }
}

function start(
  cwd: string,
  env: NodeJS.ProcessEnv,
  gateCmd: string,
): { child: ChildProcess; done: Promise<RunResult>; untilStderr: (re: RegExp) => Promise<void> } {
  const child = spawn('bash', [MERGE_STREAM_SH, ...MS_ARGS, '--gate-cmd', gateCmd], {
    cwd,
    env,
    timeout: 15_000,
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let stdout = ''
  let stderr = ''
  child.stdout!.setEncoding('utf8').on('data', (d: string) => (stdout += d))
  child.stderr!.setEncoding('utf8').on('data', (d: string) => (stderr += d))
  const done = new Promise<RunResult>((ok, fail) => {
    child.on('error', fail)
    child.on('close', status => ok({ status, stdout, stderr }))
  })
  // Event-based wait (no sleeps): resolves once stderr matches, rejects if merge-stream exits first.
  const untilStderr = (re: RegExp) =>
    new Promise<void>((ok, fail) => {
      if (re.test(stderr)) return ok()
      const onData = () => {
        if (!re.test(stderr)) return
        child.off('close', onClose)
        child.stderr!.off('data', onData)
        ok()
      }
      const onClose = () => {
        child.stderr!.off('data', onData)
        fail(new Error(`merge-stream exited before stderr matched ${re}:\n${stderr}`))
      }
      child.stderr!.on('data', onData)
      child.once('close', onClose)
    })
  return { child, done, untilStderr }
}

const verdict = (r: RunResult) =>
  JSON.parse(r.stdout.trim().split('\n').at(-1)!) as {
    status: string
    reason: string
    newSha: string
  }

/** A NON-ancestor process (like a merge-batch rolling cycle) holding the queue lock via the shared primitive. */
async function foreignHolder(
  t: TestCtx,
  env: NodeJS.ProcessEnv,
  lock: string,
  repo: string,
  landSha = '',
) {
  const src = `
    import { execFileSync } from 'node:child_process'
    const { acquireQueueLock } = await import(${JSON.stringify(QUEUE_MODULE)})
    const [lock, repo, landSha] = process.argv.slice(1)
    const held = acquireQueueLock(lock, 0)
    if (!held) process.exit(9)
    console.log('held')
    for await (const _ of process.stdin) { /* wait for EOF */ }
    if (landSha) execFileSync('git', ['update-ref', 'refs/heads/main', landSha], { cwd: repo })
    const at = Date.now()
    held.release()
    console.log('released ' + at)
  `
  const child = spawn(process.execPath, ['--input-type=module', '-e', src, lock, repo, landSha], {
    env,
    stdio: ['pipe', 'pipe', 'pipe'],
  })
  let stderr = ''
  child.stderr!.setEncoding('utf8').on('data', (d: string) => (stderr += d))
  const closed = once(child, 'close')
  t.after(async () => {
    child.kill('SIGKILL')
    await closed
  })
  const lines = createInterface({ input: child.stdout! })
  const iter = lines[Symbol.asyncIterator]()
  const first = await iter.next()
  if (first.value !== 'held') {
    const [code, signal] = await closed
    assert.fail(`foreign holder never held ${lock} (exit ${code ?? signal}): ${stderr}`)
  }
  return {
    async release() {
      child.stdin!.end()
      const line = String((await iter.next()).value)
      assert.match(line, /^released \d+$/)
      return Number(line.split(' ')[1])
    },
  }
}

async function waitFor(cond: () => boolean, ms: number) {
  const deadline = Date.now() + ms
  while (!cond()) {
    if (Date.now() > deadline) return false
    await new Promise(r => setTimeout(r, 25))
  }
  return true
}

describe('merge-stream.sh merge-train queue lock', { concurrency: true }, () => {
  test('holds the queue lock across gate + land without leaking it into the gate, then releases it', async t => {
    const { repo, git, env, lock, trace, lockFree } = makeRepo(t)
    const r = await start(repo, env, PROBE_GATE).done
    assert.equal(r.status, 0, r.stderr)
    assert.equal(verdict(r).status, 'PASS')
    assert.equal(git('rev-parse', 'main'), verdict(r).newSha)
    assert.match(trace()[0] ?? '', /^gate lock=held leak=no /)
    assert.ok(lockFree(), 'queue lock released after landing')
    assert.equal(existsSync(`${lock}.owner`), false, 'owner file removed on release')
  })

  test('serializes behind a live foreign holder that lands first: gates on the new base, no BASE_MOVED', async t => {
    const { repo, git, env, lock, trace, batchSha } = makeRepo(t)
    const holder = await foreignHolder(t, env, lock, repo, batchSha)
    const run = start(repo, env, PROBE_GATE)
    // Release only once merge-stream is provably blocked on the foreign holder (never after a fixed sleep:
    // under load merge-stream reaches the lock after the sleep, finds it free, and never waits).
    await run.untilStderr(WAITING_RE)
    assert.deepEqual(trace(), [], 'gate must not start while the queue lock is held elsewhere')
    const releasedAt = await holder.release()
    const r = await run.done
    assert.equal(r.status, 0, r.stderr)
    assert.equal(verdict(r).status, 'PASS')
    assert.doesNotMatch(r.stderr, /BASE_MOVED/)
    const lines = trace()
    assert.equal(lines.length, 1, 'exactly one gate run (no re-gate)')
    assert.ok(
      Number(lines[0]!.split('at=')[1]) >= releasedAt,
      'gate started only after the holder released',
    )
    // Throws (fails the test) unless the batch commit is an ancestor of the landed tip.
    git('merge-base', '--is-ancestor', batchSha, git('rev-parse', 'main'))
  })

  test('bounded wait: LOCK_TIMEOUT names the queue lock, the gate never runs, base untouched', async t => {
    const { repo, git, env, lock, baseSha, trace } = makeRepo(t)
    await foreignHolder(t, env, lock, repo)
    const r = await start(repo, { ...env, KOVO_MERGE_LOCK_WAIT_SEC: '1' }, PROBE_GATE).done
    assert.equal(r.status, 1, r.stderr)
    assert.equal(verdict(r).status, 'LOCK_TIMEOUT')
    assert.match(verdict(r).reason, /merge-train queue lock .*merge-queue\.lock not acquired/)
    assert.deepEqual(trace(), [])
    assert.equal(git('rev-parse', 'main'), baseSha)
  })

  test('releases on a failing gate and when merge-stream itself is SIGKILLed mid-gate', async t => {
    const { root, repo, git, env, lock, baseSha, lockFree } = makeRepo(t)
    const failed = await start(repo, env, 'exit 7').done
    assert.equal(failed.status, 7, failed.stderr)
    assert.equal(verdict(failed).status, 'GATE_FAILED')
    assert.ok(lockFree(), 'trap released the queue lock after a failing gate')
    assert.equal(existsSync(`${lock}.owner`), false)

    const gatePid = join(root, 'gate.pid')
    const killed = start(repo, env, `echo $$ > ${JSON.stringify(gatePid)}; exec sleep 10`)
    t.after(() => {
      if (existsSync(gatePid)) spawnSync('kill', ['-9', readFileSync(gatePid, 'utf8').trim()])
    })
    assert.ok(await waitFor(() => existsSync(gatePid), 5000), 'gate started')
    assert.equal(lockFree(), false, 'held while gating')
    const exited = once(killed.child, 'exit') // not 'close': the orphaned gate still holds the stdio pipes
    killed.child.kill('SIGKILL')
    await exited
    assert.ok(
      await waitFor(lockFree, 1500),
      'holder releases once merge-stream dies (orphaned gate never pins it)',
    )
    spawnSync('kill', ['-9', readFileSync(gatePid, 'utf8').trim()])
    await killed.done
    assert.equal(git('rev-parse', 'main'), baseSha)
  })
})
