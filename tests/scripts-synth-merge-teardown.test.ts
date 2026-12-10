/**
 * Handle teardown for the synth-LLM CLI and the merge-train scripts (hermetic real-process, < 5s):
 * - `synth-llm.ts` rejects a bad `--chaos-rate` / `--timeout-ms` before any listener starts, and a `serve` setup
 *   failure (forward port already bound) still closes the synth listener, so the CLI exits instead of hanging.
 * - `merge-stream.sh` interrupted while its queue-lock holder is still PENDING (blocked behind a foreign holder)
 *   kills that holder, removes its handshake file, and never stamps `.owner` with its dead pid.
 * - `opus-diff-review.mjs` on SIGTERM kills its detached reviewer process group before exiting, and the merge-batch
 *   review driver backstop TERM/KILLs the driver's whole group and resolves only after it closed.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawn, spawnSync, type ChildProcess } from 'node:child_process'
import { once } from 'node:events'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { createServer, type AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const SYNTH_CLI = join(REPO_ROOT, 'scripts/synth-llm.ts')
const MERGE_STREAM_SH = join(REPO_ROOT, 'scripts/merge-stream.sh')
const OPUS_REVIEW = join(REPO_ROOT, 'scripts/opus-diff-review.mjs')
const QUEUE_MODULE = pathToFileURL(join(REPO_ROOT, 'scripts/lib/merge-train-queue.mjs')).href
const { runReviewDriver } = (await import(pathToFileURL(OPUS_REVIEW).href)) as {
  runReviewDriver: (
    args: string[],
    o: { cwd: string; env: NodeJS.ProcessEnv; backstopMs: number; graceMs?: number },
  ) => Promise<{ code: number | null; out: string; reason?: string }>
}

type TestCtx = { after: (fn: () => void | Promise<void>) => void }

function tempRoot(t: TestCtx, prefix: string) {
  const root = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  return root
}

function collect(child: ChildProcess) {
  let stdout = ''
  let stderr = ''
  child.stdout?.setEncoding('utf8').on('data', (d: string) => (stdout += d))
  child.stderr?.setEncoding('utf8').on('data', (d: string) => (stderr += d))
  const done = new Promise<{ status: number | null; signal: string | null }>((ok, fail) => {
    child.on('error', fail)
    child.on('close', (status, signal) => ok({ status, signal }))
  })
  return { done, out: () => ({ stdout, stderr }) }
}

async function waitFor(cond: () => boolean, ms: number) {
  const deadline = Date.now() + ms
  while (!cond()) {
    if (Date.now() > deadline) return false
    await new Promise(r => setTimeout(r, 25))
  }
  return true
}

const alive = (pid: number) => {
  try {
    process.kill(pid, 0)
    return true
  } catch {
    return false
  }
}
const pgrep = (pattern: string) =>
  (spawnSync('pgrep', ['-f', pattern], { encoding: 'utf8' }).stdout ?? '')
    .split('\n')
    .filter(Boolean)

function runSynth(args: string[]) {
  const child = spawn(process.execPath, [SYNTH_CLI, ...args], {
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout: 8_000,
  })
  const c = collect(child)
  return c.done.then(r => ({ ...r, ...c.out() }))
}

describe('synth-llm.ts CLI teardown', { concurrency: true }, () => {
  test('invalid --chaos-rate is a usage error before any listener starts (no hang)', async () => {
    const r = await runSynth(['run', '--policy', 'ideal-oracle', '--chaos-rate', '5'])
    assert.equal(r.signal, null, 'exited by itself, not by the spawn timeout')
    assert.equal(r.status, 2, r.stderr)
    assert.match(r.stderr, /--chaos-rate must be in \[0, 1\]/)
  })

  test('invalid --timeout-ms is a usage error before any listener starts (no hang)', async () => {
    const r = await runSynth(['soak', '--seeds', '1', '--timeout-ms', '1.5'])
    assert.equal(r.signal, null)
    assert.equal(r.status, 2, r.stderr)
    assert.match(r.stderr, /--timeout-ms must be a non-negative integer/)
  })

  test('serve setup failure (forward port in use) closes the synth listener and exits', async t => {
    const blocker = createServer()
    await new Promise<void>(done => blocker.listen(0, '127.0.0.1', done))
    t.after(() => new Promise<void>(done => blocker.close(() => done())))
    const port = String((blocker.address() as AddressInfo).port)
    const r = await runSynth(['serve', '--policy', 'ideal-oracle', '--port', port])
    assert.equal(r.signal, null, 'exited by itself, not by the spawn timeout')
    assert.equal(r.status, 1, r.stderr)
    assert.match(r.stderr, /EADDRINUSE/)
    assert.equal(r.stdout, '', 'no serve card is emitted for a failed setup')
  })
})

describe('merge-stream.sh pending queue-lock holder', () => {
  test('SIGTERM while waiting kills the pending holder, removes $ready, never stamps .owner', async t => {
    const root = tempRoot(t, 'kovo-ms-pending-lock-')
    const repo = join(root, 'repo')
    const state = join(root, 'state')
    const tmp = join(root, 'tmp')
    mkdirSync(tmp)
    const git = (...args: string[]) => execFileSync('git', args, { cwd: repo, stdio: 'ignore' })
    execFileSync('git', ['init', '-q', '-b', 'main', repo])
    git('config', 'user.email', 'teardown-test@example.invalid')
    git('config', 'user.name', 'Teardown Tester')
    git('config', 'commit.gpgsign', 'false')
    writeFileSync(join(repo, 'base.txt'), 'base\n')
    git('add', '.')
    git('commit', '-q', '-m', 'initial')
    git('switch', '-q', '-c', 'feat/x')
    writeFileSync(join(repo, 'x.txt'), 'x\n')
    git('add', '.')
    git('commit', '-q', '-m', 'x: add x.txt')
    git('switch', '-q', '--detach', 'main')
    const lock = join(state, 'merge-queue.lock')
    mkdirSync(state)

    // A foreign (non-ancestor) holder keeps the queue lock for the whole test.
    const holderSrc = `
      const { acquireQueueLock } = await import(${JSON.stringify(QUEUE_MODULE)})
      const held = acquireQueueLock(process.argv[1], 0)
      if (!held) process.exit(9)
      console.log('held')
      for await (const _ of process.stdin) { /* hold until EOF */ }
      held.release()
    `
    const foreign = spawn(process.execPath, ['--input-type=module', '-e', holderSrc, lock], {
      stdio: ['pipe', 'pipe', 'inherit'],
    })
    const foreignClosed = once(foreign, 'close')
    t.after(async () => {
      foreign.kill('SIGKILL')
      await foreignClosed
    })
    await once(foreign.stdout!, 'data')

    const env: NodeJS.ProcessEnv = {
      ...process.env,
      TMPDIR: tmp,
      KOVO_GATE_STATE_DIR: state,
      KOVO_MERGE_WARM_SLOTS: '0',
      KOVO_NO_REMOTE_SYNC: '1',
      KOVO_MERGE_STREAM_VERBOSE: '1',
      KOVO_MERGE_LOCK_DIR: 'off',
      KOVO_SERIALIZE_MAIN_GATE: '1',
      KOVO_MERGE_LOCK_WAIT_SEC: '60',
      KOVO_TSC_CACHE_FILE: join(state, 'seed.tsbuildinfo'),
    }
    for (const k of ['KOVO_GATE_FULL', 'KOVO_MERGE_LOCK_HELD', 'KOVO_MAIN_GUARD_OVERRIDE'])
      delete env[k]
    const ms = spawn(
      'bash',
      [
        MERGE_STREAM_SH,
        'feat/x',
        '--base',
        'main',
        '--skip-ci-check',
        '--skip-kernel-review',
        '--json',
      ],
      { cwd: repo, env, stdio: ['ignore', 'pipe', 'pipe'], timeout: 15_000 },
    )
    const run = collect(ms)
    t.after(() => {
      ms.kill('SIGKILL')
      for (const pid of pgrep(`merge-queue-lock ${lock}`)) spawnSync('kill', ['-9', pid])
    })
    assert.ok(
      await waitFor(
        () => /waiting for merge lock \S+merge-queue\.lock/.test(run.out().stderr),
        5_000,
      ),
      `merge-stream reached the pending queue-lock wait\n${run.out().stderr}`,
    )
    const holders = pgrep(`merge-queue-lock ${lock}`)
    assert.equal(holders.length, 1, 'pending holder is running')
    const flockWaiters = spawnSync('pgrep', ['-P', holders[0]!], { encoding: 'utf8' }).stdout.split(
      '\n',
    )
    const pending = [...holders, ...flockWaiters.filter(Boolean)].map(Number)
    assert.ok(
      readdirSync(tmp).some(f => f.startsWith('kovo-queue-lock.')),
      'handshake file exists',
    )

    ms.kill('SIGTERM')
    await run.done
    assert.ok(
      await waitFor(() => !pending.some(alive), 1_500),
      'pending holder (and its flock) killed',
    )
    assert.deepEqual(
      readdirSync(tmp).filter(f => f.startsWith('kovo-queue-lock.')),
      [],
      '$ready removed',
    )
    // Once the foreign holder lets go, nobody may stamp .owner on behalf of the dead merge-stream.
    foreign.stdin!.end()
    await foreignClosed
    await new Promise(r => setTimeout(r, 300))
    const owner = existsSync(`${lock}.owner`) ? readFileSync(`${lock}.owner`, 'utf8') : ''
    assert.doesNotMatch(owner, new RegExp(`^pid=${ms.pid}\\n`))
    assert.equal(spawnSync('flock', ['-n', lock, 'true']).status, 0, 'queue lock is free')
  })
})

describe('opus review process groups', { concurrency: true }, () => {
  test('opus-diff-review.mjs SIGTERM kills the detached reviewer group before exiting', async t => {
    const root = tempRoot(t, 'kovo-opus-sigterm-')
    const repo = join(root, 'repo')
    const git = (...args: string[]) =>
      execFileSync('git', args, {
        cwd: repo,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
      })
    execFileSync('git', ['init', '-q', '-b', 'main', repo])
    git('config', 'user.email', 'teardown-test@example.invalid')
    git('config', 'user.name', 'Teardown Tester')
    git('config', 'commit.gpgsign', 'false')
    writeFileSync(join(repo, 'base.txt'), 'base\n')
    git('add', '.')
    git('commit', '-q', '-m', 'initial')
    const base = git('rev-parse', 'HEAD').trim()
    mkdirSync(join(repo, 'scripts'))
    writeFileSync(join(repo, 'scripts/tool.mjs'), 'export const x = 1\n')
    git('add', '.')
    git('commit', '-q', '-m', 'tool')
    const pidFile = join(root, 'reviewer.pid')
    const stub = `echo $$ > ${JSON.stringify(pidFile)}; exec sleep 30`
    const env: NodeJS.ProcessEnv = { ...process.env, KOVO_OPUS_REVIEW_CMD: stub }
    delete env.KOVO_OPUS_REVIEW_CACHE_DIR
    const queue = join(root, 'queue.json')
    const args = [OPUS_REVIEW, '--base', base, '--cwd', repo, '--queue-file', queue, '--json']
    const child = spawn(process.execPath, args, {
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: 10_000,
    })
    const run = collect(child)
    t.after(() => {
      if (existsSync(pidFile)) spawnSync('kill', ['-9', readFileSync(pidFile, 'utf8').trim()])
    })
    assert.ok(
      await waitFor(
        () => readFileSync(pidFile, { flag: 'a+', encoding: 'utf8' }).trim() !== '',
        5_000,
      ),
    )
    const reviewer = Number(readFileSync(pidFile, 'utf8').trim())
    assert.ok(alive(reviewer))
    child.kill('SIGTERM')
    const r = await run.done
    assert.equal(r.status, 143, run.out().stderr)
    assert.ok(await waitFor(() => !alive(reviewer), 1_000), 'reviewer group killed with the driver')
  })

  test('review driver backstop TERM/KILLs the whole group and resolves only after close', async t => {
    const root = tempRoot(t, 'kovo-review-driver-')
    const pidFile = join(root, 'grandchild.pid')
    // The driver ignores SIGTERM and forks a grandchild in its own group: both must die by SIGKILL to -pid.
    const src = `
      process.on('SIGTERM', () => {})
      const g = require('node:child_process').spawn('sleep', ['30'], { stdio: 'ignore' })
      require('node:fs').writeFileSync(process.argv[1], String(g.pid))
      setInterval(() => {}, 1000)
    `
    t.after(() => {
      if (existsSync(pidFile)) spawnSync('kill', ['-9', readFileSync(pidFile, 'utf8').trim()])
    })
    const started = Date.now()
    const r = await runReviewDriver(['-e', src, pidFile], {
      cwd: root,
      env: process.env,
      backstopMs: 300,
      graceMs: 200,
    })
    assert.equal(r.code, null)
    assert.equal(r.reason, 'review process exceeded its timeout grace')
    assert.ok(Date.now() - started >= 500, 'waited the grace before SIGKILL')
    const grandchild = Number(readFileSync(pidFile, 'utf8'))
    assert.ok(
      await waitFor(() => !alive(grandchild), 1_000),
      'grandchild in the driver group killed',
    )
  })
})
