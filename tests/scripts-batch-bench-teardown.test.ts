/**
 * Rung-1 (<5s) real-process teardown guards for the script harnesses that share
 * `scripts/lib/process-group-reaper.mts`: run-batch, run-babysitter, benchmark-agentic-matrix (via the
 * bound ProcessGroupSet it uses for cells), and run-micro-exercises remote shards. Every case spawns real
 * processes whose grandchild records its pid, then proves that grandchild is gone after abort / exit.
 */
import assert from 'node:assert/strict'
import type { ChildProcess } from 'node:child_process'
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { ProcessGroupSet } from '../scripts/lib/process-group-reaper.mts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const script = (rel: string): string => join(REPO_ROOT, 'scripts', rel)
const BOUND_MS = 15_000
const dirs: string[] = []
const groups = new ProcessGroupSet(200)
after(async () => {
  await groups.reapAll()
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

function tmp(): string {
  const d = mkdtempSync(join(tmpdir(), 'kovo-teardown-'))
  dirs.push(d)
  return d
}

function cleanEnv(extra: Record<string, string> = {}): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env, ...extra }
  delete env.NODE_TEST_CONTEXT // nested node never inherits the runner's test context
  return env
}

/** A shell grandchild that ignores SIGTERM (only SIGKILL escalation can reap it) and records its pid. */
const stubbornGrandchild = (pidFile: string): string =>
  `trap "" TERM; sleep 30 & echo $! > ${JSON.stringify(pidFile)}; wait`

function alive(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ESRCH') return false
    throw err
  }
}

async function until(cond: () => boolean, what: string, ms = 4_000): Promise<void> {
  const deadline = Date.now() + ms
  while (!cond()) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`)
    await new Promise(r => setTimeout(r, 20))
  }
}

const readPids = (file: string): number[] =>
  readFileSync(file, 'utf8').split('\n').filter(Boolean).map(Number)

async function assertReaped(file: string): Promise<void> {
  const pids = readPids(file)
  assert.ok(pids.length > 0, `${file} recorded a grandchild pid`)
  for (const pid of pids) await until(() => !alive(pid), `grandchild ${pid} reaped`)
}

interface Run {
  readonly child: ChildProcess
  readonly done: Promise<{ code: number | null; out: string; err: string }>
}

function run(args: readonly string[], env: Record<string, string> = {}, cwd = REPO_ROOT): Run {
  const child = groups.spawn(process.execPath, args, {
    cwd,
    env: cleanEnv(env),
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let out = ''
  let err = ''
  child.stdout.on('data', c => (out += c))
  child.stderr.on('data', c => (err += c))
  const bound = setTimeout(() => child.pid && process.kill(-child.pid, 'SIGKILL'), BOUND_MS)
  const done = new Promise<{ code: number | null; out: string; err: string }>(res =>
    child.on('close', code => {
      clearTimeout(bound)
      res({ code, out, err })
    }),
  )
  return { child, done }
}

describe('process-group-reaper (benchmark-agentic-matrix cell teardown primitive)', () => {
  const fixture = (dir: string, onReady: string): string => {
    const file = join(dir, 'fixture.mjs')
    const lib = pathToFileURL(script('lib/process-group-reaper.mts')).href
    const pidFile = join(dir, 'gc.pid')
    writeFileSync(
      file,
      `import { existsSync } from 'node:fs'
import { ProcessGroupSet } from ${JSON.stringify(lib)}
const groups = new ProcessGroupSet(200)
groups.bindProcessTeardown()
groups.spawn('bash', ['-c', ${JSON.stringify(stubbornGrandchild(pidFile))}], { stdio: 'ignore' })
const t = setInterval(() => {
  if (!existsSync(${JSON.stringify(pidFile)})) return
  clearInterval(t)
  ${onReady}
}, 10)
`,
    )
    return file
  }

  it('SIGTERM escalates to SIGKILL for a TERM-ignoring grandchild, then the host exits', async () => {
    const dir = tmp()
    const r = run([fixture(dir, "process.stdout.write('ready\\n')")])
    await until(() => existsSync(join(dir, 'gc.pid')), 'fixture ready')
    process.kill(r.child.pid!, 'SIGTERM')
    const { code } = await r.done
    assert.equal(code, 0, 'bound teardown replaced the default signal exit and drained cleanly')
    await assertReaped(join(dir, 'gc.pid'))
  })

  it('process.exit() (CellReaper / uncaught-exception path) SIGKILLs live groups synchronously', async () => {
    const dir = tmp()
    const r = run([fixture(dir, 'process.exit(7)')])
    const { code } = await r.done
    assert.equal(code, 7)
    await assertReaped(join(dir, 'gc.pid'))
  })
})

describe('run-batch', () => {
  it('reaps job and on-job-done hook stragglers at batch end (no 30s hook-drain hang)', async () => {
    const dir = tmp()
    const jobPid = join(dir, 'job.pid')
    const hookPid = join(dir, 'hook.pid')
    const started = Date.now()
    const r = run([
      script('run-batch.mjs'),
      '--pool',
      'off',
      '--log-dir',
      dir,
      '--job',
      `a=sleep 30 & echo $! > ${JSON.stringify(jobPid)}; exit 0`,
      '--on-job-done',
      `sleep 30 & echo $! > ${JSON.stringify(hookPid)}; exit 0`,
    ])
    const { code, err } = await r.done
    assert.equal(code, 0, err)
    checkPerfBudget({
      file: import.meta.filename,
      name: 'reaps-job-and-on-job-done',
      ms: Date.now() - started,
      budgetMs: 4_000,
    })
    await assertReaped(jobPid)
    await assertReaped(hookPid)
  })

  it('SIGTERM reaps a running job grandchild and exits 143', async () => {
    const dir = tmp()
    const jobPid = join(dir, 'job.pid')
    const r = run([
      script('run-batch.mjs'),
      '--pool',
      'off',
      '--log-dir',
      dir,
      '--job',
      `a=sleep 30 & echo $! > ${JSON.stringify(jobPid)}; wait`,
    ])
    await until(() => existsSync(jobPid), 'job grandchild started')
    process.kill(r.child.pid!, 'SIGTERM')
    const { code } = await r.done
    assert.equal(code, 143)
    await assertReaped(jobPid)
  })
})

describe('run-babysitter', () => {
  it('operator SIGTERM escalates to SIGKILL after --grace-ms on a TERM-ignoring run group', async () => {
    const dir = tmp()
    const pidFile = join(dir, 'gc.pid')
    const r = run(
      [
        script('run-babysitter.mjs'),
        '--out',
        join(dir, 'incident.json'),
        '--grace-ms',
        '200',
        '--babysit-cmd',
        'true',
        '--',
        'bash',
        '-c',
        stubbornGrandchild(pidFile),
      ],
      { KOVO_TMPDIR: dir },
    )
    await until(() => existsSync(pidFile), 'babysat grandchild started')
    process.kill(r.child.pid!, 'SIGTERM')
    const { code, err } = await r.done
    assert.notEqual(code, null, err)
    await assertReaped(pidFile)
  })
})

describe('run-micro-exercises --remote', () => {
  it('SIGTERM reaps the shard process group including the ssh grandchild', async () => {
    const dir = tmp()
    const pids = join(dir, 'ssh.pids')
    const ssh = join(dir, 'ssh')
    writeFileSync(ssh, `#!/usr/bin/env bash\nsleep 30 & echo $! >> ${JSON.stringify(pids)}\nwait\n`)
    chmodSync(ssh, 0o755)
    const r = run(
      [script('run-micro-exercises.ts'), '--remote', 'kovo-worker-1', '--only', 'ex5', '--no-llm'],
      {
        KOVO_SSH_BIN: ssh,
        KOVO_SCP_BIN: ssh,
        KOVO_COMPUTE_POOL: 'local,kovo-worker-1',
      },
    )
    await until(() => existsSync(pids), 'shard ssh started', 10_000)
    process.kill(r.child.pid!, 'SIGTERM')
    const { code, out, err } = await r.done
    assert.equal(code, 1, err)
    assert.match(out, /missing 1/, 'the reaped shard is scored missing, never silently dropped')
    await assertReaped(pids)
  })
})
