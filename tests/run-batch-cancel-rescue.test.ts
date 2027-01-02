/**
 * Cancelling a batch (SIGTERM / SIGINT) gives every running job the same time to save its work as a job timeout:
 * a remote-bundle job finishes its rescue and its commits are pulled back, a local Claude worker checkpoints, and
 * any other job still dies after the short flat grace.
 *
 *  - real process: `run-batch.mjs` -> real `pool-scheduler.mjs remote-exec` over `ssh` / `scp` shims that run the
 *    "remote" side on this host. The remote worker needs longer than the flat grace to commit after SIGTERM.
 *  - in process (short flat grace): the same remote job cancelled during its timeout rescue, a local Claude worker,
 *    and a job of another kind that ignores SIGTERM.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { EventEmitter } from 'node:events'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { KILL_GRACE_MS } from '../scripts/lib/run-batch-args.mts'
import { spawnDisposable } from './helpers/disposable.ts'
import { IDLE_PROBE, probeFixture } from './helpers/pool-probe-fixture.ts'

type Job = { name: string; exit: number | null; state: string; timedOut?: boolean; logPath: string }
const { runBatch, parseArgs } = (await import('../scripts/run-batch.mjs' as string)) as {
  parseArgs(argv: string[], io: { env: NodeJS.ProcessEnv }): object
  runBatch(opts: object, deps: object): Promise<{ exitCode: number; jobs: Job[] }>
}

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const NODE = 'kovo-test-a'
const BRANCH = 'agents/cancelled'
const FLAT_GRACE_MS = 200
const IDLE_NODE = {
  ...{ name: NODE, host: NODE, online: true, load1: 0, load5: 0, nproc: 64 },
  ...{ memTotalGb: 256, memAvailGb: 256, diskFreeGb: 500, containers: 0 },
  ...{ hasClaude: true, hasDocker: true, hasKvm: true },
}

function git(cwd: string, ...args: string[]): string {
  const r = spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    cwd,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}

async function until(what: string, ok: () => boolean, log: () => string): Promise<void> {
  const deadline = Date.now() + 20_000
  while (!ok()) {
    assert.ok(Date.now() < deadline, `timed out waiting for ${what}\n${log()}`)
    await new Promise(r => setTimeout(r, 20))
  }
}

function scratch(t: TestContext) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-rb-cancel-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: dir,
    KOVO_STATE_DIR: join(dir, 'state'),
    KOVO_TMPDIR: join(dir, 'tmp'),
    KOVO_POOL_LEASES_PATH: join(dir, 'leases.json'),
    KOVO_POOL_EVENTS_PATH: join(dir, 'pool-events.jsonl'),
  }
  delete env.NODE_TEST_CONTEXT
  return { dir, env, started: join(dir, 'started') }
}

/** A remote-bundle job whose worker, on SIGTERM, takes `saveSec` to commit its work. */
function remoteRig(t: TestContext, saveSec: number) {
  const { dir, env, started } = scratch(t)
  const local = join(dir, 'local')
  mkdirSync(local)
  git(local, 'init', '-q', '-b', 'main')
  symlinkSync(join(ROOT, 'scripts'), join(local, 'scripts'))
  git(local, 'add', '-A')
  git(local, 'commit', '-qm', 'base')
  const remote = join(dir, 'remote-repo')
  git(dir, 'clone', '-q', local, remote)
  const ssh = join(dir, 'ssh')
  const scp = join(dir, 'scp')
  const skip = 'while [ "$1" != -- ]; do shift; done'
  writeFileSync(ssh, `#!/bin/sh\n${skip}\nshift 2\nexec sh -c "$*"\n`)
  const strip = (n: number) => `"\${${n}#${NODE}:}"`
  writeFileSync(scp, `#!/bin/sh\n${skip}\nshift\nexec cp ${strip(1)} ${strip(2)}\n`)
  chmodSync(ssh, 0o755)
  chmodSync(scp, 0o755)
  Object.assign(env, {
    KOVO_TSC_CACHE_FILE: join(dir, 'no-seed'),
    KOVO_STRICT_CACHE_FILE: join(dir, 'no-strict-seed'),
    KOVO_COMPUTE_POOL: JSON.stringify({
      nodes: [
        { name: 'local', disabled: true },
        { name: NODE, repoDir: remote },
      ],
    }),
    KOVO_POOL_PROBE_FIXTURE: probeFixture({ [NODE]: IDLE_PROBE }),
    KOVO_POOL_OFF: '',
    KOVO_SSH_BIN: ssh,
    KOVO_SCP_BIN: scp,
  })
  const save = [
    `sleep ${saveSec}`,
    'echo saved > saved.txt',
    'git add saved.txt',
    'git -c user.name=t -c user.email=t@t commit -qm saved',
    'exit 143',
  ].join('; ')
  const jobs = join(dir, 'jobs.json')
  const cmd = `trap '${save}' TERM; : > '${started}'; while :; do sleep 0.1; done`
  const job = { name: 'worker', cmd, cwd: local, remoteBundle: true, remoteBranch: BRANCH }
  writeFileSync(jobs, JSON.stringify([job]))
  const args = ['--pool', 'remote', '--jobs-file', jobs, '--log-dir', join(dir, 'logs')]
  const pulledBack = () =>
    spawnSync('git', ['show', `${BRANCH}:saved.txt`], { cwd: local, encoding: 'utf8' }).stdout
  return { local, env, started, args, pulledBack }
}

/** One in-process batch with a short flat grace; `signals` cancels it. */
function inProcess(env: NodeJS.ProcessEnv, args: string[]) {
  const signals = new EventEmitter()
  let err = ''
  const stderr = { write: (c: string) => ((err += c), true) }
  const done = runBatch(parseArgs(args, { env }), {
    ...{ env, stderr, stdout: { write: () => true } },
    ...{ signalTarget: signals, killGraceMs: FLAT_GRACE_MS },
    ...{ poolNodes: [{ name: NODE, host: NODE }], localDisabled: async () => true },
    probePool: async () => ({ nodes: [IDLE_NODE] }),
  })
  return { signals, done, err: () => err }
}

test('real process: SIGTERM on the batch waits for the remote rescue and pulls its commits back', async t => {
  const rig = remoteRig(t, KILL_GRACE_MS / 1000 + 0.5)
  const { child } = spawnDisposable(
    t,
    process.execPath,
    [join(ROOT, 'scripts/run-batch.mjs'), ...rig.args],
    { cwd: rig.local, env: rig.env, stdio: ['ignore', 'pipe', 'pipe'] },
  )
  let out = ''
  child.stdout?.on('data', c => (out += c))
  child.stderr?.on('data', c => (out += c))
  const closed = new Promise<number | null>(r => child.on('close', r))
  await until(
    'the remote worker',
    () => existsSync(rig.started),
    () => out,
  )
  child.kill('SIGTERM')
  assert.equal(await closed, 143, out)
  assert.equal(rig.pulledBack(), 'saved\n', out)
  assert.match(out, /SIGTERM: waiting up to 150s for running jobs to save work: worker/)
})

test('a batch cancelled during a timeout rescue does not cut that rescue short', async t => {
  const rig = remoteRig(t, 1)
  const batch = inProcess(rig.env, [...rig.args, '--job-timeout-sec', '3'])
  const log = () => batch.err()
  await until('the remote worker', () => existsSync(rig.started), log)
  const { logDir } = parseArgs(rig.args, { env: rig.env }) as { logDir: string }
  const jobLog = () =>
    spawnSync('sh', ['-c', 'cat "$1"/*.log', 'sh', logDir], { encoding: 'utf8' }).stdout
  await until('the timeout rescue', () => /REMOTE_RESCUE signal=/.test(jobLog()), jobLog)
  batch.signals.emit('SIGTERM')
  const { exitCode } = await batch.done
  assert.equal(exitCode, 143)
  assert.doesNotMatch(jobLog(), /REMOTE_RESCUE_KILL_STREAM/)
  assert.equal(rig.pulledBack(), 'saved\n', jobLog())
})

for (const { kind, saves } of [
  { kind: 'coding-worker', saves: true },
  { kind: 'generic', saves: false },
])
  test(`cancelled local ${kind} job: ${saves ? 'checkpoints before it ends' : 'is killed after the flat grace'}`, async t => {
    const { dir, env, started } = scratch(t)
    const saved = join(dir, 'saved')
    const jobs = join(dir, 'jobs.json')
    const cmd = `trap 'sleep 1; echo saved > "${saved}"; exit 0' TERM; : > '${started}'; while :; do sleep 0.1; done`
    writeFileSync(jobs, JSON.stringify([{ name: 'job', kind, cmd }]))
    const args = ['--pool', 'off', '--jobs-file', jobs, '--log-dir', join(dir, 'logs')]
    const batch = inProcess(env, args)
    await until('the job', () => existsSync(started), batch.err)
    batch.signals.emit('SIGINT')
    const { exitCode, jobs: rows } = await batch.done
    assert.equal(exitCode, 130)
    assert.equal(rows[0]?.state, 'killed')
    if (saves) assert.equal(readFileSync(saved, 'utf8'), 'saved\n')
    else assert.equal(existsSync(saved), false)
  })
