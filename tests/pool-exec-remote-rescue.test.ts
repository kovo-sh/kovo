/**
 * pool-exec remote SIGTERM rescue (S-P1-05), end to end against the real CLI:
 * `node scripts/pool-exec.mjs --node kovo-worker-1 -- <cmd>` leases through a loopback pool-daemon (127.0.0.1),
 * runs over a PATH-free ssh/scp shim (KOVO_SSH_BIN / KOVO_SCP_BIN executing the script locally with a fake remote
 * HOME), and is cancelled with SIGTERM while the remote command runs. The remote `bash -c` process group must get
 * SIGTERM (no orphan), its worktree and 0700 temp dir must be removed, the lease released, and the exit code 143.
 * Also pins the shared remote-script fragments (pool-remote-run.mts) in both pool-exec and pool-scheduler scripts.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
} from 'node:fs'
import { rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = async (rel: string) =>
  (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Record<string, any>
const daemonMod = await load('scripts/pool-daemon.mjs')
const execMod = await load('scripts/pool-exec.mjs')
const sched = await load('scripts/pool-scheduler.mjs')
const run = await load('scripts/lib/pool-remote-run.mts')
const jobLaunch = await load('scripts/lib/remote-job-launch.mts')
const { INFRA_FAULT_EXIT } = await load('scripts/lib/merge-infra-verdict.mts')

const roots: string[] = []
const stops: Array<() => Promise<void>> = []
after(async () => {
  for (const stop of stops) await stop().catch(() => undefined)
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
function tmp(prefix: string): string {
  const d = realpathSync(mkdtempSync(join(tmpdir(), prefix)))
  roots.push(d)
  return d
}
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    encoding: 'utf8',
  }).trim()

/** Fake ssh (runs the script locally with HOME=<remoteHome>) + fake scp (`host:path` -> path copy). */
function fakeSshScp(remoteHome: string) {
  const bin = tmp('kovo-pe-rescue-bin-')
  const argLoop =
    'while [ $# -gt 0 ]; do case "$1" in -o) shift 2 ;; --) shift; break ;; -*) shift ;; *) break ;; esac; done'
  const ssh = join(bin, 'ssh')
  const scp = join(bin, 'scp')
  writeFileSync(
    ssh,
    `#!/usr/bin/env bash\n${argLoop}\nshift\nHOME=${JSON.stringify(remoteHome)} exec /bin/sh -c "$*"\n`,
  )
  writeFileSync(scp, `#!/usr/bin/env bash\n${argLoop}\ncp "\${1#*:}" "\${2#*:}"\n`)
  chmodSync(ssh, 0o755)
  chmodSync(scp, 0o755)
  return { ssh, scp }
}

const GB = 1024 * 1024
const fakeNode = (name: string) => ({
  name,
  local: name === 'local',
  interactive: name === 'local',
  ...(name === 'local' ? {} : { host: name }),
  online: true,
  load1: 0,
  load5: 0,
  nproc: 32,
  memTotalKb: 92 * GB,
  memAvailKb: 80 * GB,
  hasClaude: true,
  hasDocker: true,
  hasKvm: true,
})

async function startDaemon(busyLocal = false) {
  // busyLocal: a saturated local host so `--node auto` places the job on kovo-worker-1.
  const busy = { load1: 64, load5: 64, memAvailKb: 1 * GB }
  const nodes = [{ ...fakeNode('local'), ...(busyLocal ? busy : {}) }, fakeNode('kovo-worker-1')]
  const daemon = daemonMod.createPoolDaemonServer({
    port: 0,
    probeCacheMs: 0,
    sweepIntervalMs: 0,
    loadConfig: () =>
      nodes.map(n => ({ name: n.name, local: n.local, interactive: n.interactive, host: n.host })),
    probe: async () => ({ probedAt: Date.now(), nodes }),
  })
  const info = await daemon.start()
  stops.push(() => daemon.stop())
  return info as { port: number; baseUrl: string }
}

describe('pool-exec: SIGTERM cancels the remote command cleanly (remote rescue)', () => {
  it('real CLI: SIGTERM -> remote process group TERMed, worktree + temp dir removed, lease released, exit 143', async t => {
    const root = tmp('kovo-pe-rescue-')
    const local = join(root, 'local')
    mkdirSync(local)
    git(local, 'init', '-q', '-b', 'main')
    git(local, 'config', 'core.hooksPath', '/dev/null')
    writeFileSync(join(local, 'README.md'), 'x\n')
    git(local, 'add', '-A')
    git(local, 'commit', '-q', '-m', 'init')
    const remoteHome = join(root, 'remote-home')
    const remoteRepo = join(remoteHome, 'guardian-lab', 'repo')
    mkdirSync(dirname(remoteRepo), { recursive: true })
    execFileSync('git', ['clone', '-q', local, remoteRepo])
    const remoteTmpRoot = join(remoteHome, 'tmp')
    const marker = join(root, 'remote-got-term')
    const info = await startDaemon()
    const { ssh, scp } = fakeSshScp(remoteHome)

    // The remote command records its own TERM, then idles; without the rescue it would outlive pool-exec by 30s.
    const cmd = `trap 'echo TERM > ${marker}; exit 143' TERM; echo REMOTE_READY; sleep 30 & wait`
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      CI: '',
      KOVO_POOL_DAEMON_PORT: String(info.port),
    }
    Object.assign(env, { KOVO_SSH_BIN: ssh, KOVO_SCP_BIN: scp, KOVO_TMPDIR: remoteTmpRoot })
    const args = ['--node', 'kovo-worker-1', '--remote-repo', '~/guardian-lab/repo', '--no-dirty']
    // Own process group (spawnDisposable): t.after kills any leftover; the SIGTERM below targets pool-exec alone.
    const { child } = spawnDisposable(
      t,
      process.execPath,
      [join(REPO_ROOT, 'scripts/pool-exec.mjs'), ...args, '--', cmd],
      {
        cwd: local,
        env,
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    )
    let out = ''
    let err = ''
    child.stderr?.on('data', c => (err += String(c)))
    child.stdout?.on('data', c => {
      out += String(c)
      if (out.includes('REMOTE_READY') && child.exitCode === null) child.kill('SIGTERM')
    })
    const killer = setTimeout(() => child.kill('SIGKILL'), 20_000)
    const [code, sig] = await new Promise<[number | null, string | null]>(r =>
      child.on('close', (c, s) => r([c, s])),
    )
    clearTimeout(killer)

    assert.equal(sig, null, `pool-exec handled SIGTERM instead of dying: ${err}`)
    assert.equal(code, 143, `stdout=${out}\nstderr=${err}`)
    assert.match(err, /REMOTE_RESCUE signal=SIGTERM/)
    assert.equal(
      readFileSync(marker, 'utf8').trim(),
      'TERM',
      'the remote bash -c group received SIGTERM',
    )
    assert.deepEqual(
      readdirSync(remoteTmpRoot).filter(n => n.startsWith('kovo-remote-')),
      [],
      'remote tmp removed',
    )
    assert.equal(
      git(remoteRepo, 'worktree', 'list').split('\n').length,
      1,
      'remote worktree removed',
    )
    const status = (await (await fetch(`${info.baseUrl}/status`)).json()) as { leases: unknown[] }
    assert.deepEqual(status.leases, [], 'the placement lease is released after the rescue')
  })

  it('real CLI: a group SIGTERM during the pre-stream scp fails closed (143), never re-runs the job locally', async t => {
    const root = tmp('kovo-pe-prestream-')
    const local = join(root, 'local')
    mkdirSync(local)
    git(local, 'init', '-q', '-b', 'main')
    git(local, 'config', 'core.hooksPath', '/dev/null')
    writeFileSync(join(local, 'README.md'), 'x\n')
    git(local, 'add', '-A')
    git(local, 'commit', '-q', '-m', 'init')
    const remoteHome = join(root, 'remote-home')
    const remoteRepo = join(remoteHome, 'guardian-lab', 'repo')
    mkdirSync(dirname(remoteRepo), { recursive: true })
    execFileSync('git', ['clone', '-q', local, remoteRepo])
    writeFileSync(join(local, 'README.md'), 'dirty\n') // forces the dirty-patch scp before the stream
    const info = await startDaemon(true)
    const { ssh } = fakeSshScp(remoteHome)
    // The scp shim blocks in pool-exec's process group until the caller's group-wide SIGTERM kills it.
    const scpStarted = join(root, 'scp-started')
    const scp = join(root, 'scp-blocking')
    writeFileSync(scp, `#!/usr/bin/env bash\ntouch ${JSON.stringify(scpStarted)}\nexec sleep 30\n`)
    chmodSync(scp, 0o755)
    const ranLocally = join(root, 'ran-locally')
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      CI: '',
      KOVO_POOL_DAEMON_PORT: String(info.port),
    }
    Object.assign(env, {
      KOVO_SSH_BIN: ssh,
      KOVO_SCP_BIN: scp,
      KOVO_TMPDIR: join(remoteHome, 'tmp'),
    })
    Object.assign(env, { KOVO_POOL_LEASES_OFF: '1' })
    const args = [
      '--node',
      'auto',
      '--remote-repo',
      '~/guardian-lab/repo',
      '--',
      `touch ${ranLocally}`,
    ]
    const { child } = spawnDisposable(
      t,
      process.execPath,
      [join(REPO_ROOT, 'scripts/pool-exec.mjs'), ...args],
      {
        cwd: local,
        env,
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    )
    let err = ''
    child.stderr?.on('data', c => (err += String(c)))
    const poll = setInterval(() => {
      if (!existsSync(scpStarted) || child.exitCode !== null) return
      clearInterval(poll)
      process.kill(-child.pid!, 'SIGTERM') // group-wide: pool-exec AND its scp child (Ctrl-C / group timeout kill)
    }, 20)
    const killer = setTimeout(() => child.kill('SIGKILL'), 20_000)
    const [code, sig] = await new Promise<[number | null, string | null]>(r =>
      child.on('close', (c, s) => r([c, s])),
    )
    clearTimeout(killer)
    clearInterval(poll)

    assert.ok(existsSync(scpStarted), `the job was placed remotely and reached the scp: ${err}`)
    assert.equal(sig, null, `pool-exec handled SIGTERM instead of dying: ${err}`)
    assert.equal(code, 143, err)
    assert.equal(
      existsSync(ranLocally),
      false,
      'a cancelled job never falls back to a local re-run',
    )
    assert.doesNotMatch(err, /falling back to local/)
    const status = (await (await fetch(`${info.baseUrl}/status`)).json()) as { leases: unknown[] }
    assert.deepEqual(status.leases, [], 'the placement lease is released after the cancel')
  })

  it('remote exec + job scripts share the process-group runner, teardown and node_modules fragments', () => {
    const exec = execMod.buildRemoteExecScript({
      remoteTmp: '/r/tmp/kovo-remote-x',
      runId: 'r1',
      sha: 'a'.repeat(40),
      commandShell: 'true',
      poolEnv: { KOVO_POOL_NODE: 'kovo-worker-1', KOVO_POOL_JOB_KIND: 'worker-gate' },
    })
    const job = sched.buildRemoteJobScript({
      remoteTmp: '/r/tmp/kovo-remote-x',
      runId: 'r1',
      baseSha: 'a'.repeat(40),
      cmd: 'true',
    })
    const group = (cmd: string) =>
      run.remoteProcessGroupRunLines(cmd, sched.REMOTE_RESCUE_KIT.cmdPidLine).join('\n')
    // The job script runs its cmd from a remote file (the brief never rides an exec argument).
    const jobCmd = jobLaunch.remoteJobCmdLaunch('true', '/r/tmp/kovo-remote-x').launch
    for (const [script, cmd] of [
      [exec, 'true'],
      [job, jobCmd],
    ]) {
      assert.ok(script.includes(group(cmd)), 'CMD_PID recorded for the SIGTERM rescue')
      assert.ok(
        script.includes(run.remoteWorktreeLifecycle(INFRA_FAULT_EXIT)),
        'flock-serialised worktree lifecycle',
      )
      assert.ok(script.includes(run.remoteWorktreeCleanupLines(INFRA_FAULT_EXIT).join('\n')))
      assert.ok(script.includes(run.REMOTE_WORKTREE_DEPS_LINES.join('\n')))
    }
    // Remote scripts run under the host /bin/sh (dash on Debian/Ubuntu): `kill -TERM -- -PGID` is "Illegal number"
    // there, so the group kill silently degrades to the leader and orphans hold the ssh stream open.
    const signal = sched.REMOTE_RESCUE_KIT.signalScript('/r/tmp/kovo-remote-x')
    for (const script of [exec, job, signal]) {
      assert.doesNotMatch(script, /\bkill -[A-Z0-9]+ --/, 'POSIX `kill -s SIG --` only')
      assert.match(script, /\bkill -s TERM -- "-\$/, 'remote group SIGTERM is dash-portable')
    }
    assert.equal(
      run.signalExitCode('SIGSEGV'),
      139,
      'a crashed stream is not reported as a SIGTERM (143)',
    )
    assert.equal(run.signalExitCode('SIGTERM'), 143)
  })
})
