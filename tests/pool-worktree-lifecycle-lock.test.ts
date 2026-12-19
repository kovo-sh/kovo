/**
 * One flock-serialised worktree lifecycle per pool node repo (pmr-d8392a8da622). pool-scheduler's locked
 * `remote_worktree add` deletes admin dirs without `commondir`, which an in-flight unlocked `git worktree add`
 * always has for a moment; so every pool path that mutates the node repo's worktrees must hold the same lock.
 *   - real process: `pool-exec --node <remote>` (loopback daemon + ssh/scp shim) waits for a held
 *     `kovo-worktree.lock` before it repairs, adds, and runs, and its teardown goes through the lock;
 *   - real process: its teardown SIGKILLs a leftover (own session, cwd under the worktree) before removing it;
 *   - static: no pool remote-script source runs `git worktree add|remove|prune` outside pool-remote-run.mts.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { chmodSync, closeSync, existsSync, mkdirSync, mkdtempSync, openSync } from 'node:fs'
import { readdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const daemonMod = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/pool-daemon.mjs')).href
)) as Record<string, any>

const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    encoding: 'utf8',
  }).trim()

function holdLock(path: string) {
  const fd = openSync(path, 'a')
  try {
    // The parent keeps the same open file description after flock exits.
    execFileSync('flock', ['-n', '3'], { stdio: ['ignore', 'ignore', 'inherit', fd] })
    return () => closeSync(fd)
  } catch (err) {
    closeSync(fd)
    throw err
  }
}

/**
 * Resolves once `count` blocked flock waiters on `path` are queued in /proc/locks (`N: -> FLOCK ... <maj>:<min>:<ino>`
 * rows; matched by inode, since a btrfs stat dev differs from the superblock dev /proc/locks prints).
 */
async function waitForLockWaiters(path: string, count: number, timeoutMs: number) {
  const ino = String(statSync(path).ino)
  const deadline = Date.now() + timeoutMs
  const waiting = () =>
    readFileSync('/proc/locks', 'utf8')
      .split('\n')
      .map(line => line.trim().split(/\s+/))
      .filter(f => f[1] === '->' && f[2] === 'FLOCK' && f[6]?.split(':')[2] === ino).length
  for (let seen = waiting(); seen < count; seen = waiting()) {
    assert.ok(
      Date.now() < deadline,
      `${seen}/${count} flock waiters on ${path} after ${timeoutMs}ms`,
    )
    await delay(10)
  }
}

const node = (name: string) => ({
  name,
  local: name === 'local',
  interactive: name === 'local',
  ...(name === 'local' ? {} : { host: name }),
  online: true,
  load1: 0,
  load5: 0,
  nproc: 32,
  memTotalKb: 92 * 1024 * 1024,
  memAvailKb: 80 * 1024 * 1024,
  hasClaude: true,
  hasDocker: true,
  hasKvm: true,
})

/** A loopback pool daemon + a local repo cloned as the "remote" node repo + ssh/scp shims running on this host. */
async function poolExecFixture(t: TestContext) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-wt-lock-')))
  const nodes = [node('local'), node('kovo-worker-1')]
  const daemon = daemonMod.createPoolDaemonServer({
    port: 0,
    probeCacheMs: 0,
    sweepIntervalMs: 0,
    loadConfig: () =>
      nodes.map(n => ({ name: n.name, local: n.local, interactive: n.interactive, host: n.host })),
    probe: async () => ({ probedAt: Date.now(), nodes }),
  })
  const info = (await daemon.start()) as { port: number }
  t.after(async () => {
    await daemon.stop()
    rmSync(root, { recursive: true, force: true })
  })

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
  // An admin dir an interrupted add left behind (no commondir): only the locked repair may remove it.
  const broken = join(remoteRepo, '.git', 'worktrees', 'interrupted')
  mkdirSync(broken, { recursive: true })
  writeFileSync(join(broken, 'locked'), 'initializing')

  const bin = join(root, 'bin')
  mkdirSync(bin)
  const argLoop =
    'while [ $# -gt 0 ]; do case "$1" in -o) shift 2 ;; --) shift; break ;; -*) shift ;; *) break ;; esac; done'
  writeFileSync(
    join(bin, 'ssh'),
    `#!/bin/sh\n${argLoop}\nshift\nHOME=${JSON.stringify(remoteHome)} exec /bin/sh -c "$*"\n`,
  )
  writeFileSync(join(bin, 'scp'), `#!/bin/sh\n${argLoop}\ncp "\${1#*:}" "\${2#*:}"\n`)
  chmodSync(join(bin, 'ssh'), 0o755)
  chmodSync(join(bin, 'scp'), 0o755)

  const runPoolExec = (cmd: string) =>
    spawnDisposable(
      t,
      process.execPath,
      [
        join(REPO_ROOT, 'scripts/pool-exec.mjs'),
        '--node',
        'kovo-worker-1',
        '--remote-repo',
        '~/guardian-lab/repo',
        '--no-dirty',
        '--',
        cmd,
      ],
      {
        cwd: local,
        env: {
          ...process.env,
          CI: '',
          KOVO_POOL_DAEMON_PORT: String(info.port),
          KOVO_SSH_BIN: join(bin, 'ssh'),
          KOVO_SCP_BIN: join(bin, 'scp'),
          KOVO_TMPDIR: join(remoteHome, 'tmp'),
        },
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    ).child
  return { root, remoteRepo, broken, runPoolExec }
}

test('pool-exec remote add, repair, and teardown wait for the shared worktree lock', async t => {
  const { root, remoteRepo, broken, runPoolExec } = await poolExecFixture(t)
  const started = join(root, 'started')
  const finish = join(root, 'finish')
  const exiting = join(root, 'exiting')
  const cmd = `pwd -P > ${started}; while [ ! -e ${finish} ]; do sleep .02; done; touch ${exiting}`
  const lock = join(remoteRepo, '.git', 'kovo-worktree.lock')
  let unlock = holdLock(lock)
  t.after(() => unlock())
  const child = runPoolExec(cmd)
  let err = ''
  child.stderr?.on('data', c => (err += String(c)))
  const closed = new Promise<number | null>(r => child.on('close', c => r(c)))
  const waitFor = async (path: string) => {
    const signal = AbortSignal.timeout(3000)
    while (!existsSync(path)) await delay(10, undefined, { signal })
  }

  try {
    // The repair + add is queued on the held lock (budget: 5x the fixed 800ms wait this replaced).
    await waitForLockWaiters(lock, 1, 4000)
    assert.equal(existsSync(started), false, `add waits for the lock: ${err}`)
    assert.equal(existsSync(broken), true, 'repair waits for the lock')

    unlock()
    unlock = () => {}
    await waitFor(started)
    assert.equal(existsSync(broken), false, 'repair ran under the lock before the add')
    const wt = readFileSync(started, 'utf8').trim()
    assert.ok(
      existsSync(join(wt, '.git')),
      'the command runs in its own worktree without holding the lock',
    )

    unlock = holdLock(lock)
    writeFileSync(finish, '')
    await waitFor(exiting)
    await waitForLockWaiters(lock, 1, 1000)
    assert.equal(existsSync(wt), true, 'teardown waits for the lock')
  } finally {
    unlock()
    unlock = () => {}
    writeFileSync(finish, '')
  }
  assert.equal(await closed, 0, err)
  const admin = join(remoteRepo, '.git', 'worktrees')
  assert.deepEqual(existsSync(admin) ? readdirSync(admin) : [], [], 'worktree removed + pruned')
})

/** A pid counts as gone once it no longer exists or is a zombie awaiting its reaper. */
function processGone(pid: number): boolean {
  try {
    return readFileSync(`/proc/${pid}/stat`, 'utf8')
      .replace(/^.*\) /s, '')
      .startsWith('Z')
  } catch {
    return true
  }
}

test('pool-exec teardown SIGKILLs a leftover in its own session whose cwd is under the worktree', async t => {
  const { root, remoteRepo, runPoolExec } = await poolExecFixture(t)
  const pidFile = join(root, 'leftover.pid')
  // Its own session + process group (setsid), reparented once the command exits: no group / tree kill reaches it.
  const leftover = `echo $$ > ${pidFile}; exec sleep 600`
  const cmd = `{ mkdir -p sub && cd sub && exec setsid sh -c '${leftover}'; } </dev/null >/dev/null 2>&1 &
    while [ ! -s ${pidFile} ]; do sleep .02; done`
  const child = runPoolExec(cmd)
  let err = ''
  child.stderr?.on('data', c => (err += String(c)))
  const code = await new Promise<number | null>(r => child.on('close', c => r(c)))
  const pid = Number(readFileSync(pidFile, 'utf8').trim())
  t.after(() => {
    if (!processGone(pid)) process.kill(pid, 'SIGKILL')
  })
  assert.equal(code, 0, err)
  assert.ok(Number.isInteger(pid) && pid > 1, `leftover pid recorded: ${pid}`)
  // SIGKILL is delivered before teardown returns; only init's reaping may lag.
  const deadline = Date.now() + 2000
  while (!processGone(pid) && Date.now() < deadline) await delay(10)
  assert.equal(processGone(pid), true, `leftover ${pid} still runs after teardown: ${err}`)
  assert.match(err, /worktree cleanup: SIGKILLed [1-9][0-9]* process\(es\) in /)
  const admin = join(remoteRepo, '.git', 'worktrees')
  assert.deepEqual(existsSync(admin) ? readdirSync(admin) : [], [], 'worktree removed + pruned')
})

test('pool remote-script sources never run git worktree add/remove/prune outside the locked lifecycle', () => {
  for (const rel of [
    'scripts/pool-exec.mjs',
    'scripts/pool-scheduler.mjs',
    'scripts/lib/opus-diff-review-remote.mts',
  ]) {
    const src = readFileSync(join(REPO_ROOT, rel), 'utf8')
    assert.doesNotMatch(
      src,
      /git\b[^\n`']*\bworktree (?:add|remove|prune)\b/,
      `${rel} must use remote_worktree`,
    )
    assert.match(
      src,
      /remoteWorktreeLifecycle\(/,
      `${rel} defines remote_worktree from pool-remote-run.mts`,
    )
  }
})
