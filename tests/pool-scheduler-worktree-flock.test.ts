import assert from 'node:assert/strict'
import { execFile, execFileSync } from 'node:child_process'
import {
  closeSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { promisify } from 'node:util'
import { fileURLToPath } from 'node:url'

const root = dirname(dirname(fileURLToPath(import.meta.url)))
const scheduler = join(root, 'scripts/pool-scheduler.mjs')
const exec = promisify(execFile)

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

async function waitForFiles(paths: string[]) {
  const signal = AbortSignal.timeout(1500)
  while (!paths.every(path => existsSync(path))) await delay(10, undefined, { signal })
}

test('remote gate and job serialize repair, worktree creation, and teardown', async t => {
  const dir = mkdtempSync(join(root, '.test-pool-worktree-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'remote-main')
  const tmp = join(dir, 'tmp')
  const git = (...args: string[]) =>
    execFileSync('git', args, {
      cwd: repo,
      encoding: 'utf8',
      env: { ...process.env, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null' },
    }).trim()
  mkdirSync(repo)
  git('init', '-q', '-b', 'main')
  git('config', 'core.hooksPath', '/dev/null')
  const tree = git('hash-object', '-w', '-t', 'tree', '/dev/null')
  const sha = git(
    '-c',
    'user.name=Test',
    '-c',
    'user.email=test@example.test',
    'commit-tree',
    tree,
    '-m',
    'fixture',
  )
  git('update-ref', 'HEAD', sha)
  const healthy = join(dir, 'healthy')
  git('worktree', 'add', '--quiet', '--detach', healthy, sha)

  const admin = join(repo, '.git/worktrees')
  const broken = ['missing-commondir', 'empty-commondir'].map(name => join(admin, name))
  for (const path of broken) {
    mkdirSync(path)
    // Git leaves this marker behind if an add is interrupted during initialization.
    writeFileSync(join(path, 'locked'), 'initializing')
  }
  writeFileSync(join(broken[1], 'commondir'), '')
  // A valid commondir with no gitdir is Git's job to prune.
  const stale = join(admin, 'stale')
  mkdirSync(stale)
  writeFileSync(join(stale, 'commondir'), '../..\n')

  const ssh = join(dir, 'ssh')
  writeFileSync(
    ssh,
    `#!/bin/sh
set -eu
while [ "$1" = -o ]; do shift 2; done
shift 2
case "$1" in
  # remote-gate (\`sh -s\`) and remote-exec (a bootstrap argv): the script itself arrives on stdin (captured, replayed).
  'sh -s'|f=*) cat > "$SENT_SCRIPT.in"; cp "$SENT_SCRIPT.in" "$SENT_SCRIPT.tmp"; mv "$SENT_SCRIPT.tmp" "$SENT_SCRIPT"
    exec /bin/sh -c "$1" < "$SENT_SCRIPT.in";;
esac
exec /bin/sh -c "$1"
`,
    { mode: 0o700 },
  )

  const lock = join(repo, '.git/kovo-worktree.lock')
  const modes = ['remote-gate', 'remote-exec']
  const markers = (suffix: string) => modes.map(mode => join(dir, mode + suffix))
  const sent = markers('.sh')
  const started = markers('.started')
  const exiting = markers('.exiting')
  let unlock = holdLock(lock)
  const runs = Promise.allSettled(
    modes.map((mode, i) =>
      exec(
        process.execPath,
        [
          scheduler,
          mode,
          '--host',
          'loopback',
          '--repo',
          repo,
          '--remote-repo',
          mode === 'remote-gate' ? repo : healthy,
          '--json',
          mode === 'remote-gate' ? '--gate-cmd' : '--cmd',
          'pwd -P > "$STARTED"; while [ ! -e "$FINISH" ]; do sleep .02; done; touch "$EXITING"',
        ],
        {
          timeout: 3800,
          env: {
            ...process.env,
            HOME: dir,
            PATH: `${dirname(process.execPath)}:${process.env.PATH}`,
            KOVO_COMPUTE_POOL: 'loopback',
            KOVO_SSH_BIN: ssh,
            KOVO_STATE_DIR: join(dir, 'state'),
            KOVO_TMPDIR: tmp,
            SENT_SCRIPT: sent[i],
            STARTED: started[i],
            EXITING: exiting[i],
            FINISH: join(dir, 'finish'),
          },
        },
      ),
    ),
  )
  try {
    await waitForFiles(sent)
    for (const script of sent)
      assert.match(readFileSync(script, 'utf8'), /flock -w 60 .*kovo-worktree\.lock/)
    // Both remote scripts are queued on the held lock (budget: 5x the fixed 1s wait this replaced).
    await waitForLockWaiters(lock, modes.length, 5000)
    assert.ok(
      [...broken, stale].every(path => existsSync(path)),
      'repair waits for the lock',
    )
    assert.ok(
      started.every(path => !existsSync(path)),
      'add waits for the lock',
    )

    unlock()
    unlock = () => {}
    await waitForFiles(started)
    assert.ok(
      [...broken, stale].every(path => !existsSync(path)),
      'repair and prune finish before the jobs run',
    )
    const worktrees = started.map(path => readFileSync(path, 'utf8').trim())
    assert.notEqual(worktrees[0], worktrees[1])
    assert.ok(
      worktrees.every(path => existsSync(join(path, '.git'))),
      'both jobs run without holding the lock',
    )
    unlock = holdLock(lock)
    writeFileSync(join(dir, 'finish'), '')
    await waitForFiles(exiting)
    // The job's teardown removes its worktree under the lock; the gate's on-disk slot stays warm (no removal).
    await waitForLockWaiters(lock, 1, 500)
    assert.ok(
      worktrees.every(path => existsSync(path)),
      'teardown waits for the lock',
    )
  } finally {
    unlock()
    writeFileSync(join(dir, 'finish'), '')
    await runs
  }
  for (const result of await runs) {
    if (result.status === 'rejected') throw result.reason
    assert.equal(JSON.parse(result.value.stdout).ok, true, result.value.stderr)
  }
  // Only the warm gate slot (remote-gate-warm-slot.mts) survives: registered, kept in the temp root.
  const kept = readdirSync(admin).filter(name => name !== 'healthy')
  assert.equal(kept.length, 1, kept.join(','))
  assert.equal(
    readFileSync(join(admin, kept[0]!, 'gitdir'), 'utf8').trim(),
    join(tmp, 'kovo-gate-slot-0/wt/.git'),
  )
  assert.ok(existsSync(join(healthy, '.git')))
  assert.deepEqual(readdirSync(tmp), ['kovo-gate-slot-0'])
})
