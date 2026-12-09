import assert from 'node:assert/strict'
import { execFileSync, spawn } from 'node:child_process'
import { once } from 'node:events'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'

const daemonScript = fileURLToPath(new URL('../scripts/merge-queue-daemon.mjs', import.meta.url))

async function waitFor(condition: () => boolean, ms: number, label: string) {
  const deadline = performance.now() + ms
  while (!condition()) {
    assert.ok(performance.now() < deadline, label)
    await delay(10)
  }
}

function procStat(pid: number) {
  try {
    return readFileSync(`/proc/${pid}/stat`, 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return ''
    throw err
  }
}

function running(pid: number) {
  const stat = procStat(pid)
  return stat !== '' && stat[stat.lastIndexOf(')') + 2] !== 'Z'
}

test(
  'double SIGTERM stops the merge process group, including a TERM-ignoring grandchild',
  { timeout: 4500 },
  async t => {
    const repo = mkdtempSync(fileURLToPath(new URL('../.kovo-queue-sigterm-', import.meta.url)))
    const env = Object.fromEntries(
      Object.entries(process.env).filter(([key]) => !/^(?:_?KOVO_|GIT_)/.test(key)),
    )
    const git = (...args: string[]) =>
      execFileSync(
        'git',
        ['-c', 'user.name=Gate fixture', '-c', 'user.email=gate@example.com', ...args],
        { cwd: repo, env, encoding: 'utf8' },
      ).trim()
    let pids: number[] = []
    t.after(() => {
      for (const pid of pids) {
        if (running(pid)) process.kill(pid, 'SIGKILL')
      }
      rmSync(repo, { recursive: true, force: true })
    })
    git('init', '-q', '-b', 'main')
    const tree = git('write-tree')
    const base = git('commit-tree', tree, '-m', 'base')
    git('update-ref', 'HEAD', base)
    git('update-ref', 'refs/heads/agents/gate', git('commit-tree', tree, '-p', base, '-m', 'gate'))
    const pidFile = join(repo, 'gate.pids')
    writeFileSync(
      join(repo, 'gate.sh'),
      `#!/usr/bin/env bash
sleep 30 &
normal=$!
( trap '' TERM; exec sleep 30 ) &
printf '%s %s\n' "$normal" "$!" > gate.pids
wait
`,
    )

    const daemon = spawn(
      process.execPath,
      [daemonScript, '--daemon', '--merge-cmd', 'bash gate.sh'],
      {
        cwd: repo,
        env: { ...env, KOVO_GATE_STATE_DIR: join(repo, 'state') },
        stdio: ['ignore', 'ignore', 'pipe'],
      },
    )
    const closed = once(daemon, 'close')
    t.after(() => {
      daemon.kill('SIGKILL')
    })
    let stderr = ''
    daemon.stderr.setEncoding('utf8').on('data', chunk => {
      stderr += chunk
    })
    await waitFor(
      () => existsSync(pidFile) && readFileSync(pidFile, 'utf8').endsWith('\n'),
      1800,
      'gate spawned',
    )
    pids = readFileSync(pidFile, 'utf8').trim().split(' ').map(Number)
    assert.equal(pids.length, 2)
    await waitFor(
      () => pids.every(pid => procStat(pid).includes('(sleep)')),
      500,
      'both children exec sleep',
    )

    daemon.kill('SIGTERM')
    await waitFor(
      () => stderr.includes('finishing the current pass'),
      500,
      'daemon handled first SIGTERM',
    )
    assert.ok(pids.every(running), 'the first signal lets the gate continue')
    const startedAt = performance.now()
    daemon.kill('SIGTERM')
    const [normal, stubborn] = pids
    await waitFor(() => !running(normal), 700, 'SIGTERM reached the merge process group')
    await waitFor(
      () => !running(stubborn),
      2000 - (performance.now() - startedAt),
      'SIGKILL reached the merge process group',
    )
    assert.deepEqual(await closed, [0, null], stderr)
    assert.match(stderr, /daemon stopped/)
  },
)
