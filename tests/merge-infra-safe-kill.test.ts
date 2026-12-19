/**
 * merge-infra-safe-kill (PREVENT-KILL: a): every merge-ops kill resolves its receiving pid set from /proc first and
 * refuses (signalling nothing) when it would reach a tmux server, the caller's ancestry, a tmux-hosted agent session,
 * a system manager, or a second cgroup unit outside the leader's lineage. Fake /proc fixtures for the rules; the CLI
 * runs as a real process.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { spawnDisposable } from './helpers/disposable.ts'
import { type SafeKillDeps, safeKill } from '../scripts/lib/merge-infra-safe-kill.mts'

const CLI = join(import.meta.dirname, '../scripts/lib/merge-infra-safe-kill.mts')
const WORKER_UNIT =
  '0::/user.slice/user-1000.slice/user@1000.service/kovo.slice/kovo-worker-a.scope\n'
const ROOM_UNIT = '0::/user.slice/user-1000.slice/user@1000.service/tmux-spawn-room.scope\n'

interface FakeProc {
  pid: number
  ppid: number
  pgrp: number
  comm: string
  argv?: string[]
  cgroup?: string
}

function tmp(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-safe-kill-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function fakeProc(root: string, procs: FakeProc[]): void {
  for (const p of procs) {
    const dir = join(root, String(p.pid))
    mkdirSync(dir, { recursive: true })
    writeFileSync(
      join(dir, 'stat'),
      `${p.pid} (${p.comm}) S ${p.ppid} ${p.pgrp} ${p.pgrp} 0 -1 0\n`,
    )
    writeFileSync(join(dir, 'cmdline'), `${(p.argv ?? [p.comm]).join('\0')}\0`)
    writeFileSync(join(dir, 'cgroup'), p.cgroup ?? WORKER_UNIT)
  }
}

/** systemd(1) -> user manager(900) -> tmux server(1000) -> zsh(1100) -> claude(1200) -> merge daemon(1300). */
const BASE: FakeProc[] = [
  { pid: 1, ppid: 0, pgrp: 1, comm: 'systemd', cgroup: '0::/init.scope\n' },
  { pid: 900, ppid: 1, pgrp: 900, comm: 'systemd', argv: ['/usr/lib/systemd/systemd', '--user'] },
  { pid: 1000, ppid: 900, pgrp: 1000, comm: 'tmux: server', cgroup: ROOM_UNIT },
  { pid: 1100, ppid: 1000, pgrp: 1100, comm: 'zsh', cgroup: ROOM_UNIT },
  {
    pid: 1200,
    ppid: 1100,
    pgrp: 1200,
    comm: 'claude',
    argv: ['node', '/usr/bin/claude'],
    cgroup: ROOM_UNIT,
  },
  { pid: 1300, ppid: 1200, pgrp: 1300, comm: 'node', cgroup: ROOM_UNIT },
]

function harness(t: TestContext, procs: FakeProc[]) {
  const root = join(tmp(t), 'proc')
  fakeProc(root, [...BASE, ...procs])
  const kills: [number, string][] = []
  const printed: string[] = []
  const logFile = join(tmp(t), 'merge-logs', 'safe-kill.log')
  const deps: SafeKillDeps = {
    procRoot: root,
    selfPid: 1300,
    kill: (pid, signal) => void kills.push([pid, signal]),
    logFile,
    print: line => void printed.push(line),
  }
  const logLines = () => readFileSync(logFile, 'utf8').trim().split('\n')
  return { deps, kills, printed, logLines }
}

function assertRefused(
  h: ReturnType<typeof harness>,
  r: ReturnType<typeof safeKill>,
  reason: string,
) {
  assert.equal(r.kind, 'refused')
  assert.equal(r.kind === 'refused' && r.reason, reason)
  assert.deepEqual(h.kills, [], 'a refusal signals nothing')
  assert.equal(h.printed.length, 1)
  assert.match(h.printed[0]!, /^SAFE_KILL_REFUSED /)
  assert.equal(h.logLines().length, 1)
  assert.equal(JSON.parse(h.logLines()[0]!).reason, reason)
}

test('a plain worker process group is signalled as one group kill', t => {
  const h = harness(t, [
    { pid: 2000, ppid: 1300, pgrp: 2000, comm: 'node' },
    { pid: 2001, ppid: 2000, pgrp: 2000, comm: 'bash' },
    { pid: 2002, ppid: 2001, pgrp: 2000, comm: 'tsc' },
  ])
  const r = safeKill({ kind: 'group', pid: 2000 }, 'SIGTERM', h.deps)
  assert.deepEqual(r, { kind: 'signalled', pids: [2000, 2001, 2002] })
  assert.deepEqual(h.kills, [[-2000, 'SIGTERM']])
  assert.deepEqual(h.printed, [])
})

test('a group containing a tmux server is refused', t => {
  const h = harness(t, [
    { pid: 2000, ppid: 1300, pgrp: 2000, comm: 'node' },
    {
      pid: 2001,
      ppid: 1,
      pgrp: 2000,
      comm: 'tmux: server',
      argv: ['tmux: server (/tmp/tmux-1000/x)'],
    },
  ])
  const r = safeKill({ kind: 'group', pid: 2000 }, 'SIGTERM', h.deps)
  assertRefused(h, r, 'tmux_server')
  assert.deepEqual(r.kind === 'refused' && r.protectedPids, [2001])
})

test('a caller ancestor is refused, by pid and by group', t => {
  const h = harness(t, [])
  assertRefused(h, safeKill({ kind: 'pid', pid: 1100 }, 'SIGKILL', h.deps), 'caller_or_ancestor')
  const g = harness(t, [])
  assertRefused(g, safeKill({ kind: 'group', pid: 1300 }, 'SIGTERM', g.deps), 'caller_or_ancestor')
})

test('a group spanning two cgroup units through a non-descendant member is refused', t => {
  const h = harness(t, [
    { pid: 2000, ppid: 1300, pgrp: 2000, comm: 'node' },
    { pid: 2001, ppid: 1, pgrp: 2000, comm: 'bash', cgroup: ROOM_UNIT },
  ])
  const r = safeKill({ kind: 'group', pid: 2000 }, 'SIGTERM', h.deps)
  assertRefused(h, r, 'foreign_cgroup')
  assert.deepEqual(r.kind === 'refused' && r.protectedPids, [2001])
})

test('tmux-hosted agent sessions, system managers, sshd and pid <= 1 are refused', t => {
  const agent = harness(t, [
    { pid: 3000, ppid: 1000, pgrp: 3000, comm: 'zsh', cgroup: ROOM_UNIT },
    {
      pid: 3001,
      ppid: 3000,
      pgrp: 3000,
      comm: 'node',
      argv: ['node', '/opt/agy'],
      cgroup: ROOM_UNIT,
    },
  ])
  const ar = safeKill({ kind: 'group', pid: 3000 }, 'SIGTERM', agent.deps)
  assertRefused(agent, ar, 'tmux_agent_session')
  const mgr = harness(t, [{ pid: 901, ppid: 1, pgrp: 901, comm: 'systemd' }])
  assertRefused(mgr, safeKill({ kind: 'pid', pid: 901 }, 'SIGTERM', mgr.deps), 'systemd_manager')
  const ssh = harness(t, [{ pid: 4000, ppid: 1, pgrp: 4000, comm: 'sshd-session' }])
  assertRefused(ssh, safeKill({ kind: 'group', pid: 4000 }, 'SIGTERM', ssh.deps), 'sshd')
  const init = harness(t, [])
  assertRefused(init, safeKill({ kind: 'group', pid: 1 }, 'SIGTERM', init.deps), 'invalid_pid')
})

test('a group that already exited is signalled with no pids and no kill call', t => {
  const h = harness(t, [])
  assert.deepEqual(safeKill({ kind: 'group', pid: 5000 }, 'SIGTERM', h.deps), {
    kind: 'signalled',
    pids: [],
  })
  assert.deepEqual(h.kills, [])
})

function runCli(t: TestContext, args: string[]) {
  const state = tmp(t)
  const r = spawnSync(process.execPath, [CLI, ...args], {
    encoding: 'utf8',
    env: { ...process.env, KOVO_GATE_STATE_DIR: state },
    timeout: 5_000,
  })
  const log = join(state, 'merge-logs', 'safe-kill.log')
  return { ...r, log }
}

test('CLI: a list over the confirmation threshold without a matching --expect-count is refused', t => {
  const pids = Array.from({ length: 51 }, (_, i) => String(900_000 + i)).join(',')
  const unconfirmed = runCli(t, ['--pids', pids, '--signal', 'TERM'])
  assert.equal(unconfirmed.status, 2)
  assert.match(unconfirmed.stderr, /SAFE_KILL_REFUSED .*reason=count_unconfirmed/)
  assert.equal(JSON.parse(readFileSync(unconfirmed.log, 'utf8')).reason, 'count_unconfirmed')
  const mismatch = runCli(t, ['--pids', pids, '--signal', 'TERM', '--expect-count', '50'])
  assert.equal(mismatch.status, 2)
  assert.match(mismatch.stderr, /SAFE_KILL_REFUSED .*reason=count_unconfirmed/)
})

test('CLI: refuses its own ancestor and signals a plain child process on the real /proc', async t => {
  const self = runCli(t, ['--pids', String(process.pid), '--signal', 'TERM'])
  assert.equal(self.status, 2)
  assert.match(self.stderr, /SAFE_KILL_REFUSED .*reason=caller_or_ancestor/)

  const { child } = spawnDisposable(t, process.execPath, ['-e', 'setTimeout(() => {}, 60_000)'])
  const exited = new Promise<NodeJS.Signals | null>(r => child.once('exit', (_c, sig) => r(sig)))
  const ok = runCli(t, ['--pids', String(child.pid), '--signal', 'TERM'])
  assert.equal(ok.status, 0, ok.stderr)
  assert.match(ok.stdout, new RegExp(`SAFE_KILL_SIGNALLED signal=SIGTERM pids=${child.pid}`))
  assert.equal(await exited, 'SIGTERM')
})
