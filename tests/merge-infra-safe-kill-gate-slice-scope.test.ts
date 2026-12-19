/**
 * merge-infra-safe-kill gate-slice scope (QA dcbcc55e8 P1): worker-gate.sh re-execs itself into kovo-gates.slice via
 * `systemd-run --scope` while it stays in the merge-batch process group, so a group kill must still reach it. A member
 * in another cgroup unit is in scope only when it descends from the live leader through members of the same group;
 * every protected class (tmux server, agent session, systemd manager, sshd) stays refused even as a descendant.
 * Fake /proc fixtures only; nothing is ever really signalled.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { type SafeKillDeps, safeKill } from '../scripts/lib/merge-infra-safe-kill.mts'

const SVC = '0::/user.slice/user-1000.slice/user@1000.service'
const BATCH_UNIT = `${SVC}/kovo.slice/kovo-merge-batch.scope\n`
const GATE_UNIT = `${SVC}/kovo.slice/kovo-gates.slice/run-r1234.scope\n`
const ROOM_UNIT = `${SVC}/tmux-spawn-room.scope\n`

interface FakeProc {
  pid: number
  ppid: number
  pgrp: number
  comm: string
  argv?: string[]
  cgroup: string
}

/** systemd(1) -> merge consumer(500, caller) -> merge-batch leader(2000, own group) -> bash(2001). */
const BASE: FakeProc[] = [
  { pid: 1, ppid: 0, pgrp: 1, comm: 'systemd', cgroup: '0::/init.scope\n' },
  { pid: 500, ppid: 1, pgrp: 500, comm: 'node', cgroup: BATCH_UNIT },
  { pid: 2000, ppid: 500, pgrp: 2000, comm: 'bash', cgroup: BATCH_UNIT },
  { pid: 2001, ppid: 2000, pgrp: 2000, comm: 'bash', cgroup: BATCH_UNIT },
]

/** worker-gate.sh after its slice re-exec (same pid, same pgid, new unit) and one gate child. */
const GATE: FakeProc[] = [
  { pid: 2002, ppid: 2001, pgrp: 2000, comm: 'bash', cgroup: GATE_UNIT },
  { pid: 2003, ppid: 2002, pgrp: 2000, comm: 'node', cgroup: GATE_UNIT },
]

function harness(t: TestContext, procs: FakeProc[], base: FakeProc[] = BASE) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-safe-kill-slice-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const root = join(dir, 'proc')
  for (const p of [...base, ...procs]) {
    const d = join(root, String(p.pid))
    mkdirSync(d, { recursive: true })
    writeFileSync(join(d, 'stat'), `${p.pid} (${p.comm}) S ${p.ppid} ${p.pgrp} ${p.pgrp} 0 -1 0\n`)
    writeFileSync(join(d, 'cmdline'), `${(p.argv ?? [p.comm]).join('\0')}\0`)
    writeFileSync(join(d, 'cgroup'), p.cgroup)
  }
  const kills: [number, string][] = []
  const deps: SafeKillDeps = {
    procRoot: root,
    selfPid: 500,
    kill: (pid, signal) => void kills.push([pid, signal]),
    logFile: join(dir, 'merge-logs', 'safe-kill.log'),
    print: () => {},
  }
  return { deps, kills }
}

function assertRefused(h: ReturnType<typeof harness>, reason: string, protectedPids: number[]) {
  const r = safeKill({ kind: 'group', pid: 2000 }, 'SIGTERM', h.deps)
  assert.deepEqual(r, { kind: 'refused', reason, protectedPids })
  assert.deepEqual(h.kills, [], 'a refusal signals nothing')
}

test('a merge-batch group whose gate moved into kovo-gates.slice is signalled as one group kill', t => {
  const h = harness(t, GATE)
  const r = safeKill({ kind: 'group', pid: 2000 }, 'SIGTERM', h.deps)
  assert.deepEqual(r, { kind: 'signalled', pids: [2000, 2001, 2002, 2003] })
  assert.deepEqual(h.kills, [[-2000, 'SIGTERM']])
  const k = harness(t, GATE)
  assert.equal(safeKill({ kind: 'group', pid: 2000 }, 'SIGKILL', k.deps).kind, 'signalled')
  assert.deepEqual(k.kills, [[-2000, 'SIGKILL']], 'SIGKILL escalation reaches the group too')
})

test('a foreign-unit group member that does not descend from the leader is refused', t => {
  const h = harness(t, [
    ...GATE,
    { pid: 2100, ppid: 1, pgrp: 2000, comm: 'node', cgroup: ROOM_UNIT },
  ])
  assertRefused(h, 'foreign_cgroup', [2100])
})

test('a foreign-unit descendant whose ancestry leaves the process group is refused', t => {
  const h = harness(t, [
    { pid: 2200, ppid: 2001, pgrp: 2200, comm: 'bash', cgroup: BATCH_UNIT },
    { pid: 2201, ppid: 2200, pgrp: 2000, comm: 'node', cgroup: GATE_UNIT },
  ])
  assertRefused(h, 'foreign_cgroup', [2201])
})

test('a group whose leader exited still refuses a second cgroup unit', t => {
  const h = harness(
    t,
    [
      { pid: 2001, ppid: 1, pgrp: 2000, comm: 'bash', cgroup: BATCH_UNIT },
      { pid: 2002, ppid: 2001, pgrp: 2000, comm: 'bash', cgroup: GATE_UNIT },
    ],
    BASE.slice(0, 2),
  )
  assertRefused(h, 'foreign_cgroup', [2002])
})

test('protected classes stay refused even when they descend from the leader in the gate slice', t => {
  const under = (p: Omit<FakeProc, 'ppid' | 'pgrp' | 'cgroup'>): FakeProc[] => [
    ...GATE,
    { ...p, ppid: 2003, pgrp: 2000, cgroup: GATE_UNIT },
  ]
  const tmuxArgv = ['tmux: server (/tmp/tmux-1000/x)']
  assertRefused(
    harness(t, under({ pid: 2300, comm: 'tmux: server', argv: tmuxArgv })),
    'tmux_server',
    [2300],
  )
  const sd = harness(
    t,
    under({ pid: 2301, comm: 'systemd', argv: ['/usr/lib/systemd/systemd', '--user'] }),
  )
  assertRefused(sd, 'systemd_manager', [2301])
  assertRefused(harness(t, under({ pid: 2302, comm: 'sshd-session' })), 'sshd', [2302])
  const agent = harness(t, under({ pid: 2303, comm: 'node', argv: ['node', '/usr/bin/claude'] }))
  assertRefused(agent, 'foreign_cgroup', [2303])
})

test('a tmux-hosted agent session descending from the leader is refused as an agent session', t => {
  const h = harness(t, [
    ...GATE,
    { pid: 2400, ppid: 2003, pgrp: 2000, comm: 'tmux: server', cgroup: ROOM_UNIT },
  ])
  assertRefused(h, 'tmux_server', [2400])
  const a = harness(
    t,
    [
      { pid: 3000, ppid: 1, pgrp: 3000, comm: 'tmux: server', cgroup: ROOM_UNIT },
      { pid: 2000, ppid: 3000, pgrp: 2000, comm: 'bash', cgroup: ROOM_UNIT },
      { pid: 2001, ppid: 2000, pgrp: 2000, comm: 'agy', cgroup: GATE_UNIT },
    ],
    BASE.slice(0, 2),
  )
  assertRefused(a, 'tmux_agent_session', [2001])
})
