/**
 * merge-infra-safe-kill: the ONE fail-closed signal path for merge-ops tooling (PREVENT-KILL: a).
 *
 * A merge-ops cleanup once signalled a process tree holding the tmux server that ran every room session. Every
 * kill in the merge-ops lease (merge-queue-consumer.mts, post-merge-p0-dispatch.mts) goes through `safeKill`:
 * before signalling, it resolves the full set of pids that would receive the signal (the pid, or every member of
 * the process group) from `/proc` and refuses -- signalling nothing -- when that set holds a pid <= 1, the caller or
 * one of its ancestors, a tmux server, an `agy` / `claude` session process whose ancestry reaches a tmux server, a
 * systemd manager, sshd, or a process in a different login-session scope / systemd service cgroup than the
 * target's own leader that does not descend from that live leader through members of its process group. Each
 * refusal appends one JSON line to `<gate state>/merge-logs/safe-kill.log` and prints
 * `SAFE_KILL_REFUSED`. Liveness probes (`process.kill(pid, 0)`) are not kills and stay with their callers.
 *
 * Operator CLI:
 *   node scripts/lib/merge-infra-safe-kill.mts --pids a,b,c --signal TERM [--expect-count N] [--proc-root DIR]
 * A list over OPERATOR_CONFIRM_PID_COUNT pids is refused unless `--expect-count` equals its length; any
 * `--expect-count` mismatch is refused. All pids are checked before any is signalled. Exit 0 signalled, 2 refused.
 */
import { appendFileSync, mkdirSync, readFileSync, readdirSync } from 'node:fs'
import { constants } from 'node:os'
import { basename, dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { resolveKovoStatePath } from './kovo-state-dir.mts'

export type SafeKillTarget = { kind: 'pid'; pid: number } | { kind: 'group'; pid: number }

export type SafeKillRefusal =
  | 'invalid_pid'
  | 'caller_or_ancestor'
  | 'tmux_server'
  | 'tmux_agent_session'
  | 'systemd_manager'
  | 'sshd'
  | 'foreign_cgroup'
  | 'proc_unreadable'
  | 'count_unconfirmed'

export type SafeKillResult =
  | { kind: 'signalled'; pids: number[] }
  | { kind: 'refused'; reason: SafeKillRefusal; protectedPids: number[] }

export interface SafeKillDeps {
  /** `/proc` (tests: a fake proc tree of `<pid>/{stat,cmdline,cgroup}`). */
  procRoot: string
  /** The caller's own pid: it and every ancestor are protected. */
  selfPid: number
  /** `process.kill`: a group target is signalled as `kill(-pgid)` so late forks of the group are covered. */
  kill: (pid: number, signal: NodeJS.Signals) => void
  /** Refusal ledger (one JSON line per refusal). */
  logFile: string
  /** Operator-visible refusal line (`SAFE_KILL_REFUSED ...`). */
  print: (line: string) => void
}

/** Operator confirmation threshold of the CLI, not a runtime cap: longer lists need a matching --expect-count. */
const OPERATOR_CONFIRM_PID_COUNT = 50
const AGENT_SESSION_NAMES = new Set(['claude', 'agy'])
const TMUX_SERVER_TITLE = 'tmux: server'
const UNIT_SUFFIXES = ['.scope', '.service']

interface ProcInfo {
  pid: number
  comm: string
  ppid: number
  pgrp: number
}

type Read<T> = { kind: 'ok'; value: T } | { kind: 'gone' } | { kind: 'unreadable' }

function readProc(root: string, pid: number, file: string): Read<string> {
  try {
    return { kind: 'ok', value: readFileSync(join(root, String(pid), file), 'utf8') }
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code
    return code === 'ENOENT' || code === 'ESRCH' ? { kind: 'gone' } : { kind: 'unreadable' }
  }
}

/** `/proc/<pid>/stat`: comm sits in parens and may itself hold spaces / parens, so split after the LAST `)`. */
function readStat(root: string, pid: number): Read<ProcInfo> {
  const r = readProc(root, pid, 'stat')
  if (r.kind !== 'ok') return r
  const open = r.value.indexOf('(')
  const close = r.value.lastIndexOf(')')
  const rest = r.value.slice(close + 2).split(' ')
  const ppid = Number(rest[1])
  const pgrp = Number(rest[2])
  if (open < 0 || close < open || !Number.isInteger(ppid) || !Number.isInteger(pgrp)) {
    return { kind: 'unreadable' }
  }
  return { kind: 'ok', value: { pid, comm: r.value.slice(open + 1, close), ppid, pgrp } }
}

function listPids(root: string): number[] {
  return readdirSync(root)
    .filter(name => name !== '' && [...name].every(ch => ch >= '0' && ch <= '9'))
    .map(Number)
}

/** The deepest `*.scope` / `*.service` unit of the process's cgroup path (the whole path when it has none). */
function cgroupUnit(text: string): string {
  const line = text.split('\n').find(l => l.startsWith('0::')) ?? text.split('\n')[0] ?? ''
  const parts = line.slice(line.indexOf(':', line.indexOf(':') + 1) + 1).split('/')
  let end = parts.length
  while (end > 0 && !UNIT_SUFFIXES.some(x => parts[end - 1]!.endsWith(x))) end--
  return (end > 0 ? parts.slice(0, end) : parts).join('/')
}

function argvNames(cmdline: string): string[] {
  return cmdline
    .split('\0')
    .slice(0, 2)
    .map(a => basename(a))
}

function isTmuxServer(info: ProcInfo, cmdline: string): boolean {
  return info.comm.startsWith(TMUX_SERVER_TITLE) || cmdline.startsWith(TMUX_SERVER_TITLE)
}

/** Ancestor chain (excluding `pid` itself), stopping at pid 0 or at the first unreadable / vanished parent. */
function ancestors(root: string, pid: number): ProcInfo[] {
  const chain: ProcInfo[] = []
  const seen = new Set<number>([pid])
  let cur = readStat(root, pid)
  while (cur.kind === 'ok' && cur.value.ppid > 0 && !seen.has(cur.value.ppid)) {
    seen.add(cur.value.ppid)
    cur = readStat(root, cur.value.ppid)
    if (cur.kind === 'ok') chain.push(cur.value)
  }
  return chain
}

function isAgentSession(info: ProcInfo, cmdline: string): boolean {
  return (
    AGENT_SESSION_NAMES.has(info.comm) || argvNames(cmdline).some(n => AGENT_SESSION_NAMES.has(n))
  )
}

/**
 * True when `f` descends from the group leader `pgid` through parents that are all members of that same process
 * group (pgid lineage from the leader). Agent session processes never qualify: a room session is refused even when
 * it descends from the leader.
 */
function groupDescendant(
  root: string,
  f: { info: ProcInfo; cmdline: string },
  pgid: number,
): boolean {
  if (isAgentSession(f.info, f.cmdline)) return false
  for (const a of ancestors(root, f.info.pid)) {
    if (a.pgrp !== pgid) return false
    if (a.pid === pgid) return true
  }
  return false
}

type Plan =
  | { kind: 'ok'; pids: number[] }
  | { kind: 'refused'; reason: SafeKillRefusal; protectedPids: number[] }

/** Resolve the receiving pid set and apply every protection rule; never signals. */
function planKill(target: SafeKillTarget, deps: SafeKillDeps): Plan {
  const root = deps.procRoot
  if (!Number.isInteger(target.pid) || target.pid <= 1) {
    return { kind: 'refused', reason: 'invalid_pid', protectedPids: [target.pid] }
  }
  const members: ProcInfo[] = []
  if (target.kind === 'pid') {
    const s = readStat(root, target.pid)
    if (s.kind === 'unreadable')
      return { kind: 'refused', reason: 'proc_unreadable', protectedPids: [target.pid] }
    if (s.kind === 'ok') members.push(s.value)
  } else {
    for (const pid of listPids(root)) {
      const s = readStat(root, pid)
      if (s.kind === 'unreadable')
        return { kind: 'refused', reason: 'proc_unreadable', protectedPids: [pid] }
      if (s.kind === 'ok' && s.value.pgrp === target.pid) members.push(s.value)
    }
  }
  const pids = members.map(m => m.pid)
  const hit = (reason: SafeKillRefusal, bad: number[]): Plan | null =>
    bad.length ? { kind: 'refused', reason, protectedPids: bad } : null
  const low = hit(
    'invalid_pid',
    pids.filter(p => p <= 1),
  )
  if (low) return low
  const callerChain = new Set([deps.selfPid, ...ancestors(root, deps.selfPid).map(a => a.pid)])
  const own = hit(
    'caller_or_ancestor',
    pids.filter(p => callerChain.has(p)),
  )
  if (own) return own

  const facts: { info: ProcInfo; cmdline: string; unit: string }[] = []
  for (const info of members) {
    const cmd = readProc(root, info.pid, 'cmdline')
    const cg = readProc(root, info.pid, 'cgroup')
    if (cmd.kind === 'gone' || cg.kind === 'gone') continue // exited mid-scan: receives nothing
    if (cmd.kind === 'unreadable' || cg.kind === 'unreadable') {
      return { kind: 'refused', reason: 'proc_unreadable', protectedPids: [info.pid] }
    }
    facts.push({ info, cmdline: cmd.value, unit: cgroupUnit(cg.value) })
  }
  const tmux = hit(
    'tmux_server',
    facts.filter(f => isTmuxServer(f.info, f.cmdline)).map(f => f.info.pid),
  )
  if (tmux) return tmux
  const agents = facts.filter(
    f =>
      isAgentSession(f.info, f.cmdline) &&
      ancestors(root, f.info.pid).some(a => {
        const c = readProc(root, a.pid, 'cmdline')
        return isTmuxServer(a, c.kind === 'ok' ? c.value : '')
      }),
  )
  const agent = hit(
    'tmux_agent_session',
    agents.map(f => f.info.pid),
  )
  if (agent) return agent
  const managers = hit(
    'systemd_manager',
    facts.filter(f => f.info.comm === 'systemd').map(f => f.info.pid),
  )
  if (managers) return managers
  const sshd = facts.filter(f => f.info.comm === 'sshd' || f.info.comm.startsWith('sshd-'))
  const ssh = hit(
    'sshd',
    sshd.map(f => f.info.pid),
  )
  if (ssh) return ssh
  // The target's own leader anchors the scope; a group whose leader already exited anchors on its first member.
  // A member in another unit is still in scope when it descends from the live leader inside the group (worker-gate.sh
  // re-execs itself into kovo-gates.slice via `systemd-run --scope` yet stays in the merge-batch process group).
  const leader = facts.find(f => f.info.pid === target.pid)
  const anchor = leader ?? facts[0]
  const foreign = hit(
    'foreign_cgroup',
    anchor
      ? facts
          .filter(f => f.unit !== anchor.unit && !(leader && groupDescendant(root, f, target.pid)))
          .map(f => f.info.pid)
      : [],
  )
  if (foreign) return foreign
  return { kind: 'ok', pids: facts.map(f => f.info.pid) }
}

function recordRefusal(
  deps: SafeKillDeps,
  what: string,
  signal: string,
  r: { reason: SafeKillRefusal; protectedPids: number[] },
): void {
  const line = { ts: new Date().toISOString(), caller: deps.selfPid, target: what, signal, ...r }
  mkdirSync(dirname(deps.logFile), { recursive: true })
  appendFileSync(deps.logFile, `${JSON.stringify(line)}\n`)
  deps.print(
    `SAFE_KILL_REFUSED target=${what} signal=${signal} reason=${r.reason} protected=${r.protectedPids.join(',')}`,
  )
}

/**
 * Signal `target` only when no receiving pid is protected. A refusal signals nothing. A target that is already
 * gone (empty set, or ESRCH at signal time) is `signalled` with no pids; any other signal error throws.
 */
export function safeKill(
  target: SafeKillTarget,
  signal: NodeJS.Signals,
  deps: SafeKillDeps,
): SafeKillResult {
  const plan = planKill(target, deps)
  if (plan.kind === 'refused') {
    recordRefusal(deps, `${target.kind}:${target.pid}`, signal, plan)
    return plan
  }
  if (plan.pids.length === 0) return { kind: 'signalled', pids: [] }
  try {
    deps.kill(target.kind === 'group' ? -target.pid : target.pid, signal)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ESRCH') return { kind: 'signalled', pids: [] }
    throw err
  }
  return { kind: 'signalled', pids: plan.pids }
}

/** Live deps: real `/proc`, this process, `process.kill`, `<gate state>/merge-logs/safe-kill.log`, stderr. */
export function liveSafeKillDeps(env: NodeJS.ProcessEnv = process.env): SafeKillDeps {
  return {
    procRoot: '/proc',
    selfPid: process.pid,
    kill: (pid, signal) => process.kill(pid, signal),
    logFile: join(resolveKovoStatePath('gate', env), 'merge-logs', 'safe-kill.log'),
    print: line => process.stderr.write(`${line}\n`),
  }
}

/**
 * Group kill for a watchdog that reports rather than acts on the outcome: '' when signalled (or already gone), else a
 * ` (process-group kill refused: <reason>)` / ` (process-group kill failed: <error>)` note for its failure reason.
 */
export function safeKillGroupNote(pid: number, signal: NodeJS.Signals): string {
  try {
    const r = safeKill({ kind: 'group', pid }, signal, liveSafeKillDeps())
    return r.kind === 'refused' ? ` (process-group kill refused: ${r.reason})` : ''
  } catch (err) {
    return ` (process-group kill failed: ${err instanceof Error ? err.message : String(err)})`
  }
}

function cli(argv: string[]): number {
  const flag = (name: string): string | null => {
    const i = argv.indexOf(name)
    return i >= 0 && i + 1 < argv.length ? argv[i + 1]! : null
  }
  const deps = { ...liveSafeKillDeps(), procRoot: flag('--proc-root') ?? '/proc' }
  const rawSignal = flag('--signal') ?? 'TERM'
  const signal = (rawSignal.startsWith('SIG') ? rawSignal : `SIG${rawSignal}`) as NodeJS.Signals
  const pidsArg = flag('--pids')
  if (!pidsArg || !(signal in constants.signals)) {
    process.stderr.write(
      'usage: merge-infra-safe-kill.mts --pids a,b,c --signal TERM [--expect-count N]\n',
    )
    return 64
  }
  const pids = pidsArg.split(',').map(p => Number(p.trim()))
  const expect = flag('--expect-count')
  const what = `pids:${pids.length}`
  const confirmed =
    expect === null ? pids.length <= OPERATOR_CONFIRM_PID_COUNT : Number(expect) === pids.length
  if (!confirmed) {
    recordRefusal(deps, what, signal, { reason: 'count_unconfirmed', protectedPids: [] })
    return 2
  }
  // Check every pid before signalling any: one protected pid refuses the whole list.
  for (const pid of pids) {
    const plan = planKill({ kind: 'pid', pid }, deps)
    if (plan.kind === 'refused') {
      recordRefusal(deps, `${what}:pid:${pid}`, signal, plan)
      return 2
    }
  }
  const signalled: number[] = []
  for (const pid of pids) {
    const r = safeKill({ kind: 'pid', pid }, signal, deps)
    if (r.kind === 'refused') return 2
    signalled.push(...r.pids)
  }
  process.stdout.write(`SAFE_KILL_SIGNALLED signal=${signal} pids=${signalled.join(',')}\n`)
  return 0
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1])
  process.exitCode = cli(process.argv.slice(2))
