/**
 * Surgical abort for `scripts/run-babysitter.mjs` (Layer 1, $0 LLM): stop the run's systemd scope, then SIGTERM ->
 * grace -> SIGKILL the wrapped process group plus every process carrying the exact `KOVO_RUN_TAG` (a `setsid()` orphan
 * escapes the group, never the tag), on this host and on every `--nodes` host at the same time. Nothing here blocks the
 * log pump, and a process another user owns (`EPERM`) is reported in `denied`, never thrown: it must not cost the
 * remaining sweeps. Nothing on disk is deleted.
 */
import { execFile } from 'node:child_process'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { hostSystem, macWords, readMacRunProcesses } from './host-counters.mts'
import { RUN_TAG_RE } from './pool-run-tag.mts'
import { deliverSignal } from './process-group-reaper.mts'
import { withSessionBus } from './session-bus-env.mts'

/** SIGTERM -> SIGKILL escalation window for the wrapped run (physical wall-clock guard). */
export const SIGKILL_GRACE_MS = 10_000
/** Processes the sweep never signals: coding workers and their dispatchers. */
const PROTECTED_PROCESS_RE = /kovo-dispatch|dispatch-worker|claude/
/** Marker carried by the remote sweep script so the sweep never matches its own shell. */
const SWEEP_MARKER = 'kovo-babysit-sweep'
const TEARDOWN_POLL_MS = 100
const SYSTEMCTL_TIMEOUT_MS = 10_000
/** ssh connect + scan time a remote sweep gets on top of its own SIGKILL grace. */
const REMOTE_SWEEP_OVERHEAD_MS = 10_000

const shQuote = (s: string): string => `'${s.replace(/'/g, `'\\''`)}'`

/** Transient `systemd-run --user --scope --unit=kovo-run-<tag>` unit a run may be launched in. */
const runScopeUnit = (tag: string): string => `kovo-run-${tag}.scope`

/** POSIX-sh twin of `teardownLocal` for a remote node; prints the pids it sent SIGTERM. */
function buildRemoteSweepScript(tag: string, runDir: string, graceMs: number): string {
  if (!RUN_TAG_RE.test(tag)) throw new Error(`invalid run tag ${tag}`)
  return [
    `# ${SWEEP_MARKER}`,
    `tag=${shQuote(tag)}; rd=${shQuote(runDir)}; me=$$; n=${Math.ceil(graceMs / 1000)}`,
    `systemctl --user stop --no-block ${shQuote(runScopeUnit(tag))} >/dev/null 2>&1`,
    // One grep over all of /proc finds the candidates: a fork per process would outlast the ssh window on a busy node.
    'linux_hits() { { grep -lzxF -- "KOVO_RUN_TAG=$tag" /proc/[0-9]*/environ',
    '[ -n "$rd" ] && grep -lF -- "$rd" /proc/[0-9]*/cmdline; } 2>/dev/null | sort -u | while IFS= read -r f; do',
    'p=${f#/proc/}; p=${p%%/*}; [ "$p" = "$me" ] && continue',
    'c=$(tr "\\000" " " 2>/dev/null < "/proc/$p/cmdline") || continue',
    `case "$c" in *${SWEEP_MARKER}*|*kovo-dispatch*|*dispatch-worker*|*claude*) continue;; esac`,
    'case "$f" in */cmdline) case "$c" in *arena-race.ts*) ;; *) continue;; esac;; esac; echo "$p"; done | sort -u; }',
    // macOS: `ps -E` adds the environment to the arguments, so the arguments are read again on their own.
    'mac_hits() { { T="KOVO_RUN_TAG=$tag"; export T; ps -axEww -o pid= -o command= |',
    'awk \'{ for (i = 2; i <= NF; i++) if ($i == ENVIRON["T"]) { print $1; next } }\'',
    '[ -n "$rd" ] && { D="$rd"; export D; ps -axww -o pid= -o command= |',
    'awk \'index($0, ENVIRON["D"]) && /arena-race[.]ts/ { print $1 }\'; }; } 2>/dev/null | sort -u | while read -r p; do',
    '[ "$p" = "$me" ] && continue; c=$(ps -ww -p "$p" -o command= 2>/dev/null) || continue',
    `case "$c" in *${SWEEP_MARKER}*|*kovo-dispatch*|*dispatch-worker*|*claude*) continue;; esac; echo "$p"; done; }`,
    'os=$(uname -s); hits() { if [ "$os" = Darwin ]; then mac_hits; else linux_hits; fi; }',
    'for p in $(hits); do kill -TERM "$p" 2>/dev/null && echo "$p"; done',
    'while [ "$n" -gt 0 ] && [ -n "$(hits)" ]; do sleep 1; n=$((n-1)); done',
    'for p in $(hits); do kill -KILL "$p" 2>/dev/null; done; exit 0',
  ].join('\n')
}

interface ScopeStop {
  readonly unit: string
  readonly stopped: boolean
  readonly reason: string
}

/** `systemctl --user <args>`: null on exit 0, else the errno / exit status. */
const systemctl = (...args: string[]): Promise<string | null> =>
  new Promise(res => {
    const opts = { timeout: SYSTEMCTL_TIMEOUT_MS, env: withSessionBus(process.env) }
    execFile('systemctl', ['--user', ...args], opts, err =>
      res(err ? String(err.code ?? err.signal ?? err.message) : null),
    )
  })

/**
 * Queue a stop of the run's `kovo-run-<tag>.scope` unit when it is active and does NOT contain this babysitter
 * (stopping our own scope would kill us before the incident report is written). An absent unit / user bus / systemd
 * leaves the group + tag teardown to do the work.
 */
async function stopRunScope(tag: string): Promise<ScopeStop> {
  const unit = runScopeUnit(tag)
  if ((await systemctl('is-active', '--quiet', unit)) !== null)
    return { unit, stopped: false, reason: 'not_active' }
  const cgroup = existsSync('/proc/self/cgroup') ? readFileSync('/proc/self/cgroup', 'utf8') : ''
  if (cgroup.split('\n').some(l => l.endsWith(`/${unit}`)))
    return { unit, stopped: false, reason: 'babysitter_inside_scope' }
  const failed = await systemctl('stop', '--no-block', unit)
  return failed === null
    ? { unit, stopped: true, reason: 'stop_queued' }
    : { unit, stopped: false, reason: `stop_failed:${failed}` }
}

interface RunProcess {
  readonly pid: number
  readonly pgrp: number
  /** The arguments joined by spaces. */
  readonly cmd: string
  /** Its environment holds this exact `KOVO_RUN_TAG`. */
  readonly tagged: boolean
}

/** Every process whose environment this user can read. */
function readProcfs(entry: string): RunProcess[] {
  const procs: RunProcess[] = []
  for (const name of readdirSync('/proc')) {
    const pid = Number(name)
    if (!Number.isInteger(pid)) continue
    try {
      const cmd = readFileSync(join('/proc', name, 'cmdline'), 'utf8').replace(/\0/g, ' ')
      const env = readFileSync(join('/proc', name, 'environ'), 'utf8').split('\0')
      const stat = readFileSync(join('/proc', name, 'stat'), 'utf8')
      const pgrp = Number(stat.slice(stat.lastIndexOf(')') + 2).split(' ')[2])
      procs.push({ pid, pgrp, cmd, tagged: env.includes(entry) })
    } catch {
      continue // exited mid-scan or owned by another user: never ours to signal
    }
  }
  return procs
}

/** Every process; on macOS the environment is one text, and the unique tag in it is a word of its own. */
const readMac = (entry: string): RunProcess[] =>
  [...readMacRunProcesses()].map(([pid, { pgrp, args, environ }]) => ({
    ...{ pid, pgrp, cmd: args },
    tagged: environ !== null && macWords(environ).includes(entry),
  }))

/** A list that cannot be read is said and holds nothing: the process group and the other hosts are still torn down. */
function readRunProcesses(tag: string): RunProcess[] {
  const entry = `KOVO_RUN_TAG=${tag}`
  try {
    return hostSystem() === 'darwin' ? readMac(entry) : readProcfs(entry)
  } catch (err) {
    process.stderr.write(
      `[run-babysitter] cannot list processes: ${(err as Error).message}; orphans of the run may be left\n`,
    )
    return []
  }
}

/**
 * Live pids of the run outside process group `groupPid` (its members already get the group signal: a second SIGTERM
 * would cut a graceful stop short).
 */
function findStrays(tag: string, runDir: string, groupPid: number | null): number[] {
  const stray = ({ pid, pgrp, cmd, tagged }: RunProcess): boolean => {
    if (pid === process.pid || pgrp === groupPid) return false
    if (PROTECTED_PROCESS_RE.test(cmd) || cmd.includes(SWEEP_MARKER)) return false
    return tagged || (runDir !== '' && cmd.includes('arena-race.ts') && cmd.includes(runDir))
  }
  return readRunProcesses(tag)
    .filter(stray)
    .map(p => p.pid)
}

interface LocalTeardown {
  readonly groupSignals: readonly NodeJS.Signals[]
  /** Pids outside the group that received a signal. */
  readonly localSwept: readonly number[]
  /** Signal targets (`-pid` = a group) the OS refused with `EPERM`. */
  readonly denied: readonly number[]
}

/** SIGTERM the group and the tagged strays, wait up to `graceMs` for all of them, then SIGKILL the survivors. */
async function teardownLocal(
  tag: string,
  runDir: string,
  groupPid: number | null,
  graceMs: number,
): Promise<LocalTeardown> {
  const groupSignals: NodeJS.Signals[] = []
  const swept = new Set<number>()
  const denied = new Set<number>()
  const send = (target: number, signal: NodeJS.Signals): boolean => {
    const outcome = deliverSignal(target, signal)
    // macOS refuses a finished group and a group of another user alike: a member that still runs tells them apart.
    const refused =
      outcome === 'gone' &&
      target < 0 &&
      process.platform === 'darwin' &&
      readRunProcesses(tag).some(p => p.pgrp === -target)
    if (outcome === 'denied' || refused) denied.add(target)
    return outcome === 'sent'
  }
  const strays = (): number[] => findStrays(tag, runDir, groupPid).filter(p => !denied.has(p))
  const signalAll = (signal: NodeJS.Signals): void => {
    if (groupPid !== null && send(-groupPid, signal)) groupSignals.push(signal)
    for (const pid of strays()) if (send(pid, signal)) swept.add(pid)
  }
  const alive = (): boolean =>
    (groupPid !== null && deliverSignal(-groupPid, 0) === 'sent') || strays().length > 0

  signalAll('SIGTERM')
  const deadline = Date.now() + graceMs
  while (alive()) {
    if (Date.now() >= deadline) {
      signalAll('SIGKILL')
      break
    }
    await new Promise(r => setTimeout(r, TEARDOWN_POLL_MS))
  }
  return { groupSignals, localSwept: [...swept], denied: [...denied] }
}

/** `sshExec` of `pool-ssh-exec.mts`. */
type RemoteExec = (
  host: string,
  script: string,
  opts: { readonly sshTimeoutMs: number },
) => Promise<{ readonly code: number | null; readonly stdout: string; readonly error?: string }>

export interface AbortTarget {
  readonly runTag: string
  readonly runDir: string
  /** The wrapped child's process group, or null once it has fully exited. */
  readonly groupPid: number | null
  readonly graceMs: number
  readonly sweepNodes: readonly { readonly node: string; readonly host: string }[]
  readonly sshExec: RemoteExec
}

interface NodeSweep {
  readonly node: string
  readonly host: string
  readonly exitCode: number | null
  readonly error: string | null
  readonly killed: readonly number[]
}

export interface AbortOutcome extends LocalTeardown {
  readonly scope: ScopeStop
  readonly nodes: readonly NodeSweep[]
  readonly artifactsPreserved: true
}

export async function abortRun(target: AbortTarget): Promise<AbortOutcome> {
  const { runTag, runDir, groupPid, graceMs, sweepNodes, sshExec } = target
  const local = async () => {
    const scope = await stopRunScope(runTag)
    return { scope, ...(await teardownLocal(runTag, runDir, groupPid, graceMs)) }
  }
  const script = buildRemoteSweepScript(runTag, runDir, graceMs)
  const remote = sweepNodes.map(async ({ node, host }): Promise<NodeSweep> => {
    const r = await sshExec(host, script, { sshTimeoutMs: graceMs + REMOTE_SWEEP_OVERHEAD_MS })
    const killed = r.stdout.split('\n').filter(s => /^\d+$/.test(s))
    return { node, host, exitCode: r.code, error: r.error ?? null, killed: killed.map(Number) }
  })
  const [done, nodes] = await Promise.all([local(), Promise.all(remote)])
  if (done.denied.length > 0)
    process.stderr.write(
      `[run-babysitter] EPERM: not permitted to signal ${done.denied.join(', ')} (still running)\n`,
    )
  return { ...done, nodes, artifactsPreserved: true }
}
