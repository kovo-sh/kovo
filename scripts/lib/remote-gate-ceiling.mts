/**
 * Wall-clock ceiling of one `pool-scheduler remote-gate` run (`MERGE_GATE_HANG_BUDGETS.remoteGateWallMs`, registered in
 * src/server/run-safety-budgets.ts). Killing the local ssh alone orphans the remote gate: sshd sends no SIGHUP to a
 * pty-less session, and a test process blocked in a sync wait ignores SIGTERM anyway. So when the ceiling fires, a second
 * ssh SIGKILLs the remote gate's whole process tree by pid: the process-group leader the gate script records
 * (`REMOTE_GATE_PID_LINE`) and every descendant, including the fast-test runs that sit in their own process groups.
 * The tree is frozen (SIGSTOP) until no new descendant appears, so nothing forks past the kill. The remote script's
 * cleanup trap then removes the worktree and the local ssh closes; past `remoteGateKillGraceMs` it is SIGKILLed. The
 * caller reports the run as an infra fault (merge-infra-verdict `inconclusive('timeout')`, exit 75), never a verdict.
 */
import type { ChildProcess } from 'node:child_process'
import { inconclusive, type InfraVerdict } from './merge-infra-verdict.mts'
import { resolveMergeGateHangBudget } from '../../src/server/core/budgets/run-safety-budgets-merge-gate.ts'
import {
  remoteProcessGroupRunLines,
  type RemoteSshIo,
  SSH_KILL_GRACE_MS,
} from './pool-remote-run.mts'
import { shellQuote, sshConnectArgs } from './pool-remote-run.mts'

const REMOTE_GATE_PID_FILE = 'gate.pid'
const REMOTE_SCRIPT_PID_FILE = 'script.pid'
const REMOTE_TMP_RE = /^\/[A-Za-z0-9._/@+-]+$/
/** Freeze rounds before the kill: each round SIGSTOPs every descendant found so far. */
const TREE_FREEZE_ROUNDS = 10

/**
 * Gate-script line (right after `REMOTE_TMP=`) recording the script's own pid: a ceiling that fires during setup
 * (bundle fetch, worktree lock), before the gate pid exists, kills that tree instead (its cleanup trap cannot run).
 */
export const REMOTE_GATE_SCRIPT_PID_LINE = `printf '%s\\n' "$$" > "$REMOTE_TMP/${REMOTE_SCRIPT_PID_FILE}"`

/** Gate-script line (after `CMD_PID=$!`) recording the gate's process-group leader for the ceiling kill. */
const REMOTE_GATE_PID_LINE = `printf '%s\\n' "$CMD_PID" > "$REMOTE_TMP/${REMOTE_GATE_PID_FILE}"`

/**
 * Remote gate-script lines running `gateCmd` in $WT as its own process group with its leader recorded for the ceiling
 * kill; a failed gate exits with its status (through the EXIT trap), a green one continues under `set -e`.
 */
export function remoteGateRunLines(gateCmd: string): string[] {
  return [
    ...remoteProcessGroupRunLines(gateCmd, REMOTE_GATE_PID_LINE, 'own-slice'),
    // A finished gate's pid may be reused: from here on a ceiling kill targets the script's own tree.
    `rm -f "$REMOTE_TMP/${REMOTE_GATE_PID_FILE}"`,
    'if [ "$cmd_rc" -ne 0 ]; then exit "$cmd_rc"; fi',
    'set -e',
  ]
}

/** POSIX sh run over a second ssh: SIGKILL the recorded gate pid (else the script pid) and every descendant (frozen first). */
export function buildRemoteTreeKillScript(remoteTmp: string): string {
  if (!REMOTE_TMP_RE.test(remoteTmp) || remoteTmp.split('/').includes('..'))
    throw new TypeError(`invalid remote tmp dir ${JSON.stringify(remoteTmp)}`)
  const gatePid = shellQuote(`${remoteTmp}/${REMOTE_GATE_PID_FILE}`)
  const scriptPid = shellQuote(`${remoteTmp}/${REMOTE_SCRIPT_PID_FILE}`)
  // BFS over `ps` pid/ppid pairs from the root pid; prints the root and every descendant.
  const awk =
    '{ kid[$2] = kid[$2] " " $1 } END { out = r; q = r; while (q != "") { n = split(q, a, " "); q = "";' +
    ' for (i = 1; i <= n; i++) { m = split(kid[a[i]], c, " ");' +
    ' for (j = 1; j <= m; j++) { out = out " " c[j]; q = q " " c[j] } } } print out }'
  return [
    `P=$(cat ${gatePid} 2>/dev/null || true); what=gate`,
    `if [ -z "$P" ]; then P=$(cat ${scriptPid} 2>/dev/null || true); what=setup-script; fi`,
    `case "$P" in ''|*[!0-9]*) echo "kovo-gate-ceiling: no remote pid in ${remoteTmp}" >&2; exit 3 ;; esac`,
    `tree() { ps -e -o pid= -o ppid= | awk -v r="$P" ${shellQuote(awk)}; }`,
    'all=""; i=0',
    `while [ "$i" -lt ${TREE_FREEZE_ROUNDS} ]; do`,
    '  t=$(tree)',
    '  if [ "$t" = "$all" ]; then break; fi',
    '  all=$t',
    '  kill -s STOP $all 2>/dev/null',
    '  i=$((i + 1))',
    'done',
    'kill -s KILL $all 2>/dev/null',
    'kill -s KILL -- "-$P" 2>/dev/null',
    'set -- $all',
    'echo "kovo-gate-ceiling: SIGKILLed $# remote process(es) under $what pid $P" >&2',
    'exit 0',
  ].join('\n')
}

export interface RemoteGateCeiling {
  /** The local ssh stream child (`spawnStreamingPromise` onSpawn). */
  attach(child: ChildProcess): void
  /** Cancel the running remote gate even if its local ssh stream already disconnected. */
  cancel(): void
  /** Disarm once the stream closed and drain any remote cancellation before releasing the lease. */
  settle(): Promise<InfraVerdict<never> | null>
}

/** Arm the ceiling for one remote gate stream; `remoteTmp` holds the gate script's `REMOTE_GATE_PID_LINE` file. */
export function armRemoteGateCeiling(
  io: RemoteSshIo & { readonly remoteTmp: string; readonly say: (line: string) => void },
): RemoteGateCeiling {
  const wallMs = resolveMergeGateHangBudget('remoteGateWallMs', io.env)
  const graceMs = resolveMergeGateHangBudget('remoteGateKillGraceMs', io.env)
  const script = buildRemoteTreeKillScript(io.remoteTmp)
  let child: ChildProcess | null = null
  let fault: InfraVerdict<never> | null = null
  let killing: Promise<void> | null = null
  let grace: NodeJS.Timeout | null = null
  const killRemote = async (): Promise<void> => {
    const args = [...sshConnectArgs(io.sshTimeoutMs), '--', io.host, script]
    let note: string
    try {
      const killed = await io.execCmd(io.sshBin, args, {
        env: io.env,
        timeoutMs: io.sshTimeoutMs + SSH_KILL_GRACE_MS,
      })
      note = `${killed.stderr}`.trim() || killed.error || `code ${killed.code}`
    } catch (err) {
      note = String(err)
    }
    io.say(`[pool-scheduler] REMOTE_GATE_CEILING_KILL host=${io.host} ${note}`)
    // The remote cleanup trap runs once the gate is gone and the ssh closes with it; else SIGKILL it after the grace.
    grace = setTimeout(() => child?.kill('SIGKILL'), graceMs)
    grace.unref()
  }
  const stop = (kind: 'timeout' | 'crash', reason: string) => {
    if (killing) return
    const detail =
      kind === 'timeout'
        ? `wall-clock ceiling ${wallMs}ms (MERGE_GATE_HANG_BUDGETS.remoteGateWallMs) reached; remote process tree SIGKILLed`
        : 'cancelled by coordinator'
    fault = inconclusive(kind, `remote gate @${io.host}: ${detail} (no verdict)`)
    io.say(
      `[pool-scheduler] REMOTE_GATE_CEILING host=${io.host} ${reason}: SIGKILL remote gate process tree`,
    )
    killing = killRemote()
  }
  const wall = setTimeout(() => stop('timeout', `wall_ms=${wallMs} ceiling reached`), wallMs)
  return {
    attach(c) {
      child = c
    },
    cancel() {
      stop('crash', 'cancelled')
    },
    async settle() {
      clearTimeout(wall)
      try {
        await killing
        return fault
      } finally {
        if (grace !== null) clearTimeout(grace)
        child = null
      }
    },
  }
}
