/**
 * Remote job launch transport (pool-scheduler `runRemoteJob`). The job script (and the dispatch prompt it carries
 * inside `cmd`) never rides an exec argument:
 *   - the ssh argv holds only a tiny bootstrap; the job script arrives on ssh stdin, is written to the run's 0700
 *     remote temp dir, size-checked (a truncated script never runs) and executed by /bin/sh;
 *   - inside the script `cmd` is materialised as a file by the `printf` builtin (no exec), and the process-group
 *     runner execs `bash <file>` instead of `bash -c <cmd>`.
 * So the only remaining per-argument ceiling is the coordinator's own `bash -c` / `--cmd` argv, which kovo-dispatch
 * checks with `execArgOverflow` before placement.
 *
 * A remote run that ends before the job script reached its launch point (ssh spawn error, unreachable host,
 * truncated script, bundle fetch / worktree setup failure) is an infra fault (merge-infra-verdict `inconclusive`):
 * the caller reports the cause and retries elsewhere instead of recording a job failure. A run that DID launch the job
 * but whose ssh stream then exits 255 on a node that no longer answers a probe (preempted / unreachable), or that
 * answers with a new boot id (power-cycled under the job), is the same infra class (`node_lost`, INFRA_FAULT_EXIT):
 * see `attributePostStartExit`.
 */
import { constants as osConstants } from 'node:os'
import {
  INFRA_FAULT_EXIT,
  assertNever,
  childVerdict,
  conclusive,
  exitStatus,
} from './merge-infra-verdict.mts'
import type { ChildExit, InfraVerdict } from './merge-infra-verdict.mts'
import { classifyPostStartIdentity, parseNodeIdentity } from './node-boot-identity.mts'
import { shellQuote } from './pool-remote-run.mts'
import type { StreamResult } from './pool-remote-run.mts'

/** Linux MAX_ARG_STRLEN (32 pages): the ceiling of ONE execve argv / env string, its trailing NUL included. */
export const EXEC_ARG_MAX_BYTES = 32 * 4096

/** Why `value` cannot be passed as one exec argument (null = it fits). */
export function execArgOverflow(label: string, value: string): string | null {
  const bytes = Buffer.byteLength(value, 'utf8')
  if (bytes < EXEC_ARG_MAX_BYTES) return null
  return (
    `${label} is ${bytes} bytes, over the ${EXEC_ARG_MAX_BYTES - 1}-byte per-argument exec limit ` +
    '(Linux MAX_ARG_STRLEN); trim the brief and point at files instead'
  )
}

/** Printed on stderr right before the job command launches; a run without it never started the job. */
export const REMOTE_JOB_STARTED_MARKER = '__KOVO_REMOTE_JOB_STARTED__='

/** Stderr lines kept for a launch-fault report (each clipped to `TAIL_LINE_MAX_CHARS`). */
const TAIL_LINES = 12
const TAIL_LINE_MAX_CHARS = 400 // kovo-cap: render:lane=batch-log-line (one-line launch-fault report)

/**
 * Job-script lines that write `cmd` to `<remoteTmp>/job-cmd.sh` and announce the launch, plus the short command the
 * process-group runner execs in its place.
 */
export function remoteJobCmdLaunch(
  cmd: string,
  remoteTmp: string,
): { lines: string[]; launch: string } {
  const file = shellQuote(`${remoteTmp}/job-cmd.sh`)
  return {
    lines: [
      `printf '%s\\n' ${shellQuote(cmd)} > ${file}`,
      `printf '\\n%s1\\n' ${shellQuote(REMOTE_JOB_STARTED_MARKER)} >&2`,
    ],
    launch: `exec bash ${file}`,
  }
}

/** The ssh remote command: read the job script from stdin into `remoteTmp`, refuse a truncated copy, run it. */
export function remoteJobBootstrap(remoteTmp: string, script: string): string {
  const bytes = Buffer.byteLength(script, 'utf8')
  return [
    `f=${shellQuote(`${remoteTmp}/job.sh`)}`,
    'umask 077',
    'cat > "$f" || exit 1',
    'n=$(wc -c < "$f")',
    `if [ $n -ne ${bytes} ]; then echo "[remote-launch] job script truncated: $n of ${bytes} bytes" >&2; exit 1; fi`,
    'exec /bin/sh "$f"',
  ].join('; ')
}

/** Bounded tail of the ssh stream's passthrough stderr (the cause of a launch fault). */
export function createStderrTail(): { push(line: string): void; text(): string } {
  const lines: string[] = []
  return {
    push(line) {
      if (!line.trim()) return
      lines.push(
        line.length > TAIL_LINE_MAX_CHARS ? `${line.slice(0, TAIL_LINE_MAX_CHARS - 1)}…` : line,
      )
      if (lines.length > TAIL_LINES) lines.shift()
    },
    text: () => lines.join(' ⏎ '),
  }
}

const SIGNAL_NAMES = new Map(
  Object.entries(osConstants.signals).map(([name, n]) => [128 + n, name]),
)

/** spawnStreamingPromise result -> ChildExit: 128 + n of a real signal is `signaled`; ssh's own 255 stays `exited`. */
function streamExit(run: StreamResult): ChildExit {
  if (run.code === null) return { kind: 'spawn_error', message: run.error ?? 'spawn_failed' }
  const signal = SIGNAL_NAMES.get(run.code)
  return signal ? { kind: 'signaled', signal } : { kind: 'exited', code: run.code }
}

/** A started job's exit status is its verdict; any run that never launched the job is inconclusive (infra). */
export function remoteLaunchVerdict(
  run: StreamResult,
  started: boolean,
  label: string,
): InfraVerdict<number> {
  if (started && run.code !== null) return conclusive(run.code)
  return childVerdict<number>(streamExit(run), `${label}: job never launched`, () => null)
}

/** OpenSSH's own exit status (connection dropped, host unreachable); a remote job can also exit 255 by itself. */
export const SSH_TRANSPORT_EXIT = 255

/** Who owns a started job's ssh exit: the job (its real exit status stands) or the node (lost mid-run). */
export type PostStartAttribution =
  | { readonly kind: 'job_exit' }
  | {
      readonly kind: 'node_lost'
      readonly exitCode: typeof INFRA_FAULT_EXIT
      readonly detail: string
    }

/**
 * Attribute a launched job's ssh exit. Only a post-start SSH_TRANSPORT_EXIT is ambiguous (ssh's own failure vs the
 * job exiting 255), so only then is the node re-probed with `buildNodeIdentityProbeScript` (node-boot-identity.mts):
 * an unreachable node is `node_lost` (INFRA_FAULT_EXIT, never a job failure; run-batch retries it once on a healthy
 * sibling), and so is a reachable one that rebooted since `preflightBootId` (a power cut shorter than the ssh
 * keepalive) or whose job owner died without an exit record. Otherwise the job's own 255 stands. Every other exit
 * (0, 1, 2, ...) is the job's verdict and is never probed. `started` is false for a run that never launched the job
 * or already announced a result (those have their own paths).
 */
export async function attributePostStartExit(
  run: StreamResult,
  started: boolean,
  host: string,
  probe: () => Promise<{
    readonly code: number | null
    readonly stdout: string
    readonly error?: string
  }>,
  preflightBootId: string | null,
): Promise<PostStartAttribution> {
  if (!started || run.code !== SSH_TRANSPORT_EXIT) return { kind: 'job_exit' }
  const reprobe = await probe()
  const lost = (detail: string): PostStartAttribution => ({
    kind: 'node_lost',
    exitCode: INFRA_FAULT_EXIT,
    detail: `ssh exit ${SSH_TRANSPORT_EXIT} after job start; ${host} ${detail}`,
  })
  if (reprobe.code === null || reprobe.code === SSH_TRANSPORT_EXIT) {
    return lost(`unreachable on re-probe (${reprobe.error ?? `exit=${reprobe.code}`})`)
  }
  // Any answer from the remote shell proves the node is up NOW; its boot id / owner evidence says whether it stayed up.
  const owner = classifyPostStartIdentity(preflightBootId, parseNodeIdentity(reprobe.stdout))
  return owner.kind === 'node_lost' ? lost(owner.why) : { kind: 'job_exit' }
}

/** `exit=` / `signal=` fields of a launch-fault report, from the typed ChildExit only. */
function exitFields(exit: ChildExit): string {
  switch (exit.kind) {
    case 'spawn_error':
      return `exit=spawn_error:${exit.message} signal=-`
    case 'signaled':
      return `exit=${exitStatus(exit)} signal=${exit.signal}`
    case 'timed_out':
      return `exit=${exitStatus(exit)} signal=-`
    case 'exited':
      return `exit=${exit.code} signal=-`
    default:
      return assertNever(exit)
  }
}

/** One batch-log line naming the cause: exit status, signal, stdin delivery error and the stderr tail. */
export function formatRemoteLaunchFault(
  host: string,
  run: StreamResult,
  detail: string,
  tail: string,
): string {
  const stdin = run.stdinError ? ` stdin=${run.stdinError}` : ''
  const quoted = (s: string) => `"${s.replaceAll('"', "'")}"`
  return (
    `[pool-scheduler] REMOTE_LAUNCH_FAILED host=${host} ${exitFields(streamExit(run))}${stdin} ` +
    `detail=${quoted(detail)} stderr_tail=${quoted(tail || '(none)')}`
  )
}
