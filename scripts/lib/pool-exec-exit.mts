/**
 * pool-exec remote run exit: the remote command's OWN status is a verdict only when it was read back; every transport
 * or setup fault (ssh spawn error, ssh's own 255, a setup step failing under `set -e`, a stream that died before the
 * command reported) is INFRA_FAULT_EXIT, never a job failure (`run-fast-tests --pool` reads exit 1 as a test failure).
 *
 * The remote exec script prints `POOL_EXEC_CMD_RC_MARKER<rc>` on stderr right after the command exits; the ssh exit
 * stands only when it equals that read-back rc (a later artifact-stage / cleanup fault, or ssh dropping after the
 * command finished, is no verdict).
 */
import { INFRA_FAULT_EXIT, assertNever } from './merge-infra-verdict.mts'

/** Stderr marker carrying the remote command's exit status (swallowed from the passthrough stream). */
export const POOL_EXEC_CMD_RC_MARKER = '__KOVO_POOL_EXEC_CMD_RC__='

/** Remote script line (after `cmd_rc=$?`): announce the command's own exit status. */
export const POOL_EXEC_CMD_RC_LINE = `printf '\\n%s%s\\n' '${POOL_EXEC_CMD_RC_MARKER}' "$cmd_rc" >&2`

/** How a remote pool-exec stream ended. */
export type PoolExecRemoteEnd =
  | { readonly kind: 'status'; readonly code: number }
  | { readonly kind: 'transport'; readonly detail: string }

/** Parse one stderr line: the read-back rc, or null when the line is not the marker. */
export function parseCmdRcLine(line: string): number | null {
  if (!line.startsWith(POOL_EXEC_CMD_RC_MARKER)) return null
  const raw = line.slice(POOL_EXEC_CMD_RC_MARKER.length).trim()
  return /^\d{1,3}$/.test(raw) ? Number(raw) : null
}

/** Classify the ssh stream exit against the read-back command rc (null = the command never reported). */
export function classifyRemoteExecEnd(
  sshCode: number | null,
  cmdRc: number | null,
): PoolExecRemoteEnd {
  if (sshCode === null) return { kind: 'transport', detail: 'ssh spawn failed (no exit status)' }
  if (cmdRc === null)
    return {
      kind: 'transport',
      detail: `ssh exit ${sshCode} before the command reported its status`,
    }
  if (sshCode !== cmdRc)
    return { kind: 'transport', detail: `ssh exit ${sshCode} != command exit ${cmdRc}` }
  return { kind: 'status', code: sshCode }
}

export function remoteExecEndExit(end: PoolExecRemoteEnd): number {
  switch (end.kind) {
    case 'status':
      return end.code
    case 'transport':
      return INFRA_FAULT_EXIT
    default:
      return assertNever(end)
  }
}
