/**
 * A registry row tool's OWN exit on the post-job remote route (merge-train-manifest-conflict.mts `runOnRowHost`).
 *
 * `pool-scheduler.mjs remote-exec`'s process status is the transport's, not the tool's: a bundle ship error, an
 * out.bundle / pull-back failure, a fatal throw, a missing resultSha (post-job-remote-offload.mts) and an ssh 75 / null
 * code (`remoteJobExitCode`) exit INFRA_FAULT_EXIT, yet a `sh -c` wrapper status is not the tool's. So the remote command runs the tool
 * under `sh -c` that prints `<nonce><rc>` on stderr the moment the tool exits (a fresh random nonce per run, so tool
 * output cannot forge it). Only that attested rc is the tool's exit; a failed remote run without it named no verdict
 * and reads as INFRA_FAULT_EXIT (merge-infra-verdict: inconclusive in both `childVerdict` fences and `gateVerdict`).
 */
import { randomBytes } from 'node:crypto'
import { type ChildExit, INFRA_FAULT_EXIT, shellExit } from './merge-infra-verdict.mts'

/** Runs `"$@"`, then reports its status behind the nonce (`$0`) on stderr and exits with it. */
const ATTEST_SCRIPT = `"$@"; rc=$?; printf '\\n%s%s\\n' "$0" "$rc" >&2; exit "$rc"`

export interface AttestedRowTool {
  /** The remote argv: the tool wrapped in the attesting `sh -c` (argv[0] = this node -> `node` on the remote). */
  readonly argv: readonly string[]
  /** A FAILED remote run's exit: the attested tool rc, else INFRA_FAULT_EXIT (the transport named no verdict). */
  readonly remoteExit: (stderr: string) => ChildExit
}

export function attestRowTool(argv: readonly string[]): AttestedRowTool {
  const nonce = `KOVO_ROW_TOOL_EXIT_${randomBytes(12).toString('hex')}=`
  const [head = '', ...rest] = argv
  const tool = [head === process.execPath ? 'node' : head, ...rest]
  return {
    argv: ['sh', '-c', ATTEST_SCRIPT, nonce, ...tool],
    remoteExit: stderr => {
      const line = stderr
        .split('\n')
        .map(l => l.trim())
        .findLast(l => l.startsWith(nonce))
      const rc = line === undefined ? '' : line.slice(nonce.length)
      const code = rc === '' ? Number.NaN : Number(rc)
      // rc 0 + a failed transport (e.g. the readback commit or pull-back failed): the tool passed, no verdict here.
      return Number.isSafeInteger(code) && code > 0
        ? shellExit(code)
        : { kind: 'exited', code: INFRA_FAULT_EXIT }
    },
  }
}
