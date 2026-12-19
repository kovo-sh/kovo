/**
 * Setup phase of one `pool-scheduler remote-gate` script (buildRemoteGateScript). Everything before the gate command
 * runs (bundle fetch, slot lease, worktree checkout, deps link) runs under `set -eu`, so a setup fault (a corrupt
 * bundle, git exit 128, a full disk) would leave the script with that raw status, which reads as the gate's own exit:
 * a conclusive `gate_failed` on a branch the gate never saw. The script marks its phase instead: the EXIT trap of a
 * non-zero run still in `setup` emits the distinct `REMOTE_GATE_SETUP_FAULT` stderr line, and runRemoteGate maps it to
 * merge-infra-verdict `inconclusive('setup')` (exit 75, fallbackLocal), whatever status the script ended with.
 */
import { inconclusive, type InfraVerdict } from './merge-infra-verdict.mts'
import { shellQuote } from './pool-remote-run.mts'

const REMOTE_GATE_SETUP_FAULT = 'REMOTE_GATE_SETUP_FAULT'

/** First script line after `set -eu`: the run starts in its setup phase. */
export const REMOTE_GATE_SETUP_PHASE_LINE = 'REMOTE_GATE_PHASE=setup'

/** Right before the gate command: from here a non-zero status is the gate's own verdict. */
export const REMOTE_GATE_RUN_PHASE_LINE = 'REMOTE_GATE_PHASE=gate'

/**
 * EXIT-trap line (right after `rc=$?`): a setup-phase run that failed names its fault on stderr. The marker carries
 * the run's `runId` (never exported to the gate's env), so gate output under test cannot forge a setup fault.
 */
export function remoteGateSetupFaultTrapLine(runId: string): string {
  const marker = shellQuote(`${REMOTE_GATE_SETUP_FAULT} run=${runId}`)
  return `  if [ "$rc" -ne 0 ] && [ "\${REMOTE_GATE_PHASE:-setup}" = setup ]; then echo ${marker} "rc=$rc" >&2; fi`
}

/** One remote stderr line -> this run's setup-fault verdict, or null when the line is not its marker. */
export function remoteGateSetupFault(
  line: string,
  runId: string,
  host: string,
): InfraVerdict<never> | null {
  const marker = `${REMOTE_GATE_SETUP_FAULT} run=${runId} `
  if (!line.startsWith(marker)) return null
  const rc = line.slice(marker.length).trim()
  return inconclusive('setup', `remote gate @${host}: setup failed before the gate ran (${rc})`)
}
