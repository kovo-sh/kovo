import { labOwnerLabelArgs } from '../../src/server/runtime/lab/lab-proxy-container-args.ts'
import { ContainerSupervisor } from '../../src/server/runtime/sandbox/container-supervisor.ts'

/**
 * `--label` argv of an engine object a test starts by hand in lab run `runId`. It names this process as the owner: a scan
 * that starts on the same host takes a lab container without one for an orphan, and removes it mid-test (`recoverAll`).
 */
export function labRunLabels(runId: string): string[] {
  const owner = new ContainerSupervisor({ ownerPid: process.pid }).ownerExtraLabels()
  return [
    ...['--label', 'dev.kovo.lab=1', '--label', `dev.kovo.run=${runId}`],
    ...labOwnerLabelArgs(owner),
  ]
}
