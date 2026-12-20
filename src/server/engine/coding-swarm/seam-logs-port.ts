/**
 * The run's `kovo.targetLogs` seam binding (`seam.v9TargetLogs`, a required seam member): the ONE live seam builder
 * (`buildV9LiveSeam`, behind prod, `--no-llm` and the in-process arena cell alike) binds `sessionTargetLogs`; an
 * in-process cell may inject its own (`InProcessExecutionSeamOptions.targetLogs`). A run with neither a lab target
 * nor a loopback primary origin is the typed `unavailable` (`no_lab_target`): every explore read answers
 * `available: false`, never raw text or an empty success.
 */
import { peekSharedLabRunner } from '../../lab-runner.ts'
import {
  bindLabTargetLogReader,
  isLoopbackOrigin,
  type LabLogScope,
  type TargetLogSessionSecrets,
} from '../../runtime/lab/target-log-discovery.ts'
import { labTargetLogEngine } from '../../runtime/lab/target-log-reader.ts'
import type { ProveLogsPort } from '../../verify/coding-prove/prove-logs.ts'
import type { V9Option7ExecutionSeam } from '../index.ts'
import type { LiveRunSession } from '../live-bootstrap.ts'

declare module '../index.ts' {
  interface V9Option7ExecutionSeam {
    /** The run's target log reader (`kovo.targetLogs`, explore rounds only); `unavailable` => typed refusal. */
    readonly v9TargetLogs: ProveLogsPort
  }
}

type TargetLogsSession = Pick<LiveRunSession, 'graph' | 'run' | 'secrets' | 'personas' | 'primaryOrigin'>

/** The session secrets every target log line is redacted of: persona / custody, broker and planted-canary values. */
function sessionLogSecrets(session: TargetLogsSession): TargetLogSessionSecrets {
  const runId = session.run.id
  return {
    runSecrets: () => session.secrets,
    brokerSecrets: () => session.graph.broker.getRegisteredSecrets(runId),
    canaryValues: () =>
      [...session.personas.values()].flatMap(p => [
        ...p.canaryMarkers,
        ...(p.plantedRows ?? []).map(row => row.plaintext),
      ]),
  }
}

/**
 * The session's target log port: the lab the shared LabRunner booted (or adopted) for this run, else the compose
 * project publishing the run's LOOPBACK primary origin (a CLI-booted lab, a warm-farm arena target attached with no
 * LabRunner in the process); a public non-loopback origin is `no_lab_target` even when a LabRunner exists. The lab's
 * DB logins and container env are discovered live (`target-log-discovery.ts`) and redacted next to the session
 * secrets. The run graph scope disposes the reader on session teardown (DB query-log restore).
 */
export function sessionTargetLogs(session: TargetLogsSession): ProveLogsPort {
  const labRunner = peekSharedLabRunner()
  const origin = session.primaryOrigin
  const scope: LabLogScope | null =
    labRunner?.labLogScopeFor(session.run.id) ??
    (isLoopbackOrigin(origin) ? { kind: 'attach', origin } : null)
  if (scope === null) return { kind: 'unavailable', reason: 'no_lab_target' }
  const reader = bindLabTargetLogReader({
    secrets: sessionLogSecrets(session),
    scope,
    // No LabRunner in the process (warm-farm attach): the process env names the engine, as a default LabRunner's does.
    engine: labRunner?.targetLogEngine() ?? labTargetLogEngine(process.env),
  })
  session.graph.scope.defer('target-log-reader', () => reader.dispose())
  return { kind: 'bound', reader }
}

/**
 * The prove host's `targetLogs` port of `seam`, counted by binding kind (`kernel.target_logs_<kind>`). A seam assembled
 * outside the type system (a cast fake, a decoded fixture) that lacks the member fails closed as the counted
 * `kernel.target_logs_undeclared` `no_lab_target`, never a crash of the kernel port.
 */
export function seamLogsPort(
  seam: Pick<V9Option7ExecutionSeam, 'v9TargetLogs'>,
  bump: (name: string) => void,
): ProveLogsPort {
  const port: ProveLogsPort | undefined = seam.v9TargetLogs
  if (port === undefined) {
    bump('kernel.target_logs_undeclared')
    return { kind: 'unavailable', reason: 'no_lab_target' }
  }
  bump(`kernel.target_logs_${port.kind}`)
  return port
}
