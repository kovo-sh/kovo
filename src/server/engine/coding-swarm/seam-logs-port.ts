/**
 * The run's `kovo.targetLogs` seam binding (`seam.v9TargetLogs`, a required seam member): the ONE live seam builder
 * (`buildV9LiveSeam`, behind prod, `--no-llm` and the in-process arena cell alike) binds `sessionTargetLogs`, the shared
 * LabRunner's sanitized reader; an in-process cell may inject its own (`InProcessExecutionSeamOptions.targetLogs`).
 * No LabRunner in the process, or no readable target, is the typed `unavailable` (`no_lab_target`): every explore read
 * answers `available: false` and the explore output renders no log hint, never raw text or an empty success.
 */
import { peekSharedLabRunner } from '../../lab-runner.ts'
import type { ProveLogsPort } from '../../verify/coding-prove/prove-logs.ts'
import type { V9Option7ExecutionSeam } from '../index.ts'
import type { LiveRunSession } from '../live-bootstrap.ts'

declare module '../index.ts' {
  interface V9Option7ExecutionSeam {
    /** The run's target log reader (`kovo.targetLogs`, explore rounds only); `unavailable` => typed refusal. */
    readonly v9TargetLogs: ProveLogsPort
  }
}

/**
 * The session's target log port: the shared LabRunner's reader of the lab it booted for this run, else of the one
 * compose project publishing the run's loopback primary origin (a CLI-booted lab, an arena target). No LabRunner, or
 * neither a lab nor a loopback origin, is the typed `unavailable` (`no_lab_target`): never a bound port that can only
 * refuse. The reader's log-only sanitizer redacts the session's persona / custody secrets, the broker's registered run
 * secrets, every persona canary marker, and the target's own container env values and DB login passwords (discovered
 * by the reader, fail closed). The run graph scope disposes it on session teardown (DB query-log restore).
 */
export function sessionTargetLogs(
  session: Pick<LiveRunSession, 'graph' | 'run' | 'secrets' | 'personas' | 'primaryOrigin'>,
): ProveLogsPort {
  const labRunner = peekSharedLabRunner()
  if (labRunner === undefined) return { kind: 'unavailable', reason: 'no_lab_target' }
  const runId = session.run.id
  const reader = labRunner.targetLogReaderFor(runId, {
    secrets: {
      runSecrets: () => session.secrets,
      brokerSecrets: () => session.graph.broker.getRegisteredSecrets(runId),
      canaryValues: () => [...session.personas.values()].flatMap(p => p.canaryMarkers),
    },
    attachOrigin: session.primaryOrigin,
  })
  if (reader === null) return { kind: 'unavailable', reason: 'no_lab_target' }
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
