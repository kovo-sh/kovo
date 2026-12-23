/**
 * The run's `kovo.targetLogs` seam binding (`seam.v9TargetLogs`, a required seam member): the ONE live seam builder
 * (`buildV9LiveSeam`, behind prod, `--no-llm` and the in-process arena cell alike) binds `sessionTargetLogs`, the shared
 * LabRunner's sanitized reader; the in-process cell keeps that binding verbatim (no per-cell override).
 * No readable target (neither a lab nor a loopback origin) is the typed `unavailable` (`no_lab_target`): every explore
 * read answers `available: false` and the explore output renders no log hint, never raw text or an empty success.
 */
import { runtimeConfigEnv } from '../../core/config/index.ts'
import { peekSharedLabRunner } from '../../lab-runner.ts'
import { resolveLiveLabLogContext } from '../../runtime/lab/target-log-discovery.ts'
import {
  createTargetLogReader,
  isAttachableOrigin,
  labTargetLogEngine,
  type RunLogSecretSources,
  type TargetLogReaderPort,
} from '../../runtime/lab/target-log-reader.ts'
import { labStateDir } from '../../runtime/sandbox/container-supervisor.ts'
import type { ProveLogsPort } from '../../verify/coding-prove/prove-logs.ts'
import type { V9Option7ExecutionSeam } from '../index.ts'
import type { LiveRunSession } from '../live-bootstrap.ts'

declare module '../index.ts' {
  interface V9Option7ExecutionSeam {
    /** The run's target log reader (`kovo.targetLogs`, explore rounds only); `unavailable` => typed refusal. */
    readonly v9TargetLogs: ProveLogsPort
  }
}

type TargetLogsSession = Pick<
  LiveRunSession,
  'graph' | 'run' | 'secrets' | 'personas' | 'primaryOrigin'
>

/** The session secrets every target log line is redacted of: persona / custody, broker and planted-canary values. */
function sessionLogSecrets(session: TargetLogsSession): RunLogSecretSources {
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
 * The session's target log port: the shared LabRunner's reader of the lab it booted (or adopted) for this run, else of
 * the one compose project publishing the run's loopback primary origin (a CLI-booted lab, an arena target). With no
 * LabRunner in the process (a warm-farm arena target) the loopback origin is still attached, through the live env's
 * engine as a default LabRunner's would be. Neither a lab nor a loopback origin is the typed `unavailable`
 * (`no_lab_target`): never a bound port that can only refuse. The reader's log-only sanitizer redacts the session
 * secrets plus the target's own container env values and DB login passwords (`target-log-discovery.ts`, fail closed).
 * The run graph scope disposes it on session teardown (DB query-log restore).
 */
export function sessionTargetLogs(session: TargetLogsSession): ProveLogsPort {
  const labRunner = peekSharedLabRunner()
  const secrets = sessionLogSecrets(session)
  const origin = session.primaryOrigin
  const reader: TargetLogReaderPort | null =
    labRunner !== undefined
      ? labRunner.targetLogReaderFor(session.run.id, { secrets, attachOrigin: origin })
      : isAttachableOrigin(origin)
        ? createTargetLogReader({
            secrets,
            facts: (exec, signal) =>
              resolveLiveLabLogContext(exec, { kind: 'attach', origin }, signal),
            engine: labTargetLogEngine(runtimeConfigEnv()),
            stateDir: labStateDir(runtimeConfigEnv()),
          })
        : null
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
