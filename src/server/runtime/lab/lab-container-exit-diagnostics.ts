/**
 * Boot-failure diagnostics of lab containers (`layer: runtime`, split from `lab-runner-base.ts`): the container's
 * `State` (status, exit code, OOM kill, engine error, last healthcheck output) and a bounded `docker logs --tail`
 * excerpt, both read BEFORE the container is removed. Every container-produced byte (logs, healthcheck output, engine
 * error) passes the container's own env-value sanitizer first: a probe that echoes a DSN or a secret env value never
 * reaches a persisted failure message.
 */
import { z } from 'zod'
import type { LogSanitizerPort } from '../../core/ports/kovo-scan-runtime-logs.ts'
import {
  LAB_EXIT_DIAGNOSTIC_BYTES,
  LAB_EXIT_INSPECT_TIMEOUT_MS,
  LAB_EXIT_LOG_BYTES,
} from '../../core/budgets/run-safety-budgets-lab.ts'
import { LAB_BOOT_LOG_TAIL_LINES } from '../../run-safety-budgets.ts'
import * as logSanitizer from './log-sanitizer.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'

const labContainerStateSchema = z.object({
  Status: z.string(),
  ExitCode: z.number(),
  OOMKilled: z.boolean(),
  Error: z.string().optional(),
  Health: z
    .object({
      Status: z.string(),
      Log: z
        .array(z.object({ ExitCode: z.number(), Output: z.string() }))
        .nullable()
        .optional(),
    })
    .nullable()
    .optional(),
})
type LabContainerState = z.infer<typeof labContainerStateSchema>

/** The container's env-value sanitizer (its env values are secrets), or why its env could not be read. */
type LabEnvScrub =
  | { readonly kind: 'env'; readonly sanitizer: LogSanitizerPort }
  | { readonly kind: 'unavailable'; readonly detail: string }

async function labContainerEnvScrub(
  docker: DockerRunner,
  containerName: string,
): Promise<LabEnvScrub> {
  try {
    const signal = AbortSignal.timeout(LAB_EXIT_INSPECT_TIMEOUT_MS)
    const env = await logSanitizer.labContainerEnvValues(docker, containerName, signal)
    return {
      kind: 'env',
      sanitizer: logSanitizer.createTargetLogSanitizer(logSanitizer.labEnvSecretSources(env)),
    }
  } catch (envErr) {
    const message = envErr instanceof Error ? envErr.message : String(envErr)
    const failure = logSanitizer.createTargetLogSanitizer(logSanitizer.labEnvSecretSources([]))
    return { kind: 'unavailable', detail: failure.sanitizeServerChunk(message) }
  }
}

/** Container-produced free text (healthcheck output, engine error) through the env sanitizer; withheld without one. */
function scrubLabText(scrub: LabEnvScrub, text: string): string {
  return scrub.kind === 'env'
    ? scrub.sanitizer.sanitizeServerChunk(text)
    : `[withheld: container env unreadable: ${scrub.detail}]`
}

/**
 * Bounded, newline-aligned `docker logs --tail` excerpt of a failed lab container, redacted by the log-only sanitizer
 * (its env values are secrets; a sidecar's SQL literals are masked). `logs` merges stdout AND stderr; the live runner
 * bounds the read (`runEngineArgv` -> `runEngineArgvTail`). A failure is reported through the same sanitizer, never raw.
 */
async function labContainerExitLogs(
  docker: DockerRunner,
  containerName: string,
  scrub: LabEnvScrub,
  lineSanitize: (sanitizer: LogSanitizerPort) => logSanitizer.LogLineSanitize,
): Promise<string> {
  const sanitizer =
    scrub.kind === 'env'
      ? scrub.sanitizer
      : logSanitizer.createTargetLogSanitizer(logSanitizer.labEnvSecretSources([]))
  let raw: string
  try {
    const signal = AbortSignal.timeout(LAB_EXIT_INSPECT_TIMEOUT_MS)
    raw = await docker(['logs', '--tail', String(LAB_BOOT_LOG_TAIL_LINES), containerName], signal)
  } catch (logsErr) {
    const message = logsErr instanceof Error ? logsErr.message : String(logsErr)
    return `logs unavailable: ${sanitizer.sanitizeServerChunk(message)}`
  }
  // Without the container's env there is nothing to redact its secret values with: the excerpt is withheld.
  if (scrub.kind === 'unavailable') return `logs unavailable: ${scrub.detail}`
  const tail = logSanitizer.redactedLogTail(
    raw.trimEnd(),
    LAB_EXIT_LOG_BYTES,
    sanitizer,
    lineSanitize,
  )
  if (!tail.text) return 'logs: (empty)'
  const cut = tail.truncated
    ? `, truncated: last ${LAB_EXIT_LOG_BYTES} of ${tail.totalBytes} bytes`
    : ''
  return `logs(tail ${LAB_BOOT_LOG_TAIL_LINES}${cut}):\n${tail.text}`
}

/** The container's `State`, or the inspect failure (reported, never swallowed). */
async function inspectLabContainerState(
  docker: DockerRunner,
  containerName: string,
): Promise<{ kind: 'state'; state: LabContainerState } | { kind: 'unavailable'; detail: string }> {
  try {
    const raw = await docker(
      ['inspect', '--type', 'container', '--format', '{{json .State}}', containerName],
      AbortSignal.timeout(LAB_EXIT_INSPECT_TIMEOUT_MS),
    )
    return {
      kind: 'state',
      state: labContainerStateSchema.parse(JSON.parse(raw.trim()) as unknown),
    }
  } catch (inspectErr) {
    const message = inspectErr instanceof Error ? inspectErr.message : String(inspectErr)
    return { kind: 'unavailable', detail: `state unavailable: ${message}` }
  }
}

/**
 * Status / exit code / OOM kill / engine error / last healthcheck output, byte-bounded with a truncation marker. The
 * engine error and the healthcheck output are container-produced (a probe may echo a DSN or a secret env value), so
 * both pass the container's env sanitizer before they are folded into a persisted boot failure.
 */
function describeLabContainerState(state: LabContainerState, scrub: LabEnvScrub): string {
  const parts = [
    `status=${state.Status}`,
    `exitCode=${state.ExitCode}`,
    `oomKilled=${state.OOMKilled}`,
  ]
  if (state.Error) parts.push(`error=${JSON.stringify(scrubLabText(scrub, state.Error))}`)
  const lastProbe = state.Health?.Log?.at(-1)
  if (state.Health) parts.push(`health=${state.Health.Status}`)
  if (lastProbe)
    parts.push(
      `lastHealthcheck(exit=${lastProbe.ExitCode})=${JSON.stringify(scrubLabText(scrub, lastProbe.Output.trim()))}`,
    )
  const detail = parts.join(' ')
  const bytes = Buffer.from(detail, 'utf8')
  if (bytes.length <= LAB_EXIT_DIAGNOSTIC_BYTES) return detail
  return (
    `${bytes.subarray(0, LAB_EXIT_DIAGNOSTIC_BYTES).toString('utf8')}` +
    `… [truncated ${bytes.length - LAB_EXIT_DIAGNOSTIC_BYTES} bytes]`
  )
}

/**
 * Rewraps a lab container boot failure (an early exit or an HTTP discovery timeout of the primary) with the container's
 * `State` and a bounded `docker logs --tail` excerpt of its stdout + stderr, both read BEFORE the container is removed,
 * so a failure is never an opaque bridge-IP / probe error. An inspect or logs failure is reported, never swallowed.
 */
export async function withLabContainerExitDiagnostics(
  docker: DockerRunner,
  containerName: string,
  err: unknown,
): Promise<Error> {
  const message = err instanceof Error ? err.message : String(err)
  const inspected = await inspectLabContainerState(docker, containerName)
  const scrub = await labContainerEnvScrub(docker, containerName)
  const detail =
    inspected.kind === 'state'
      ? describeLabContainerState(inspected.state, scrub)
      : inspected.detail
  const logs = await labContainerExitLogs(
    docker,
    containerName,
    scrub,
    logSanitizer.serverLineSanitize,
  )
  return new Error(`${message} (lab container ${containerName}: ${detail}; ${logs})`, {
    cause: err,
  })
}

/**
 * Appends every sidecar that is no longer running (crashed, OOM-killed, exited) — its state plus a bounded stdout +
 * stderr log tail — to a primary boot failure, so a dead DB / cache / worker is visible next to the primary's own
 * diagnostics. A running sidecar adds nothing; a sidecar whose state cannot be read is reported as such.
 */
export async function withLabSidecarExitDiagnostics(
  docker: DockerRunner,
  sidecarContainerNames: readonly string[],
  err: unknown,
): Promise<Error> {
  const message = err instanceof Error ? err.message : String(err)
  const notes: string[] = []
  for (const containerName of sidecarContainerNames) {
    const inspected = await inspectLabContainerState(docker, containerName)
    if (
      inspected.kind === 'state' &&
      inspected.state.Status === 'running' &&
      !inspected.state.OOMKilled
    )
      continue
    const scrub = await labContainerEnvScrub(docker, containerName)
    const detail =
      inspected.kind === 'state'
        ? describeLabContainerState(inspected.state, scrub)
        : inspected.detail
    const logs = await labContainerExitLogs(
      docker,
      containerName,
      scrub,
      logSanitizer.sqlLineSanitize,
    )
    notes.push(`(lab sidecar ${containerName}: ${detail}; ${logs})`)
  }
  if (notes.length === 0) return err instanceof Error ? err : new Error(message)
  return new Error(`${message} ${notes.join(' ')}`, { cause: err })
}
