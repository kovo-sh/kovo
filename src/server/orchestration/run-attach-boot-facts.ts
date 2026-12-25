/**
 * Attach-mode boot facts: a run attached to a running loopback stack (`--origin`, no lab booted) never passes the lab's
 * own health wait (`lab-proxy.ts` `waitForHealthCheck`), so `originBootFactsOf(origin)` stayed `null` and the Turn-0
 * boot mount probe and attach forks both fell back to the root. This reads the attached primary container's own
 * declared healthcheck (`Config.Healthcheck.Test`, an engine fact) and records its health path before the turn source
 * drives the run. `observedColdBootMs` is `0`: the stack was already up, no cold boot was observed.
 *
 * The engine reads run before `source.drive()`, so they are bounded by the registered
 * `LAB_ATTACH_BOOT_FACTS_PROBE_TIMEOUT_MS` as well as the run's cancellation and deadline: a wedged engine degrades the
 * step (`probe_timeout`) instead of stalling the whole scan; run cancellation / deadline still throws.
 */
import {
  originBootFactsOf,
  recordOriginBootFacts,
} from '../boundary/transport/origin-recovery-probe.ts'
import { LAB_ATTACH_BOOT_FACTS_PROBE_TIMEOUT_MS } from '../run-safety-budgets.ts'
import type { DbPlantExecutor } from '../runtime/lab/db-plant.ts'
import { labRunAttachScope } from '../runtime/lab/lab-fork-adapter-attach.ts'
import { deriveHealthPathFromHealthcheck } from '../runtime/lab/lab-proxy-spec.ts'
import { assertSandboxRuleArgv } from '../runtime/lab/sandbox-rule.ts'
import { resolveAttachContainersByOrigin } from '../runtime/lab/target-log-reader.ts'

/** What the attach boot step did for one origin (every arm is reported as a run event). */
export type AttachBootFactsOutcome =
  | { readonly kind: 'not_attached' }
  | { readonly kind: 'recorded'; readonly container: string; readonly healthPath: string }
  | { readonly kind: 'already_recorded'; readonly healthPath: string }
  | { readonly kind: 'unresolved'; readonly detail: string }
  | { readonly kind: 'no_health_path'; readonly container: string }
  | { readonly kind: 'engine_error'; readonly detail: string }
  | { readonly kind: 'probe_timeout'; readonly timeoutMs: number }

/** The attached container's `Config.Healthcheck` as the engine reports it (`null` when the image declares none). */
async function inspectHealthcheck(
  exec: DbPlantExecutor,
  container: string,
  signal: AbortSignal,
): Promise<{ readonly test: string[]; readonly disabled: boolean } | null> {
  const argv = ['inspect', '--format', '{{json .Config.Healthcheck}}', container]
  assertSandboxRuleArgv(argv, 'lab')
  const doc = JSON.parse((await exec.run(argv, signal)).trim()) as unknown
  if (doc === null || typeof doc !== 'object') return null
  const raw = (doc as { Test?: unknown }).Test
  const test = Array.isArray(raw) ? raw.filter((v): v is string => typeof v === 'string') : []
  // Docker's `["NONE"]` disables an inherited healthcheck.
  return { test, disabled: test[0] === 'NONE' }
}

/**
 * Record `origin`'s boot facts from its attached container's declared healthcheck, unless already recorded. Never
 * throws on an engine fault: the step only seeds Turn-0 evidence, so a fault is reported (`engine_error`) and the run
 * keeps the unrecorded default (the root), exactly as before this step existed.
 */
async function recordAttachBootFacts(
  execFor: (signal: AbortSignal) => DbPlantExecutor,
  origin: string,
  runSignal: AbortSignal,
  probeTimeoutMs: number,
): Promise<AttachBootFactsOutcome> {
  const known = originBootFactsOf(origin)
  if (known !== null) return { kind: 'already_recorded', healthPath: known.healthPath }
  const probeDeadline = AbortSignal.timeout(probeTimeoutMs)
  const signal = AbortSignal.any([runSignal, probeDeadline])
  const exec = execFor(signal)
  try {
    const resolved = await resolveAttachContainersByOrigin(exec, origin, signal)
    if (resolved.kind === 'unresolved') return { kind: 'unresolved', detail: resolved.detail }
    const healthcheck = await inspectHealthcheck(exec, resolved.server, signal)
    const healthPath = deriveHealthPathFromHealthcheck(healthcheck ?? undefined)
    if (healthPath === undefined) return { kind: 'no_health_path', container: resolved.server }
    recordOriginBootFacts(origin, { healthPath, observedColdBootMs: 0 })
    return { kind: 'recorded', container: resolved.server, healthPath }
  } catch (err) {
    runSignal.throwIfAborted()
    if (probeDeadline.aborted) return { kind: 'probe_timeout', timeoutMs: probeTimeoutMs }
    return { kind: 'engine_error', detail: err instanceof Error ? err.message : String(err) }
  }
}

/** One run's attach boot step: the run's scope, its engine executor and its event sink. */
export interface AttachBootFactsInput {
  readonly runId: string
  readonly primaryOrigin: string
  /** Whether this host's LabRunner booted / adopted a lab for the run (its own health wait records the facts). */
  readonly labBooted: boolean
  /** The run's deadline (epoch ms): the engine reads are cancelled past it. */
  readonly deadlineMs: number
  /** The run's cancellation: aborting it cancels the engine reads and rethrows (never degraded). */
  readonly signal: AbortSignal
  readonly execFor: (signal: AbortSignal) => DbPlantExecutor
  readonly event: (kind: string, message: string, detail: Record<string, unknown>) => void
}

/** Seed `originBootFactsOf(primaryOrigin)` for an attached (no lab booted) loopback run; reported as a run event. */
export async function seedAttachBootFacts(
  input: AttachBootFactsInput,
  probeTimeoutMs: number = LAB_ATTACH_BOOT_FACTS_PROBE_TIMEOUT_MS,
): Promise<AttachBootFactsOutcome> {
  const scope = labRunAttachScope(input.labBooted, input.primaryOrigin)
  if (scope.kind !== 'attach_origin') return { kind: 'not_attached' }
  const runSignal = AbortSignal.any([
    input.signal,
    AbortSignal.timeout(Math.max(0, input.deadlineMs - Date.now())),
  ])
  const outcome = await recordAttachBootFacts(
    input.execFor,
    scope.origin,
    runSignal,
    probeTimeoutMs,
  )
  input.event('lab.attach.boot_facts', `Attach boot facts: ${outcome.kind}.`, {
    origin: scope.origin,
    ...outcome,
  })
  return outcome
}
