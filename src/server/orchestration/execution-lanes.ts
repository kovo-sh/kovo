/**
 * `Execution` lane helpers: run persona authentication, effective run-config telemetry (one floor-policy
 * resolution) and the phase request budget reader.
 */
import { projectEnvironment } from '../../domain/project-inputs.ts'
import { spawnSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { parseKovoVersion, readKovoVersion } from '../core/config/index.ts'
import { defaultRuntimeEnv } from '../core/fx/runtime-env.ts'
import type { ExecutionContext } from './execution-contract.ts'
import type { Run, Store } from '../store.ts'
import type { ResolvedModelProfile } from '../runtime/llm/model-settings.ts'
import { resolveAppRoot } from '../runtime/app-paths.ts'
import { effectiveProofReceiptMode } from '../verify/inline/exec-verify.ts'
import { loadRunPersonas } from '../boundary/auth/persona-auth-refresh.ts'
import { StepAttempt } from '../observability/run-timeline-tracer.ts'
import { personaSecrets, resolveRunPersonas } from '../boundary/custody/vault.ts'
import {
  getOrCreatePrincipalCustodyStore,
  mergeRunSecretsWithCustody,
} from '../boundary/custody/principal.ts'
import { registerRunPersonas } from '../boundary/custody/run-persona-registration.ts'
import { prefetchScanStartRepoSync } from './startup-parallel.ts'
import { requireOwnAddresses } from './run-own-addresses.ts'
import { releaseOwnedTaskSlot } from './run-revision-ownership.ts'
import { redact, type NamedSecret } from '../redact.ts'
import { PHASE_A_FLOOR_MAX_WALL_CLOCK_MS, resolvePhaseAFloorWallClockMs } from '../run-actor.ts'

const defaultEngineMaxRequests = 1800
const defaultEngineMaxDurationMs = 240_000
/** Wall-clock safety margin over `maxDurationMs` for `--no-llm` runs (request-count driven). */
const deterministicWallMarginMs = 120_000

/** Proof-contract version recorded in `run.effective_config` (bench-ledger provenance key `sdkVersion`). */
export const VERIFY_RPC_SDK_VERSION = 'kovo_verify/v8'

/** What Kovo's own git checkout, package or config says about the build; injectable for tests. */
export interface KovoVersionSource {
  readonly appRoot: string
  /** Standard output of a git command run in `appRoot`; null when git fails or is missing. */
  readonly git: (args: readonly string[]) => string | null
  /** `KOVO_VERSION` as the config layer reads it; null when unknown. */
  readonly configuredVersion: string | null
}

function ownKovoVersionSource(): KovoVersionSource {
  const appRoot = resolveAppRoot(import.meta.url)
  // A hook's `GIT_DIR` or `GIT_INDEX_FILE` must not point the read at another repository.
  const env = Object.fromEntries(
    Object.entries(defaultRuntimeEnv().env).filter(([name]) => !name.startsWith('GIT_')),
  )
  const git = (args: readonly string[]) => {
    const { status, stdout } = spawnSync('git', ['--no-optional-locks', '-C', appRoot, ...args], {
      ...{ encoding: 'utf8', env, stdio: ['ignore', 'pipe', 'ignore'] },
    })
    return status === 0 ? stdout : null
  }
  return { appRoot, git, configuredVersion: readKovoVersion() }
}

/**
 * The Kovo that is running: its checkout's commit (`-dirty` with uncommitted changes), else the `version` in its
 * `package.json`, else the configured `KOVO_VERSION`, else null. Only a checkout of Kovo itself counts, not a
 * repository Kovo is installed inside. A checkout git cannot read never takes `KOVO_VERSION`: it may be stale there.
 */
export function resolveKovoVersion(
  { appRoot, git, configuredVersion }: KovoVersionSource = ownKovoVersionSource(),
): string | null {
  const isCheckout = existsSync(join(appRoot, '.git'))
  if (isCheckout) {
    const commit = git(['rev-parse', '--short=10', 'HEAD'])?.trim()
    const changes = commit ? git(['status', '--porcelain']) : null
    // A commit whose changes git could not list is not claimed to be clean.
    if (commit && changes !== null) return changes.trim() === '' ? commit : `${commit}-dirty`
  }
  return packageVersion(appRoot) ?? (isCheckout ? null : configuredVersion)
}

function packageVersion(appRoot: string): string | null {
  try {
    const { version } = JSON.parse(readFileSync(join(appRoot, 'package.json'), 'utf8')) as {
      version?: unknown
    }
    return parseKovoVersion(version)
  } catch {
    return null // no readable package.json: it names no version
  }
}

let processKovoVersion: { readonly version: string | null } | undefined

/** {@link resolveKovoVersion}, asked once per process: the running code does not change under it. */
const kovoVersionOfProcess = (): string | null =>
  (processKovoVersion ??= { version: resolveKovoVersion() }).version

/** The run's Phase-A floor lane policy: one resolution of its wall clock, request allowance and policy label. */
interface FloorPolicy {
  readonly floorDurationMs: number
  readonly floorRequestCap: number
  readonly floorPolicy: 'no_llm_240s' | 'staging_isolated' | 'phase_a_12pct_cap_75s'
}

/**
 * `--no-llm` / deterministicOnly keeps the unrestricted engine wall clock; agentic runs take
 * `min(75 s, 12% × maxDurationMs)`. The request allowance is the v6 floor split, else the engine default bounded by
 * the run's own request budget (no new cap: both are existing operator/engine budgets).
 */
function resolveFloorPolicy(
  ctx: ExecutionContext,
  run: Run,
  scopeMode: ReturnType<Store['scopePolicy']>['mode'],
): FloorPolicy {
  const floorRequestCap =
    ctx.phaseRequestBudgets?.floor ?? Math.min(defaultEngineMaxRequests, run.budgetRequests)
  if (ctx.deterministicOnly)
    return {
      floorDurationMs: defaultEngineMaxDurationMs,
      floorRequestCap,
      floorPolicy: 'no_llm_240s',
    }
  const floorDurationMs =
    resolvePhaseAFloorWallClockMs(ctx.runMaxDurationMs(run), { hasProfiles: true }) ??
    PHASE_A_FLOOR_MAX_WALL_CLOCK_MS
  const floorPolicy =
    scopeMode === 'staging_isolated' ? 'staging_isolated' : 'phase_a_12pct_cap_75s'
  return { floorDurationMs, floorRequestCap, floorPolicy }
}

export function ensureEffectiveConfigRecorded(
  ctx: ExecutionContext,
  run: Run,
  profiles: readonly ResolvedModelProfile[],
): void {
  try {
    const existing = ctx.storage.client
      .prepare(`SELECT 1 FROM events WHERE run_id = ? AND kind = 'run.effective_config' LIMIT 1`)
      .get(run.id)
    if (existing) return
  } catch {
    return
  }
  const scopePolicy = (() => {
    try {
      return ctx.storage.scopePolicy(run)
    } catch {
      return { mode: 'ephemeral_lab' as const }
    }
  })()
  const environment = (() => {
    try {
      return projectEnvironment(ctx.storage.project(run.projectId))
    } catch {
      return scopePolicy.mode === 'ephemeral_lab' ? 'local-lab' : 'public'
    }
  })()
  const resolvedReceiptMode = effectiveProofReceiptMode(defaultRuntimeEnv().env)
  const effectiveMaxDurationMs = ctx.runMaxDurationMs(run)
  const { floorDurationMs, floorRequestCap, floorPolicy } = resolveFloorPolicy(
    ctx,
    run,
    scopePolicy.mode,
  )
  const modelProfileId = ctx.deterministicOnly ? null : (profiles[0]?.id ?? null)
  const workerImageId = ctx.backend?.workerImageId ?? null
  const workerSourceHash = ctx.backend?.workerSourceHash ?? null
  ctx.safeEvent(
    run.id,
    'run.effective_config',
    `Effective run config recorded (env=${environment}/${scopePolicy.mode}, tier=${run.capabilityTier}, floor=${Math.round(floorDurationMs / 1000)}s, sdk=${VERIFY_RPC_SDK_VERSION}).`,
    {
      environment,
      environmentMode: scopePolicy.mode,
      tier: run.capabilityTier,
      approvalPolicy: run.approvalPolicy ?? 'auto_review',
      deterministicOnly: ctx.deterministicOnly,
      proofReceiptMode: resolvedReceiptMode,
      floorDurationMs,
      floorWallMarginMs: deterministicWallMarginMs,
      maxDurationMs: effectiveMaxDurationMs,
      floorRequestCap,
      floorPolicy,
      modelProfileId,
      workerImageId,
      workerSourceHash,
      sdkVersion: VERIFY_RPC_SDK_VERSION,
      kovoVersion: kovoVersionOfProcess(),
    },
  )
}

function runAuthKey(run: Run): string {
  return `${run.scopeRevision}:${[...run.approvedPersonaIds].sort().join(',')}`
}

export function needsLoginPersonaAuth(ctx: ExecutionContext, run: Run): boolean {
  if (ctx.runAuthStarted.get(run.id) === runAuthKey(run)) return false
  try {
    return registerRunPersonas(ctx.storage, run)
  } catch {
    return false
  }
}

/** A run no persona of which signs in: its personas still belong on the timeline. Recorded once per session start. */
export function recordPersonasWithoutSignIn(ctx: ExecutionContext, run: Run): void {
  if (ctx.runAuthStarted.has(run.id)) return // the sign-in preflight recorded them
  try {
    const timeline = new StepAttempt(ctx.storage, run.id, 'persona_auth')
    loadRunPersonas(timeline, ctx.storage, run.projectId, run.approvedPersonaIds)
  } catch {
    // The timeline holds the failure; the session resolves the same personas and reports it.
  }
}

/** Why a sign-in failed, without the run's credentials; withheld whole when they cannot be read to redact them. */
function shownSignInError({ storage }: ExecutionContext, run: Run, error: unknown): string {
  let secrets: NamedSecret[]
  try {
    const personas = resolveRunPersonas(storage, run.projectId, run.approvedPersonaIds)
    const custody = getOrCreatePrincipalCustodyStore(run.id, { persistDir: storage.directory })
    custody.registerPersonas(personas)
    secrets = mergeRunSecretsWithCustody([], personaSecrets(personas), custody)
  } catch {
    // Neither error is shown: each may quote a credential that nothing here can recognize.
    return (
      "the error is withheld, because the run's persona credentials could not be read to redact it. " +
      "Check the personas' saved credentials."
    )
  }
  return redact(error instanceof Error ? error.message : String(error), secrets).slice(0, 320)
}

export function ensureRunPersonasAuthenticated(ctx: ExecutionContext, run: Run): void {
  if (ctx.runAuthInFlight.has(run.id)) return
  const key = runAuthKey(run),
    controller = new AbortController()
  ctx.runAuthInFlight.set(run.id, controller)
  // A task that outlived its run's disposal (drain timeout) no longer owns the slot: it must not record the auth
  // key, stop refreshers, pause the run, or evict the resumed successor that now holds the slot.
  const ownsSlot = () => ctx.runAuthInFlight.get(run.id) === controller
  if (run.phase === 'threat_model' && !ctx.threatModeling.has(run.id))
    prefetchScanStartRepoSync(
      ctx.storage,
      run,
      fn => ctx.spawnRunTask(run.id, 'repo-sync-prefetch', fn).promise,
    ) // SPEEDUP-DYAD(d): overlap linked-repo sync with persona auth

  const spawned = ctx.spawnRunTask(
    run.id,
    'persona-auth',
    async signal => {
      try {
        await requireOwnAddresses(ctx, run.id, signal)
        await ctx.personaAuth.startRunRefreshers(
          ctx.storage,
          run.id,
          run.projectId,
          run.approvedPersonaIds,
          signal,
        )
        if (!ownsSlot()) return
        try {
          const current = ctx.storage.run(run.id)
          if (current.status === 'running' && runAuthKey(current) === key) {
            ctx.runAuthStarted.set(run.id, key)
          } else {
            ctx.personaAuth.stopRunRefreshers(run.id, signal)
          }
        } catch {
          ctx.personaAuth.stopRunRefreshers(run.id, signal)
        }
      } catch (error) {
        if (!ownsSlot()) return
        ctx.personaAuth.stopRunRefreshers(run.id, signal)
        if (signal.aborted) return
        const msg = shownSignInError(ctx, run, error)
        try {
          ctx.storage.transaction(() => {
            const current = ctx.storage.run(run.id)
            if (current.status !== 'running') return
            ctx.storage.setStatus(current, 'paused')
            ctx.storage.event(
              run.id,
              'persona.auth_failed',
              `Persona login failed; run paused: ${msg}`,
              {
                error: msg,
              },
            )
            ctx.storage.message(
              run.id,
              run.coordinatorId,
              'kovo',
              `Paused run because Email + Password persona authentication failed: ${msg}`,
            )
          })
        } catch {
          // Ignore if run/storage closed
        }
      } finally {
        releaseOwnedTaskSlot(ctx.runAuthInFlight, run.id, controller)
        ctx.scheduleWake()
      }
    },
    { controller },
  )
  if (!spawned.started) releaseOwnedTaskSlot(ctx.runAuthInFlight, run.id, controller)
}
