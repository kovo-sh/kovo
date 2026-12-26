/**
 * Required seam ADTs of the coding-swarm / execution spine (Council #43 W0-06, `SEAM-ADT-AUDIT: a`): every run-time
 * capability a cell binds is a REQUIRED member whose absence is an explicit, named variant — never an optional `?`
 * property read through a silent `if (!port.x) return` fallback. Consumers switch exhaustively on `kind` and close the
 * switch with `assertNever`, so a new variant fails compilation at every consumer instead of falling through.
 *
 *   - `RunTimeHorizon`  — a wall-clock-bounded run (deadline + abort signal together), or an explicitly unbounded one;
 *   - `TargetMode`      — what the run may read: source + live target (`whitebox` / `hybrid`) or the live target only;
 *   - `RunLlmBinding`   — how a cell's LLM port is served (the seam's own pool, a cassette observing / replaying it, or
 *                         an explicit no-LLM binding the engine fails closed);
 *   - `RunBrowserPort`  — the run's ONE `ScopedBrowser`, or the named reason none is bound;
 *   - `RunRepoPort`     — the run's repo mount (container `/repos`), or an explicit black-box absence;
 *   - `RunWorkspacePort` — the run's docker worker shell pool backing per-worker workspaces, or the named reason none is bound.
 *
 * `resolveCodingSwarmSeamContract` projects the live `V9Option7ExecutionSeam` onto the bridge-level contract ONCE, so
 * the runtime bridge reads only these ADTs (never the seam's optional fields directly).
 */
import type { HostRuntime } from '../../core/fx/host-runtime.ts'
import type { KovoEngineConfig } from '../../core/ports/kovo-scan-runtime.ts'
import type { ScopedBrowserRuntime } from '../../boundary/browser/scoped-browser-grant.ts'
import type { V9Option7ExecutionSeam } from '../index.ts'
import {
  createProviderStallCreditLedger,
  innerDeadlineCeilingMs,
  type DiscardedProviderAttempt,
  type ProviderStallCreditGrant,
  type RunHardStop,
} from '../provider-stall-credit.ts'
import type { WorkerShellPool } from '../worker-shell-pool.ts'
import type { SwarmLlmPort } from './worker-loop.ts'

/** Exhaustiveness guard for a discriminated-union switch; reaching it at runtime is a contract violation. */
export function assertNever(value: never, seam: string): never {
  throw new Error(`unhandled ${seam} variant: ${JSON.stringify(value)}`)
}

/** A bounded run carries its deadline AND abort signal together; `unbounded_test` names why it has neither. */
export type RunTimeHorizon =
  | { readonly kind: 'bounded'; readonly deadlineMs: number; readonly signal: AbortSignal }
  | { readonly kind: 'unbounded_test'; readonly reason: string }

/**
 * The live run's ONE `bounded` horizon, extended with the host-attested provider-stall credit
 * (`provider-stall-credit.ts`): `deadlineMs` is a live read (base deadline + credited discarded provider waits), so
 * the turn driver and every run-limit check that reads it see one clock instead of a frozen base number.
 */
export interface StallCreditedRunTimeHorizon extends Extract<RunTimeHorizon, { kind: 'bounded' }> {
  /** Effective deadline right now (read at call time; never capture it). */
  readonly deadlineMs: number
  /** Milliseconds left before the effective deadline (negative once past it). */
  remainingMs(nowMs?: number): number
  /** Credit one discarded provider attempt onto the deadline (`null`: not a provider outage). */
  creditStall(attempt: DiscardedProviderAttempt): ProviderStallCreditGrant | null
}

/**
 * A deadline capped inside an outer abort timer's hard stop (`hardStopMs - wrapReserveMs`); `null`: the caller owns
 * no outer timer, so the deadline is returned as-is.
 */
export function hardStopCappedDeadlineMs(deadlineMs: number, hardStop: RunHardStop | null): number {
  return hardStop === null ? deadlineMs : Math.min(deadlineMs, innerDeadlineCeilingMs(hardStop))
}

/**
 * The live run's stall-credited horizon. `hardStop` is the outer abort timer the caller owns (the CLI's `--timeout-sec`
 * poll stop, armed at wake): when bound, the base deadline AND every credited provider stall are capped inside it, so
 * neither a slow setup nor repeated stall credits push the deadline (and every reader of it, the Root's `finish_scan`
 * gate included) past the drain reserve. Absent: the caller owns no outer timer and the horizon never clamps.
 */
export function createStallCreditedRunTimeHorizon(input: {
  readonly baseDeadlineMs: number
  readonly maxDurationMs: number | undefined
  readonly signal: AbortSignal
  readonly hardStop?: RunHardStop
  /** Clock `remainingMs` reads (the run's; the deadline is epoch ms). */
  readonly runtime: Pick<HostRuntime, 'wallNow'>
}): StallCreditedRunTimeHorizon {
  const ledger = createProviderStallCreditLedger(input)
  const hardStop = input.hardStop ?? null
  const deadline = (): number => hardStopCappedDeadlineMs(ledger.effectiveDeadlineMs(), hardStop)
  return {
    kind: 'bounded',
    signal: input.signal,
    get deadlineMs() {
      return deadline()
    },
    remainingMs: (nowMs = input.runtime.wallNow()) => deadline() - nowMs,
    creditStall: attempt => {
      const grant = ledger.credit(attempt)
      if (grant === null) return null
      // The grant reports the deadline the run actually enforces (capped), never an uncapped ledger number.
      return {
        ...grant,
        effectiveDeadlineMs: hardStopCappedDeadlineMs(grant.effectiveDeadlineMs, hardStop),
      }
    },
  }
}

/** The run's target: source mounted beside the live target (`whitebox` / `hybrid`), or the live target alone. */
export type TargetMode =
  | { readonly kind: 'whitebox'; readonly repoRoot: string; readonly liveBaseUrl: string }
  | { readonly kind: 'blackbox'; readonly liveBaseUrl: string }
  | { readonly kind: 'hybrid'; readonly repoRoot: string; readonly liveBaseUrl: string }

/**
 * How the engine's LLM port is served: the seam's provider pool (a cassette only observes / replays it), or an explicit
 * no-LLM binding (host-port harnesses; the engine fails such a run closed, `NO_LLM_RETIRED`; never a silent `null` port on a live cell).
 */
export type RunLlmBinding =
  | { readonly kind: 'live' }
  | { readonly kind: 'disabled_no_llm' }
  | {
      readonly kind: 'cassette'
      readonly mode: 'record' | 'playback'
      /** Record / replay observer over the seam's port; fails closed when no port bound (never a silent no-LLM cell). */
      readonly wrap: (llm: SwarmLlmPort | null) => SwarmLlmPort | null
    }

export type RunBrowserUnavailableReason =
  | 'disabled_by_config'
  | 'container_no_chromium'
  | 'unit_test'

/** The run's grant-bound `ScopedBrowser`, or why none is bound (every browser call then fails closed with it). */
export type RunBrowserPort =
  | { readonly kind: 'available'; readonly browser: ScopedBrowserRuntime }
  | { readonly kind: 'unavailable'; readonly reason: RunBrowserUnavailableReason }

/** The run's repo checkout as the container sees it (`/repos`), or an explicit black-box absence. */
export type RunRepoPort =
  | { readonly kind: 'mounted'; readonly repoRoot: string; readonly containerPath: '/repos' }
  | { readonly kind: 'absent_blackbox' }

export type RunWorkspaceUnavailableReason = 'no_worker_shell_pool'

/** The run's docker worker shell pool (every swarm worker's workspace runs over it), or why none is bound. */
export type RunWorkspacePort =
  | {
      readonly kind: 'docker_pool'
      readonly pool: WorkerShellPool
      /** Persistent run scratch root the workspaces mount under (`null`: per-workspace ephemeral scratch). */
      readonly runScratchDir: string | null
    }
  | { readonly kind: 'unavailable'; readonly reason: RunWorkspaceUnavailableReason }

/** Project the seam's swarm runtime onto the required workspace port (no pool = a named `unavailable` variant). */
export function resolveRunWorkspacePort(
  swarmRuntime: V9Option7ExecutionSeam['swarmRuntime'],
): RunWorkspacePort {
  const pool = swarmRuntime?.workerShellPool
  return pool
    ? { kind: 'docker_pool', pool, runScratchDir: swarmRuntime?.runScratchDir ?? null }
    : { kind: 'unavailable', reason: 'no_worker_shell_pool' }
}

/** The workspace port's structured counter (`seam.workspace.docker_pool` / `seam.workspace.unavailable.<reason>`). */
export function runWorkspaceCounter(port: RunWorkspacePort): string {
  switch (port.kind) {
    case 'docker_pool':
      return 'seam.workspace.docker_pool'
    case 'unavailable':
      return `seam.workspace.unavailable.${port.reason}`
    default:
      return assertNever(port, 'RunWorkspacePort')
  }
}

/** The bridge-level seam contract: every member required, every absence a named variant. */
export interface CodingSwarmSeamContract {
  readonly horizon: RunTimeHorizon
  readonly targetMode: TargetMode
  readonly browser: RunBrowserPort
  readonly repo: RunRepoPort
}

const validDeadline = (v: number | null): v is number =>
  typeof v === 'number' && Number.isFinite(v) && v > 0

/** The live seam's stall-credited horizon when bound (it supersedes the plain pair), else the declared pair. */
export function resolveRunTimeHorizon(
  seam: Pick<V9Option7ExecutionSeam, 'deadlineMs' | 'signal' | 'horizon'>,
): RunTimeHorizon {
  if (seam.horizon !== undefined) return seam.horizon
  const { deadlineMs, signal } = seam
  const hasDeadline = validDeadline(deadlineMs)
  if (hasDeadline && signal) return { kind: 'bounded', deadlineMs, signal }
  const missing = [hasDeadline ? null : 'deadlineMs', signal ? null : 'signal'].filter(
    m => m !== null,
  )
  return { kind: 'unbounded_test', reason: `seam declares no ${missing.join(' / ')}` }
}

function resolveRunRepoPort(repoDir: string | null | undefined): RunRepoPort {
  const repoRoot = typeof repoDir === 'string' ? repoDir.trim() : ''
  return repoRoot.length > 0
    ? { kind: 'mounted', repoRoot, containerPath: '/repos' }
    : { kind: 'absent_blackbox' }
}

/** A mounted repo is a white-box run over the live target; no mount is black-box. */
function resolveTargetMode(repo: RunRepoPort, liveBaseUrl: string): TargetMode {
  switch (repo.kind) {
    case 'mounted':
      return { kind: 'whitebox', repoRoot: repo.repoRoot, liveBaseUrl }
    case 'absent_blackbox':
      return { kind: 'blackbox', liveBaseUrl }
    default:
      return assertNever(repo, 'RunRepoPort')
  }
}

/** A composed run without a browser service is a configuration choice (`disabled_by_config`), never guessed further. */
function resolveRunBrowserPort(browser: ScopedBrowserRuntime | null): RunBrowserPort {
  return browser
    ? { kind: 'available', browser }
    : { kind: 'unavailable', reason: 'disabled_by_config' }
}

/** Project the live execution seam onto the required bridge contract (once per run). */
export function resolveCodingSwarmSeamContract(
  seam: Pick<V9Option7ExecutionSeam, 'deadlineMs' | 'signal' | 'horizon' | 'browser' | 'v9RepoDir'>,
  liveBaseUrl: string,
): CodingSwarmSeamContract {
  const repo = resolveRunRepoPort(seam.v9RepoDir)
  return {
    horizon: resolveRunTimeHorizon(seam),
    targetMode: resolveTargetMode(repo, liveBaseUrl),
    browser: resolveRunBrowserPort(seam.browser),
    repo,
  }
}

/**
 * The engine config's wall-clock bounds for a horizon: `bounded` hands both over, its `deadlineMs` a LIVE read (a
 * stall-credited horizon's deadline moves with every credited provider stall; copy it by property descriptor, never
 * by spread); an incomplete (`unbounded_test`) horizon still forwards whichever half the seam declares, so a deadline
 * or cancellation signal is never dropped.
 */
export function horizonEngineBounds(
  horizon: RunTimeHorizon,
  seam: Pick<V9Option7ExecutionSeam, 'deadlineMs' | 'signal'>,
): Pick<KovoEngineConfig, 'deadlineMs' | 'signal'> {
  switch (horizon.kind) {
    case 'bounded':
      return {
        get deadlineMs() {
          return horizon.deadlineMs
        },
        signal: horizon.signal,
      }
    case 'unbounded_test': {
      const { deadlineMs, signal } = seam
      return {
        deadlineMs: validDeadline(deadlineMs) ? deadlineMs : undefined,
        signal: signal ?? undefined,
      }
    }
    default:
      return assertNever(horizon, 'RunTimeHorizon')
  }
}

/** The source root a target mode may read (`null` = black-box). */
export function targetModeRepoRoot(mode: TargetMode): string | null {
  switch (mode.kind) {
    case 'whitebox':
    case 'hybrid':
      return mode.repoRoot
    case 'blackbox':
      return null
    default:
      return assertNever(mode, 'TargetMode')
  }
}

/** One structured counter per contract member (`seam.horizon.*`, `seam.target_mode.*`, `seam.browser.*`, `seam.repo.*`). */
export function seamContractCounters(contract: CodingSwarmSeamContract): readonly string[] {
  const { horizon, targetMode, browser, repo } = contract
  const browserCounter = ((): string => {
    switch (browser.kind) {
      case 'available':
        return 'seam.browser.available'
      case 'unavailable':
        return `seam.browser.unavailable.${browser.reason}`
      default:
        return assertNever(browser, 'RunBrowserPort')
    }
  })()
  return [
    `seam.horizon.${horizon.kind}`,
    `seam.target_mode.${targetMode.kind}`,
    browserCounter,
    `seam.repo.${repo.kind}`,
  ]
}
