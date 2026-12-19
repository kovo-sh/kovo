/**
 * `--model auto` tier router (THROUGHPUT-NEXT-5X e): a small non-kernel implement stream runs on local Codex `sol`
 * (standard service tier) when the local machine has Codex auth and headroom; everything else stays on Opus.
 *
 * Fail-closed: the `sol` fast lane needs EVERY condition below to hold, and any unknown input (no lease, a glob lease
 * entry that cannot be proven kernel-free, an unprobed local headroom) keeps the job on Opus:
 *   - `mode === 'implement'`;
 *   - no kernel lane (`allowKernel` / `kernelReview`), no leased `scripts/kernel-manifest.json` member (nor the manifest
 *     itself), and no leased agent-doc file (`.agents/**`, any `AGENTS.md` / `CLAUDE.md`: Neon-only agent docs);
 *   - a non-empty lease of at most SOL_LANE_LEASE_FILES concrete (non-glob) files;
 *   - local Codex auth and local effective free ratio `>= SOL_LANE_MIN_LOCAL_HEADROOM_RATIO`.
 * R3-05 kernel review is never routed here (`kernelReview` alone forces Opus).
 *
 * `routeAutoJob` applies the verdict to a raw job: `sol` drops the Claude-only `effort` / `reviewEffort` fields (a codex
 * "effort" is a kovo-dispatch usage error); `opus` keeps them and the caller's pool (default `remote`).
 */

export const AUTO_MODEL = 'auto'
export const AUTO_SOL_MODEL = 'sol'
export const AUTO_OPUS_MODEL = 'opus'
export const KERNEL_MANIFEST_FILE = 'scripts/kernel-manifest.json'
/** Lease width (concrete files) of the small fast lane: wider streams keep Opus' longer context budget. */
export const SOL_LANE_LEASE_FILES = 3
/** Local effective free ratio (pool-headroom `effectiveFreeRatio`) required before stacking a codex worker locally. */
export const SOL_LANE_MIN_LOCAL_HEADROOM_RATIO = 0.2

export type AutoRouteJob = {
  readonly model?: string
  readonly mode: string
  readonly allowKernel?: boolean
  readonly kernelReview?: boolean
  readonly lease?: readonly string[]
  readonly pool?: string
  readonly effort?: string
  readonly reviewEffort?: string
}

export type AutoRoutePoolState = {
  /** Confirmation-kernel files (`scripts/kernel-manifest.json` "files"). */
  readonly kernelFiles: ReadonlySet<string>
  /** The local node can spawn an authenticated Codex CLI. */
  readonly localCodexAuth: boolean
  /** Local `effectiveFreeRatio` in [0, 1], or null when the local probe failed. */
  readonly localHeadroomRatio: number | null
}

export type OpusRouteReason =
  | 'not_implement'
  | 'kernel_lane'
  | 'kernel_file_leased'
  | 'agent_docs_leased'
  | 'lease_empty'
  | 'lease_glob'
  | 'lease_too_wide'
  | 'no_local_codex_auth'
  | 'local_headroom_unknown'
  | 'local_headroom_low'

export type AutoModelTier =
  | {
      readonly model: typeof AUTO_SOL_MODEL
      readonly pool: 'local'
      readonly reason: 'small_nonkernel_fast_lane'
    }
  | {
      readonly model: typeof AUTO_OPUS_MODEL
      readonly pool: string
      readonly reason: OpusRouteReason
    }

const GLOB_CHARS_RE = /[*?[\]{}!]/
const normalizePath = (p: string): string => p.trim().replace(/^\.\//, '')
const baseName = (p: string): string => p.slice(p.lastIndexOf('/') + 1)

function isAgentDoc(path: string): boolean {
  const name = baseName(path)
  return (
    path === '.agents' ||
    path.startsWith('.agents/') ||
    name === 'AGENTS.md' ||
    name === 'CLAUDE.md'
  )
}

/** First reason the lease keeps the job off the fast lane, or null when it is a small concrete non-kernel lease. */
function leaseVeto(
  lease: readonly string[] | undefined,
  kernelFiles: ReadonlySet<string>,
): OpusRouteReason | null {
  const files = (lease ?? []).map(normalizePath).filter(Boolean)
  if (files.length === 0) return 'lease_empty'
  if (files.some(f => f === KERNEL_MANIFEST_FILE || kernelFiles.has(f))) return 'kernel_file_leased'
  if (files.some(isAgentDoc)) return 'agent_docs_leased'
  if (files.some(f => GLOB_CHARS_RE.test(f))) return 'lease_glob'
  if (new Set(files).size > SOL_LANE_LEASE_FILES) return 'lease_too_wide'
  return null
}

function localVeto(state: AutoRoutePoolState): OpusRouteReason | null {
  if (!state.localCodexAuth) return 'no_local_codex_auth'
  const ratio = state.localHeadroomRatio
  if (ratio === null || !Number.isFinite(ratio)) return 'local_headroom_unknown'
  return ratio >= SOL_LANE_MIN_LOCAL_HEADROOM_RATIO ? null : 'local_headroom_low'
}

/** The `--model auto` verdict for one job (pure). */
export function resolveAutoModelTier(
  job: AutoRouteJob,
  poolState: AutoRoutePoolState,
): AutoModelTier {
  const veto: OpusRouteReason | null =
    job.mode !== 'implement'
      ? 'not_implement'
      : job.allowKernel || job.kernelReview
        ? 'kernel_lane'
        : (leaseVeto(job.lease, poolState.kernelFiles) ?? localVeto(poolState))
  if (veto === null)
    return { model: AUTO_SOL_MODEL, pool: 'local', reason: 'small_nonkernel_fast_lane' }
  return { model: AUTO_OPUS_MODEL, pool: job.pool ?? 'remote', reason: veto }
}

/** The routed job: `effort` / `reviewEffort` survive only on the Opus branch. */
export type AutoRoutedJob<J extends AutoRouteJob> = Omit<
  J,
  'model' | 'pool' | 'effort' | 'reviewEffort'
> & {
  readonly model: AutoModelTier['model']
  readonly pool: string
  readonly autoRoute: AutoModelTier['reason']
  readonly effort?: J['effort']
  readonly reviewEffort?: J['reviewEffort']
}

/** Rewrite a `model: 'auto'` job to its routed tier; `sol` strips the Claude-only effort fields. */
export function routeAutoJob<J extends AutoRouteJob>(
  job: J,
  poolState: AutoRoutePoolState,
): AutoRoutedJob<J> {
  const tier = resolveAutoModelTier(job, poolState)
  const { effort, reviewEffort, model: _model, pool: _pool, ...rest } = job
  const route = { model: tier.model, pool: tier.pool, autoRoute: tier.reason }
  if (tier.model === AUTO_SOL_MODEL) return { ...rest, ...route }
  return {
    ...rest,
    ...(effort === undefined ? {} : { effort }),
    ...(reviewEffort === undefined ? {} : { reviewEffort }),
    ...route,
  }
}
