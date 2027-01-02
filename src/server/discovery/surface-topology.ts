/**
 * The ONE white-box surface walk (`buildSurfaceTopology`): the repo topology digest plus the declared OpenAPI / Swagger
 * routes read from that walk's own file list plus the spec candidates the digest withholds as sensitive paths. Phase-0
 * recon, the session static surface, the live seam and the app projector all read it, so a run over an unchanged
 * checkout lists its directories once.
 *
 * Memo: one process-wide slot (the latest root; a new root replaces it, so nothing accumulates). A hit is served only
 * while the walk's inode seal still holds (`repoWalkSealHolds`); any doubt walks again:
 *   - a truncated or partly unreadable walk is never stored;
 *   - a tree changed within `SEAL_SETTLE_MS` before the walk is never stored, because a later write inside the same
 *     filesystem clock tick could leave its inode stamps identical.
 * Hits share one value: callers treat it as immutable.
 */
import { resolve } from 'node:path'
import { isErr, ok, unwrapOrThrow, type Result } from '../core/fx/result.ts'
import {
  repoRootError,
  repoWalkSealHolds,
  walkRepoTopology,
  type RepoRootUnreadable,
  type RepoTopologyDigest,
  type RepoWalkSeal,
} from './repo-topology.ts'
import { extractDeclaredRouteIR } from './route-ir/declared-spec-routes.ts'
import type { RouteIRResult } from './route-ir/types.ts'

/** One repo walk: the topology digest plus the declared-spec routes read from its file list. */
export interface SurfaceTopology {
  readonly digest: RepoTopologyDigest
  /** SDL files the digest withholds as sensitive paths (`RepoTopologyWalk.withheldSdlPaths`), for `readSdlDocuments`. */
  readonly withheldSdlPaths: readonly string[]
  readonly openapiRoutes: RouteIRResult
}

/** Longer than any filesystem timestamp tick, so a sealed inode cannot change again without a new `ctime`. */
const SEAL_SETTLE_MS = 100

interface SealedTopology {
  readonly root: string
  readonly seal: RepoWalkSeal
  readonly topology: SurfaceTopology
}
let latest: SealedTopology | null = null

/** {@link readSurfaceTopology} for a caller that cannot go on without the repository: an unreadable root is thrown. */
export function buildSurfaceTopology(
  repoRoot: string,
  signal: AbortSignal | null,
): SurfaceTopology {
  return unwrapOrThrow(readSurfaceTopology(repoRoot, signal), repoRootError)
}

/** Walk `repoRoot` or reuse the still-sealed latest walk (abort throws). */
export function readSurfaceTopology(
  repoRoot: string,
  signal: AbortSignal | null,
): Result<SurfaceTopology, RepoRootUnreadable> {
  if (signal?.aborted)
    throw signal.reason ?? new DOMException('surface topology aborted', 'AbortError')
  const root = resolve(repoRoot)
  if (latest?.root === root && repoWalkSealHolds(root, latest.seal)) return ok(latest.topology)
  const startedAt = Date.now()
  const walk = walkRepoTopology(root)
  if (isErr(walk)) return walk
  const { digest, withheldSpecPaths, withheldSdlPaths, seal } = walk.value
  const complete = digest.telemetry.truncated === 0
  // The walker admits each listed file against the registered declared-spec ceilings (per-file + total bytes, OOM guard)
  // BEFORE reading it and drops non-spec JSON / YAML at once; every drop is a `truncated` row. A digest that lost entries
  // cannot name every spec document, so only then the declared-spec walk lists the root itself and reports each cause.
  const openapiRoutes = extractDeclaredRouteIR({
    source: complete
      ? { kind: 'listed', root, paths: [...digest.repoFiles.split('\n'), ...withheldSpecPaths] }
      : { kind: 'root', root },
    signal,
  })
  const topology: SurfaceTopology = { digest, withheldSdlPaths, openapiRoutes }
  latest =
    complete && seal.newestChangeMs < startedAt - SEAL_SETTLE_MS ? { root, seal, topology } : null
  return ok(topology)
}
