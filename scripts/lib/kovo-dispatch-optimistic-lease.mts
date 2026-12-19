/**
 * OPTIMISTIC-GIT-CONCURRENCY (decision a): DAG `lease` globs are SOFT HINTS. Every independent job launches at once in
 * its own git worktree and the merge train (its conflict auto-resolution + merged-tree gates) settles real collisions.
 *
 * Pre-dispatch: an overlapping pair of concurrent leased jobs never waits and never gains an implicit `leaseWait` edge
 * (`SOFT_LEASE_OVERLAP_HINT`). Hard serialization stays only for explicit ordering (`dependsOn`, `leaseWait`,
 * `afterBranches` / `--after-branch`) and for a job that opts in with `"exclusive": true` (rare destructive rewrites /
 * deletions): an overlapping pair with an exclusive side is chained in manifest order (`EXCLUSIVE_LEASE_SERIALIZED`),
 * and cross-process the exclusive node holds a per-node `.queue-claims` go-claim released the instant it terminates
 * (kovo-dispatch-lease-queue.mts `nodeExclusiveWaiter`).
 *
 * Landing: a green branch that edited files outside its lease hint lands (`SOFT_LEASE_WIDENED`; the merge-train ticket's
 * lease is widened to the touched files). Exactly two fences fail closed:
 *   - the R3-05 kernel boundary: any kernel-lane file (`kernelLaneFilesTouched`: `src/server/kernel/**`, manifest
 *     entries, the manifest itself) on a job without the kernel opt-in (`allowKernel` / `kernelReview`), or an
 *     unreadable kernel manifest (`KERNEL_BOUNDARY_VIOLATION`);
 *   - train-owned generated JSON (`TRAIN_OWNED_GENERATED_FILES`) outside the lease that the existing autofix-regen /
 *     bookkeeping admissions (dispatch-lease-rules.mts) did not already take; the kernel manifest stays the kernel
 *     opt-in job's own (its R3-05 lane reviews the regenerated manifest).
 */

import { KERNEL_DIR_PREFIX } from './pre-enqueue-static-ratchets.mts'
import type { LeaseSource } from './merge-train-lease-source.mts'

/** The per-job DAG opt-in into hard pre-dispatch serialization. */
export const EXCLUSIVE_KEY = 'exclusive'

const KERNEL_MANIFEST_FILE = 'scripts/kernel-manifest.json'
/** Merge-train-owned generated registries a worker never hand-edits outside its lease (G8). */
export const TRAIN_OWNED_GENERATED_FILES: ReadonlySet<string> = new Set([
  KERNEL_MANIFEST_FILE,
  'scripts/unwired-baseline.json',
  'scripts/bl-heuristic-baseline.json',
  'scripts/fast-test-timings.json',
])

export const LANDING_FENCE_REASON = Object.freeze({
  kernel: 'kernel_boundary',
  kernelManifestUnreadable: 'kernel_manifest_unreadable',
  trainOwned: 'train_owned_generated',
})
/** A lease-bound admission (dispatch-agy `leaseBoundAdmission`) that left its lease: refused, never widened. */
export const ADMISSION_BOUND_REASON = 'admission_bound_lease'

export type LandingFenceReason = (typeof LANDING_FENCE_REASON)[keyof typeof LANDING_FENCE_REASON]

export type LandingFence =
  | { readonly kind: 'open'; readonly widened: readonly string[] }
  | {
      readonly kind: 'fenced'
      readonly reason: LandingFenceReason
      readonly files: readonly string[]
    }

export interface LandingFenceInput {
  /** Every file the branch's own commits touched (its kernel-dir files meet the kernel fence in or out of lease). */
  readonly touched: readonly string[]
  /** Touched files outside the lease after the ledger / autofix-regen / bookkeeping admissions. */
  readonly outOfLease: readonly string[]
  /** `allowKernel` / `kernelReview` (the kernel guard's opt-in predicate). */
  readonly kernelOptIn: boolean
  /** Kernel-lane files among `files`, or null when the kernel manifest is unreadable. */
  readonly kernelLaneFiles: (files: readonly string[]) => readonly string[] | null
}

/**
 * The ONE optimistic landing verdict: a fence, else every out-of-lease file is a widened soft hint. The kernel fence
 * judges every out-of-lease file plus every touched `src/server/kernel/**` file (in-lease kernel edits are also the
 * job-done kernel guard's: kovo-dispatch-kernel-guard.mjs); the manifest is read only when such a candidate exists.
 */
export function optimisticLandingFence(input: LandingFenceInput): LandingFence {
  const inKernelDir = input.touched.filter(f => f.startsWith(KERNEL_DIR_PREFIX))
  const candidates = [...new Set([...input.outOfLease, ...inKernelDir])]
  if (!input.kernelOptIn && candidates.length) {
    const kernel = input.kernelLaneFiles(candidates)
    if (kernel === null)
      return { kind: 'fenced', reason: LANDING_FENCE_REASON.kernelManifestUnreadable, files: [] }
    if (kernel.length) return { kind: 'fenced', reason: LANDING_FENCE_REASON.kernel, files: kernel }
  }
  // Existing rule kept: a kernel opt-in job owns its regenerated manifest (the R3-05 lane reviews it).
  const ownedByJob = (f: string) => input.kernelOptIn && f === KERNEL_MANIFEST_FILE
  const owned = input.outOfLease.filter(f => TRAIN_OWNED_GENERATED_FILES.has(f) && !ownedByJob(f))
  if (owned.length) return { kind: 'fenced', reason: LANDING_FENCE_REASON.trainOwned, files: owned }
  return { kind: 'open', widened: [...input.outOfLease] }
}

/** Telemetry line of a fenced landing (`KERNEL_BOUNDARY_VIOLATION` / `TRAIN_OWNED_FILE_VIOLATION`). */
export function landingFenceLine(
  stream: string,
  branch: string,
  fence: Extract<LandingFence, { kind: 'fenced' }>,
): string {
  const tag =
    fence.reason === LANDING_FENCE_REASON.trainOwned
      ? 'TRAIN_OWNED_FILE_VIOLATION'
      : 'KERNEL_BOUNDARY_VIOLATION'
  const files = fence.files.length ? fence.files.join(',') : '-'
  return `[kovo-dispatch] ${tag} job=${stream} branch=${branch} reason=${fence.reason} files=${files}`
}

/** Informational line of an admitted out-of-hint landing. */
export function softLeaseWidenedLine(stream: string, files: readonly string[]): string {
  return `[kovo-dispatch] SOFT_LEASE_WIDENED job=${stream} files=${files.length} (${files.join(',')})`
}

/** The merge-train ticket with its lease hint widened by the files the landing admitted (no lease: unchanged). */
export function widenTicketLease<T extends { lease?: LeaseSource | undefined }>(
  ticket: T,
  widened: readonly string[],
): T {
  if (!ticket.lease || !widened.length) return ticket
  return {
    ...ticket,
    lease: { ...ticket.lease, globs: [...new Set([...ticket.lease.globs, ...widened])] },
  }
}

interface OrderableNode {
  readonly id: string
  readonly dependsOn: readonly string[]
  readonly leaseWait?: readonly string[]
  readonly lease?: readonly string[]
  readonly exclusive?: boolean
  readonly job?: unknown
}

export interface LeaseOrderingDeps {
  /** `id -> every transitive ordering upstream` over the given nodes. */
  readonly ancestorsOf: (nodes: readonly OrderableNode[]) => (id: string) => ReadonlySet<string>
  readonly overlap: (a: string, b: string) => boolean
  /** Pairs the merge train reconciles anyway (dispatch-lease-overrun.mts `leaseOverlapIsDagExempt`). */
  readonly exempt: (a: string, b: string) => boolean
  readonly say: (line: string) => void
}

/**
 * Pre-dispatch lease ordering: for each concurrent (no ordering path) overlapping leased pair, a pair with an
 * exclusive side gets a `leaseWait` edge (the later manifest entry waits for the earlier to terminate); any other pair
 * only logs SOFT_LEASE_OVERLAP_HINT. Pairs of two job-less stubs (live `--append` nodes) are already settled. Input
 * nodes are never mutated; a node that gained an edge is returned as a copy.
 */
export function orderExclusiveLeases<N extends OrderableNode>(
  nodes: readonly N[],
  deps: LeaseOrderingDeps,
): N[] {
  const out = [...nodes]
  let ancestors = deps.ancestorsOf(out)
  for (let i = 0; i < out.length; i++) {
    for (let k = i + 1; k < out.length; k++) {
      const [a, b] = [out[i], out[k]]
      if (!a.lease || !b.lease || (!a.job && !b.job)) continue
      if (ancestors(a.id).has(b.id) || ancestors(b.id).has(a.id)) continue
      const hit = firstOverlap(a.lease, b.lease, deps)
      if (!hit) continue
      const globs = `${JSON.stringify(hit[0])}~${JSON.stringify(hit[1])}`
      if (!a.exclusive && !b.exclusive) {
        deps.say(`[kovo-dispatch] SOFT_LEASE_OVERLAP_HINT jobs=${a.id},${b.id} globs=${globs}`)
        continue
      }
      out[k] = { ...b, leaseWait: [...(b.leaseWait ?? []), a.id] }
      ancestors = deps.ancestorsOf(out)
      deps.say(
        `[kovo-dispatch] EXCLUSIVE_LEASE_SERIALIZED first=${a.id} then=${b.id} globs=${globs}`,
      )
    }
  }
  return out
}

function firstOverlap(
  a: readonly string[],
  b: readonly string[],
  deps: Pick<LeaseOrderingDeps, 'overlap' | 'exempt'>,
): [string, string] | null {
  for (const x of a) {
    const y = b.find(g => deps.overlap(x, g) && !deps.exempt(x, g))
    if (y !== undefined) return [x, y]
  }
  return null
}

type UsageErrorCtor = new (message: string) => Error

/**
 * The DAG entry's `exclusive` field: `{ exclusive: true }`, or `{}` when absent / false. A non-boolean, a cmd node, or
 * an exclusive job without a `lease` (nothing to serialize on) is a usage error.
 */
export function parseExclusive(
  raw: Readonly<Record<string, unknown>>,
  at: { where: string; isCmd: boolean; lease: readonly string[] | undefined },
  UsageError: UsageErrorCtor,
): { exclusive?: true } {
  const v = raw[EXCLUSIVE_KEY]
  if (v === undefined || v === false) return {}
  if (v !== true) throw new UsageError(`${at.where}: ${EXCLUSIVE_KEY} must be a boolean`)
  if (at.isCmd) throw new UsageError(`${at.where}: a cmd job cannot be ${EXCLUSIVE_KEY}`)
  if (!at.lease)
    throw new UsageError(`${at.where}: ${EXCLUSIVE_KEY} needs a "lease" to serialize on`)
  return { exclusive: true }
}
