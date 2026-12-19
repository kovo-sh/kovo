/**
 * Landing-tip R3-05 isolation for scripts/merge-batch.mjs `land()`: when the kernel review of a multi-member
 * landing tip fails, only the members whose own diff touches the kernel lane are blocked; the rest re-gate solo.
 *
 * A group verdict never blocks two or more kernel-lane members: R3-05 checks a claim (e.g. `Kernel-cosmetic:`) against the
 * whole landing range, so one member's claim fails on its siblings' kernel edits. Those members re-gate strictly alone
 * (`landingReviewDecision`) and each solo landing runs the full review on its own range; only a single-member verdict
 * blocks. The same holds for a lone kernel-lane member beside non-kernel siblings: a sibling's trailers change the
 * range's R3-05 policy, so the group verdict is not its own.
 *
 * Kernel lane = the manifest read from the LANDING TIP's tree (a moved base may have promoted a member's file)
 * ∪ `src/server/kernel/**` ∪ the manifest itself (kovo-dispatch-kernel-review `kernelLaneFilesTouched`). A member's
 * diff is `<baseSha>...<member sha>` (its own changes since the merge-base). Fails closed: an unreadable manifest
 * blocks every member, an unreadable member diff blocks that member.
 */
import { spawnSync } from 'node:child_process'

const lane = (await import(new URL('./kovo-dispatch-kernel-review.mjs', import.meta.url).href)) as {
  KERNEL_MANIFEST_REL: string
  parseKernelManifest(text: string): Set<string>
  kernelLaneFilesTouched(changed: string[], kernel: Set<string>): string[]
  branchChangedFiles(repo: string, branch: string, opts: { base: string }): string[] | null
}

export interface KernelIsolation<B> {
  /** Members whose own diff touches the kernel lane (or could not be read): BLOCKED_KERNEL_REVIEW. */
  readonly kernel: readonly B[]
  /** Members with no kernel-lane path: not to blame for the review, re-gated solo. */
  readonly clean: readonly B[]
  /** Members whose own diff could not be read (a subset of `kernel`): blocked fail-closed, never re-gated. */
  readonly unreadable: readonly B[]
  /** Why every member was blocked without a per-member read ('' when the partition ran). */
  readonly failClosed: string
}

export function partitionKernelMembers<B extends { readonly sha: string }>(req: {
  readonly repo: string
  readonly baseSha: string
  readonly tip: string
  readonly members: readonly B[]
}): KernelIsolation<B> {
  const show = spawnSync(
    'git',
    ['-C', req.repo, 'show', `${req.tip}:${lane.KERNEL_MANIFEST_REL}`],
    {
      encoding: 'utf8',
      maxBuffer: 16 << 20,
    },
  )
  let manifest: Set<string>
  try {
    if (show.status !== 0)
      throw new Error((show.stderr || '').trim() || `git show rc=${show.status}`)
    manifest = lane.parseKernelManifest(show.stdout)
  } catch (err) {
    return {
      kernel: [...req.members],
      clean: [],
      unreadable: [...req.members],
      failClosed: `kernel manifest unreadable at tip: ${(err as Error).message}`,
    }
  }
  const kernel: B[] = []
  const clean: B[] = []
  const unreadable: B[] = []
  for (const m of req.members) {
    const changed = lane.branchChangedFiles(req.repo, m.sha, { base: req.baseSha })
    if (changed === null) unreadable.push(m)
    ;(changed === null || lane.kernelLaneFilesTouched(changed, manifest).length
      ? kernel
      : clean
    ).push(m)
  }
  return { kernel, clean, unreadable, failClosed: '' }
}

/**
 * What a failed landing-tip review does to its members. `no_verdict`: no member touches the kernel lane, so the
 * review itself faulted (nobody to blame). `settle`: `blocked` are BLOCKED_KERNEL_REVIEW now with `blockNote`;
 * `solo` re-gate strictly one at a time (each landing re-reviews its own range, never re-grouped); `clean` are not
 * to blame and re-gate through the solo fan-out.
 */
export type LandingReviewDecision<B> =
  | { readonly kind: 'no_verdict' }
  | {
      readonly kind: 'settle'
      readonly blocked: readonly B[]
      readonly blockNote: string
      readonly solo: readonly B[]
      readonly clean: readonly B[]
    }

export function landingReviewDecision<B extends { readonly sha: string }>(req: {
  readonly repo: string
  readonly baseSha: string
  readonly tip: string
  readonly members: readonly B[]
  readonly note: string
}): LandingReviewDecision<B> {
  const iso = partitionKernelMembers(req)
  if (iso.failClosed)
    return {
      kind: 'settle',
      blocked: iso.kernel,
      blockNote: `${req.note}; ${iso.failClosed}`,
      solo: [],
      clean: [],
    }
  if (!iso.kernel.length) return { kind: 'no_verdict' }
  // Only a single-member landing's verdict is that member's own verdict. With siblings in the range, a sibling's
  // trailer (e.g. `Reviewed-by:`) can flip the R3-05 policy for the whole range, so even a lone kernel-lane member
  // re-gates strictly solo and gets its own full review there.
  if (req.members.length === 1)
    return { kind: 'settle', blocked: iso.kernel, blockNote: req.note, solo: [], clean: iso.clean }
  const unreadable = new Set(iso.unreadable)
  return {
    kind: 'settle',
    blocked: iso.unreadable,
    blockNote: `${req.note}; member diff unreadable (fail closed)`,
    solo: iso.kernel.filter(m => !unreadable.has(m)),
    clean: iso.clean,
  }
}
