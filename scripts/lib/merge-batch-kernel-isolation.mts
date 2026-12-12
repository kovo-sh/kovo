/**
 * Landing-tip R3-05 isolation for scripts/merge-batch.mjs `land()`: when the kernel review of a multi-member
 * landing tip fails, only the members whose own diff touches the kernel lane are blocked; the rest re-gate solo.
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
      failClosed: `kernel manifest unreadable at tip: ${(err as Error).message}`,
    }
  }
  const kernel: B[] = []
  const clean: B[] = []
  for (const m of req.members) {
    const changed = lane.branchChangedFiles(req.repo, m.sha, { base: req.baseSha })
    ;(changed === null || lane.kernelLaneFilesTouched(changed, manifest).length
      ? kernel
      : clean
    ).push(m)
  }
  return { kernel, clean, failClosed: '' }
}
