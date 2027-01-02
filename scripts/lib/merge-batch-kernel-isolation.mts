/**
 * Which members of a merge-train group touch the kernel lane by their own change.
 *
 * Kernel lane = the manifest read from `tip`'s tree (a moved base may have promoted a member's file)
 * ∪ `src/server/kernel/**` ∪ the manifest itself (kovo-dispatch-kernel-review `kernelLaneFilesTouched`). A member's
 * diff is `<baseSha>...<member sha>` (its own changes since the merge-base). An unreadable manifest or member diff counts
 * as kernel.
 */
import { spawnSync } from 'node:child_process'

const lane = (await import(new URL('./kovo-dispatch-kernel-review.mjs', import.meta.url).href)) as {
  KERNEL_MANIFEST_REL: string
  parseKernelManifest(text: string): Set<string>
  kernelLaneFilesTouched(changed: string[], kernel: Set<string>): string[]
  branchChangedFiles(repo: string, branch: string, opts: { base: string }): string[] | null
}

/** The members that touch the kernel lane, in order. */
export function kernelMembers<B extends { readonly sha: string }>(req: {
  readonly repo: string
  readonly baseSha: string
  readonly tip: string
  readonly members: readonly B[]
}): readonly B[] {
  const args = ['-C', req.repo, 'show', `${req.tip}:${lane.KERNEL_MANIFEST_REL}`]
  const show = spawnSync('git', args, { encoding: 'utf8', maxBuffer: 16 << 20 })
  let manifest: Set<string>
  try {
    if (show.status !== 0) return req.members
    manifest = lane.parseKernelManifest(show.stdout)
  } catch {
    return req.members // an unreadable manifest clears nobody
  }
  return req.members.filter(m => {
    const changed = lane.branchChangedFiles(req.repo, m.sha, { base: req.baseSha })
    return changed === null || lane.kernelLaneFilesTouched(changed, manifest).length > 0
  })
}
