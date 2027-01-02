/**
 * The confirmation-kernel lane's path predicates (KERNEL-REFACTOR-SPEED-AB): which changed paths put a branch on the
 * kernel lane. Dependency-free (node built-ins only), so a gate lane that only asks "is this a kernel-lane branch?"
 * (the clean-twin fuzz, the proof-GT replay) never pulls the static-ratchet runner's module graph into its closure.
 */
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'

export const KERNEL_MANIFEST_REL = 'scripts/kernel-manifest.json'
export const KERNEL_DIR_PREFIX = 'src/server/kernel/'
/** The merge train's `special` predicate (merge-train-git-facts.mts `isKernelPath`): must stay identical to it. */
export const isTrainSpecialPath = (p: string): boolean =>
  p === KERNEL_MANIFEST_REL || p.startsWith(KERNEL_DIR_PREFIX)
/** Sorted kernel-lane paths: manifest-listed files ∪ `src/server/kernel/**` ∪ the manifest itself. */
export function kernelLaneFilesTouched(
  changed: readonly string[],
  kernel: ReadonlySet<string>,
): string[] {
  const lane = (p: string) => kernel.has(p) || isTrainSpecialPath(p)
  return [...new Set(changed.map(p => p.trim()).filter(p => p && lane(p)))].sort()
}

/** The manifest members of `root` (empty without a manifest: the path rule alone); a corrupt manifest throws. */
export function kernelManifestFiles(root: string): Set<string> {
  const p = join(root, KERNEL_MANIFEST_REL)
  if (!existsSync(p)) return new Set()
  const files = (JSON.parse(readFileSync(p, 'utf8')) as { files?: unknown }).files
  if (!Array.isArray(files) || files.some(f => typeof f !== 'string'))
    throw new Error(`${KERNEL_MANIFEST_REL}: "files" must be a string array`)
  return new Set(files as string[])
}

/** The kernel-lane paths of `changed` under `root`'s manifest (`kernelLaneFilesTouched`). */
export function kernelLaneOf(root: string, changed: readonly string[]): string[] {
  return kernelLaneFilesTouched(changed, kernelManifestFiles(root))
}
