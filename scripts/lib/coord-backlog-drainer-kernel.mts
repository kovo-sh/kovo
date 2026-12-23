/**
 * Kernel-lease classification for the backlog drainer: is any file of a lease inside the confirmation kernel
 * (`KERNEL_PATHS` + `scripts/kernel-manifest.json`)? The verdict gates opus routing, kernel review and allowKernel, so
 * it is exactly `files.some(file => kernelPaths.some(path => overlaps(file, path)))` (`leaseEntryOverlaps`), only
 * faster: the kernel globs compile once per manifest version (cached by mtime + size), each file's `<file>/**` glob
 * compiles once per query, and `kernelLeaseOf` memoizes per file for one plan pass.
 */
import { statSync } from 'node:fs'
import { join } from 'node:path'
import { KERNEL_MANIFEST_REL } from './kernel-lane.mts'

const { leaseGlobsOverlap, leaseOverlapMatcher } = (await import(
  new URL('./kovo-dispatch-greening.mjs', import.meta.url).href
)) as {
  leaseGlobsOverlap(a: string, b: string): boolean
  leaseOverlapMatcher(globs: readonly string[]): (glob: string) => boolean
}
const { loadKernelManifest } = (await import(
  new URL('./kovo-dispatch-kernel-review.mjs', import.meta.url).href
)) as { loadKernelManifest(root: string): Set<string> }

export const KERNEL_PATHS = [
  'src/server/kernel/**',
  'src/server/proof-kernel/**',
  'src/server/proof-receipt.ts',
  'src/server/composite-receipt.ts',
  'src/server/oracle-invariants.ts',
  KERNEL_MANIFEST_REL,
]

/** Does `file` (a lease entry) reach into lease glob `lease`? The drainer's one overlap rule. */
export function leaseEntryOverlaps(file: string, lease: string): boolean {
  return file.startsWith(`${lease.replace(/^\.\//, '')}/`) || leaseGlobsOverlap(`${file}/**`, lease)
}

/** `file => kernelPaths.some(path => leaseEntryOverlaps(file, path))` with `kernelPaths` compiled once. */
export function kernelFileMatcher(kernelPaths: readonly string[]): (file: string) => boolean {
  const prefixes = kernelPaths.map(path => `${path.replace(/^\.\//, '')}/`)
  const meets = leaseOverlapMatcher(kernelPaths)
  return file => prefixes.some(prefix => file.startsWith(prefix)) || meets(`${file}/**`)
}

let cached: { key: string; matches: (file: string) => boolean } | null = null

/** The kernel matcher for `repoDir`, rebuilt only when the manifest's mtime or size changes. */
function repoKernelMatcher(repoDir: string): (file: string) => boolean {
  const stat = statSync(join(repoDir, KERNEL_MANIFEST_REL))
  const key = `${repoDir}\0${stat.mtimeMs}\0${stat.size}`
  if (cached?.key !== key)
    cached = { key, matches: kernelFileMatcher([...KERNEL_PATHS, ...loadKernelManifest(repoDir)]) }
  return cached.matches
}

/** A per-plan-pass `kernelLease(files)`: one manifest read, one verdict per distinct file. */
export function kernelLeaseOf(repoDir: string): (files: readonly string[]) => boolean {
  const matches = repoKernelMatcher(repoDir)
  const memo = new Map<string, boolean>()
  const isKernelFile = (file: string) => {
    let hit = memo.get(file)
    if (hit === undefined) memo.set(file, (hit = matches(file)))
    return hit
  }
  return files => files.some(isKernelFile)
}
