/**
 * c57 patch-rebuild seed preservation (edge `E6`).
 *
 * Verify-Fix replays recorded exchanges (`/objects/<id>`) against the patched build, so the seeded rows must survive
 * the container swap. Primary path: {@link snapshotAndRestoreLabVolume} copies the writable DB volume directory after
 * the old container is quiesced, lets the rebuild run (which may wipe the volume), restores the snapshot byte-for-byte
 * before the new container resumes, and checks the restored tree (file count + bytes) against the snapshot.
 * Explicit fallback when no volume is snapshot-able: re-apply the typed recipe with the SAME `applyKey` (identical
 * minted credentials / canaries) and remap old captured object ids to new ones with {@link remapSeedCaptureIds}.
 */
import { cp, lstat, readdir, rm } from 'node:fs/promises'
import { join } from 'node:path'

export interface LabVolumeSwap {
  /** Volume directory the target DB writes to (bind-mounted into the container). */
  readonly volumeDir: string
  /** Fresh snapshot location (must not exist); removed after a verified restore. */
  readonly snapshotDir: string
  /** Stops writes to the volume (old container stopped / DB flushed) before the snapshot is taken. */
  quiesce(): Promise<void>
  /** Rebuilds / swaps the container with the patch applied; may wipe the volume. */
  rebuild(): Promise<void>
  /** Boots the patched container on the restored volume. */
  resume(): Promise<void>
}

export interface LabVolumeRestore {
  readonly files: number
  readonly bytes: number
  readonly counters: { readonly 'lab.patch_rebuild.volume_restored': number }
}

interface TreeStats {
  files: number
  bytes: number
}

async function treeStats(dir: string): Promise<TreeStats> {
  const stats: TreeStats = { files: 0, bytes: 0 }
  for (const entry of await readdir(dir, { recursive: true, withFileTypes: true })) {
    if (entry.isDirectory()) continue
    const info = await lstat(join(entry.parentPath, entry.name))
    stats.files += 1
    stats.bytes += info.size
  }
  return stats
}

async function assertAbsent(path: string, what: string): Promise<void> {
  const exists = await lstat(path).then(
    () => true,
    (err: NodeJS.ErrnoException) => (err.code === 'ENOENT' ? false : Promise.reject(err)),
  )
  if (exists) throw new Error(`lab seed reset: ${what} ${path} already exists`)
}

const COPY_OPTIONS = {
  recursive: true,
  preserveTimestamps: true,
  verbatimSymlinks: true,
  errorOnExist: true,
  force: false,
} as const

/**
 * Snapshot -> rebuild -> restore of the writable DB volume around a patch rebuild. The restore runs even when the
 * rebuild throws (the original error is rethrown after the volume is back); a restored tree whose file count or byte
 * total differs from the snapshot fails closed.
 */
export async function snapshotAndRestoreLabVolume(swap: LabVolumeSwap): Promise<LabVolumeRestore> {
  const volume = await lstat(swap.volumeDir)
  if (!volume.isDirectory())
    throw new Error(`lab seed reset: volume ${swap.volumeDir} is not a real directory`)
  await assertAbsent(swap.snapshotDir, 'snapshot dir')
  await swap.quiesce()
  await cp(swap.volumeDir, swap.snapshotDir, COPY_OPTIONS)
  const expected = await treeStats(swap.snapshotDir)
  let rebuildError: unknown = null
  try {
    await swap.rebuild()
  } catch (err) {
    rebuildError = err
  }
  await rm(swap.volumeDir, { recursive: true, force: true })
  await cp(swap.snapshotDir, swap.volumeDir, COPY_OPTIONS)
  const restored = await treeStats(swap.volumeDir)
  if (restored.files !== expected.files || restored.bytes !== expected.bytes)
    throw new Error(
      `lab seed reset: restored volume differs from snapshot (${restored.files}/${restored.bytes} vs ` +
        `${expected.files}/${expected.bytes} files/bytes); snapshot kept at ${swap.snapshotDir}`,
    )
  await rm(swap.snapshotDir, { recursive: true })
  if (rebuildError !== null) throw rebuildError
  await swap.resume()
  return { ...restored, counters: { 'lab.patch_rebuild.volume_restored': 1 } }
}

/**
 * Re-apply fallback: `old captured value -> new captured value` for every capture name present in both applies
 * whose value changed (e.g. a re-created object's id). Captures missing from the re-apply fail closed.
 */
export function remapSeedCaptureIds(
  previous: ReadonlyMap<string, string>,
  next: ReadonlyMap<string, string>,
): ReadonlyMap<string, string> {
  const remap = new Map<string, string>()
  for (const [name, before] of previous) {
    const after = next.get(name)
    if (after === undefined)
      throw new Error(`lab seed reset: capture ${name} vanished from the recipe re-apply`)
    if (after === before) continue
    const prior = remap.get(before)
    if (prior !== undefined && prior !== after)
      throw new Error(`lab seed reset: capture value of ${name} remaps ambiguously`)
    remap.set(before, after)
  }
  return remap
}
