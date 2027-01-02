/**
 * Whether a live container changed its own root file system (`layer: runtime`), which is what makes the freeze commit it
 * (`lab-fork-opaque-sibling.ts`). An engine's `diff` also lists what the container never wrote: mountpoints the engine
 * made, the files it binds over `/etc` (Podman lists the directory even under `--read-only`), and a read sentinel the
 * host planted, which a fork gets as a bind of its own (`mintForkSentinelWriteDir`: `read_only_mounted`). Committing for
 * those alone copies a whole image for nothing.
 */
import { LAB_READ_SENTINEL_DIR_PREFIX } from './fs-sentinel-snapshot.ts'

/** The files an engine writes per container and binds over the rootfs: a clone gets its own. */
const ENGINE_OWNED_FILES = ['/etc/hosts', '/etc/resolv.conf', '/etc/hostname'] as const

/** Whether `diff` holds a change of the container's own, given where its mounts are. */
export function isRootfsChanged(diff: string, mountTargets: readonly string[]): boolean {
  const changes = diff
    .split('\n')
    .filter(line => line !== '')
    .map(line => ({ isDeletion: line.startsWith('D '), path: line.slice(2) }))
  const planted = changes
    .map(({ path }) => path)
    .filter(path => path.startsWith(LAB_READ_SENTINEL_DIR_PREFIX))
  const notItsOwn = [...mountTargets, ...ENGINE_OWNED_FILES, ...planted]
  // A directory above one of them is listed too; any other change below that directory has its own line.
  return changes.some(
    ({ isDeletion, path }) =>
      isDeletion || !notItsOwn.some(own => own === path || own.startsWith(`${path}/`)),
  )
}
