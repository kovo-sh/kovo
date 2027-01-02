/**
 * Phase-0's read of the mounted repositories: the ONE memoized surface walk (`readSurfaceTopology`) plus the mount
 * listing. Every outcome is named, so an unreadable folder never reads as an empty one.
 */
import { assertNever } from '../../../../shared/run-status.ts'
import type { WithheldTally } from '../../../core/fs/secret-workspace-path.ts'
import { readSurfaceTopology } from '../../surface-topology.ts'
import { phase0MountedRepos } from './repo-files.ts'

/** What Phase-0 read; its counts are `phase0.discovery.staticWorkspace`. */
export type Phase0RepositoryRead =
  /** The repos folder does not exist. */
  | { readonly kind: 'no_root' }
  /** The repos folder cannot be listed (`unreadable`: cause-coded). */
  | { readonly kind: 'root_unreadable'; readonly unreadable: Readonly<Record<string, number>> }
  | {
      readonly kind: 'walked'
      /** Text files the walk admitted. */
      readonly files: number
      /** Entries a walk ceiling or an unreadable path dropped. */
      readonly truncated: number
      readonly withheld: WithheldTally
      /** `owner/repo` of every mount; empty when `unreadable` says the mount listing failed. */
      readonly mountedRepos: readonly string[]
      readonly unreadable: Readonly<Record<string, number>>
    }

const errorCodeOf = (error: unknown): string =>
  (error as NodeJS.ErrnoException | null)?.code ?? 'unknown'

function readMounts(reposDir: string) {
  try {
    return { mountedRepos: phase0MountedRepos(reposDir), unreadable: {} }
  } catch (error) {
    // One unreadable owner folder: the walk still read the others.
    return { mountedRepos: [], unreadable: { [`mount_${errorCodeOf(error)}`]: 1 } }
  }
}

export function readPhase0Repository(reposDir: string, signal: AbortSignal): Phase0RepositoryRead {
  const topology = readSurfaceTopology(reposDir, signal)
  if (topology.ok)
    return { kind: 'walked', ...topology.value.digest.telemetry, ...readMounts(reposDir) }
  const { kind, code } = topology.error
  switch (kind) {
    case 'root_unreadable':
      return code === 'ENOENT' ? { kind: 'no_root' } : { kind, unreadable: { [`dir_${code}`]: 1 } }
    default:
      return assertNever(kind, 'RepoRootUnreadable.kind')
  }
}

/** The mounts a read found (`[]`: none, or no repository). */
export const mountsOf = (read: Phase0RepositoryRead | null): readonly string[] =>
  read?.kind === 'walked' ? read.mountedRepos : []
