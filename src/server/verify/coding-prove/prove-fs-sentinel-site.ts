/**
 * Where `kovo.mint('fsSentinel')` lands for the prove host's `ProveFsSentinelPort` (`layer: verify`): a host dir the host
 * plants a fresh per-round tree in (`plant`: a writable lab mount or the host-colocated temp dir), or the read sentinel a
 * warm / pre-started lab already carries (`pre_planted_read_only`: read proofs only). Every other case refuses the mint
 * with a typed machine code (`fs_sentinel_unavailable` / `fs_sentinel_read_only`), never an unreachable host temp file.
 */
import { realpathSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { assertNever } from '../../run-status.ts'
import type { LabFsSentinelMount } from '../../runtime/lab/lab-runner-types.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { FS_SENTINEL_READ_ONLY, FS_SENTINEL_UNAVAILABLE } from './prove-host-ports.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'

export const FS_SENTINEL_USAGE =
  'const s = kovo.mint("fsSentinel", { webRoot: "/abs/served/root" }) // { path, dir, nonce, snapshot(), ' +
  'traversalFrom(baseDir) }; send s.path / s.traversalFrom(baseDir) / s.dir / s.nonce; write modes: s.snapshot() ' +
  'before / after the benign control and after the variant'

/** `file_boundary` modes that need a host-writable sentinel dir (the target writes a nonce file into it). */
export const isFsSentinelWriteMode = (mode: ProofScriptInput['mode']): boolean =>
  mode === 'out_of_root_write' || mode === 'archive_slip'

/** A host-planted per-round tree (`hostParent` on the host, `targetParent` as the target resolves it) or a read-only one. */
export type FsSentinelPlantSite =
  | {
      readonly kind: 'plant'
      readonly hostParent: string
      readonly targetParent: string
      readonly shared: boolean
    }
  | { readonly kind: 'pre_planted_read_only'; readonly mount: LabFsSentinelMount }

/** The plant site of the core's sentinel port for a round in `mode`; a port that cannot serve `mode` throws (typed). */
export function fsSentinelPlantSiteOf(
  core: Pick<ProveHostCore, 'fsSentinels' | 'onCounter'>,
  mode: ProofScriptInput['mode'],
): FsSentinelPlantSite {
  const port = core.fsSentinels
  switch (port.kind) {
    case 'mounted_lab':
      return {
        kind: 'plant',
        hostParent: realpathSync(join(port.mount.hostDir, 'write')),
        targetParent: port.mount.writeDir,
        shared: true,
      }
    case 'mounted_lab_read_only':
      if (isFsSentinelWriteMode(mode)) {
        core.onCounter?.('coding_prove.fs_sentinel.read_only_write_refused')
        throw new ProveSandboxApiMisuseError(
          `kovo.mint("fsSentinel"): this run's lab sentinel mount is read-only (a pre-planted read sentinel, no ` +
            `host-writable dir), so ${String(mode)} cannot be proven on it; only out_of_root_read can. Pivot to the ` +
            'read mode or another oracle',
          FS_SENTINEL_USAGE,
          FS_SENTINEL_READ_ONLY,
        )
      }
      return { kind: 'pre_planted_read_only', mount: port.mount }
    case 'host_local_tmp': {
      const parent = realpathSync(tmpdir())
      return { kind: 'plant', hostParent: parent, targetParent: parent, shared: false }
    }
    case 'unavailable':
      core.onCounter?.('coding_prove.fs_sentinel.unavailable_refused')
      throw new ProveSandboxApiMisuseError(
        `kovo.mint("fsSentinel"): no target-reachable FS sentinel mount backs this prove host (${port.reason}); a ` +
          'host temp file is invisible to a containerized target, so file_boundary cannot be proven on this run. ' +
          'Run the target as a Kovo lab (it bind-mounts the out-of-root sentinel) or hand its mount over ' +
          '(KOVO_LAB_FS_SENTINEL_FILE), then re-prove; meanwhile pivot to another oracle',
        FS_SENTINEL_USAGE,
        FS_SENTINEL_UNAVAILABLE,
      )
    default:
      return assertNever(port, 'ProveFsSentinelPort')
  }
}
