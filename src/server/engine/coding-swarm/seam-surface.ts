/**
 * Live execution seam `/surface/` binding (C44-W0-02): the production `Execution` / `runCell` counterpart of the
 * hosted runtime's projector binding (`app/kovo-scan-runtime-surface.ts`), so both runtimes serve one surface spine.
 *
 *   - topology: a white-box run builds the `$0` universal repo topology digest once at bind time
 *     (`discovery/repo-topology.ts`, the SAME walker + doc writer the app projector uses; an unreadable repo root
 *     fails fast) and records its `surface.repo_topology.*` telemetry;
 *   - mount: the first workspace open allocates the read-only `/kovo-surface` directory with the shared scratch-mount
 *     primitive (`prepareStickyScratchDir`: DooD-mappable, worker-permissioned, run-scratch resident when mountable)
 *     and writes `repo-files.txt` + `repo-tree.md` into it; every later workspace mounts that same directory.
 *     Black-box runs have no repo, so nothing is mounted (`null`);
 *   - read: the live wire templates (the seam vault port: captured catalog + session routes) and the live role-denial
 *     ledger pairs (query-stripped paths), the same two inputs the app projector writes. Templates carry no
 *     provenance claim (`sources: []`): the seam vault mixes captured and session-discovered rows.
 *
 * `dispose()` releases the mount directory (idempotent; a run-scratch resident directory persists for the run-file
 * viewer exactly like a worker scratch).
 */
import { runtimeConfigEnv } from '../../core/config/index.ts'
import type { KovoScanRuntime, RuntimeSurfaceSnapshot } from '../../core/ports/kovo-scan-runtime.ts'
import {
  buildRepoTopologyDigest,
  bumpRepoTopology,
  writeRepoTopologyDocs,
} from '../../discovery/repo-topology.ts'
import { prepareStickyScratchDir } from '../../runtime/sandbox/worker-backend-mounts.ts'
import type { LiveRoleDenialPair } from '../live-role-denial-ledger.ts'

export interface SeamSurfaceDeps {
  /** White-box repository root; `null` => black-box (no topology, no mount). */
  readonly repoRoot: string | null
  /** The run's persistent scratch root (mount dirs live under it when DooD-mappable); `null` => ephemeral. */
  readonly runScratchDir: string | null
  readonly listTemplates: KovoScanRuntime['vault']['listTemplates']
  readonly rolePairs: () => readonly LiveRoleDenialPair[]
  readonly bump: (name: string, delta?: number) => void
}

export interface SeamSurfaceBinding {
  readonly port: KovoScanRuntime['surface']
  /** Read-only `/kovo-surface` mount source, allocated on first call (`null` for black-box runs). */
  mountDir(): string | null
  dispose(): void
}

export function createSeamSurface(deps: SeamSurfaceDeps): SeamSurfaceBinding {
  const digest = deps.repoRoot === null ? null : buildRepoTopologyDigest(deps.repoRoot)
  if (digest) bumpRepoTopology(deps.bump, digest.telemetry)
  let mount: { readonly dir: string; readonly cleanup: () => void } | null = null
  let disposed = false
  const read = (): RuntimeSurfaceSnapshot => ({
    templates: deps.listTemplates().map(t => ({ ...t, sources: [] })),
    roleDenials: deps.rolePairs().map(p => ({
      method: p.method,
      path: p.pathAndQuery.split(/[?#]/, 1)[0] ?? '',
      allowedPersona: p.ownerCredKey,
      deniedPersona: p.memberCredKey,
      deniedStatus: p.memberStatus,
    })),
    priorityHints: { variantLeads: [] },
  })
  return {
    port: { read },
    mountDir() {
      if (digest === null) return null
      if (disposed) throw new Error('seam surface: mount requested after dispose')
      if (mount === null) {
        const prepared = prepareStickyScratchDir(
          runtimeConfigEnv(),
          deps.runScratchDir ?? undefined,
        )
        try {
          writeRepoTopologyDocs(digest, prepared.scratchDir)
        } catch (err) {
          prepared.cleanup()
          throw err
        }
        mount = { dir: prepared.scratchDir, cleanup: prepared.cleanup }
        deps.bump('surface.mounted')
      }
      return mount.dir
    },
    dispose() {
      if (disposed) return
      disposed = true
      mount?.cleanup()
      mount = null
    },
  }
}
