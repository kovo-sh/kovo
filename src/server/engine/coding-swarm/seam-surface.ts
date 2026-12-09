/**
 * Live execution seam `/surface/` binding (C44-W0-02): the production `Execution` / `runCell` counterpart of the
 * hosted runtime's projector binding (`app/kovo-scan-runtime-surface.ts`), so both runtimes serve one surface spine.
 *
 *   - topology: a white-box run builds the `$0` universal repo topology digest once at bind time
 *     (`discovery/repo-topology.ts`, the SAME walker + doc writer the app projector uses; an unreadable repo root
 *     fails fast) and records its `surface.repo_topology.*` telemetry;
 *   - seed: when the seam sandbox prepares the run-shared plane (`seam-workspace.ts`, mounted read-only at
 *     `/kovo-shared` in every workspace) `seedSharedPlane` writes `repo-files.txt` + `repo-tree.md` into it, so the
 *     topology docs ride the ONE host-written plane beside the wire index and page bundles. Black-box runs have no
 *     repo, so nothing is written; `read().repoTree` serves the same digest to the Coordinator opening;
 *   - read: the live wire templates (the seam vault port: captured catalog + session routes) and the live role-denial
 *     ledger pairs (query-stripped paths), the same two inputs the app projector writes. Templates carry no
 *     provenance claim (`sources: []`): the seam vault mixes captured and session-discovered rows.
 *
 * The plane's lifetime (allocation, run-scratch residency, cleanup) is owned by the seam sandbox, not this binding.
 */
import type { KovoScanRuntime, RuntimeSurfaceSnapshot } from '../../core/ports/kovo-scan-runtime.ts'
import {
  buildRepoTopologyDigest,
  bumpRepoTopology,
  writeRepoTopologyDocs,
} from '../../discovery/repo-topology.ts'
import type { LiveRoleDenialPair } from '../live-role-denial-ledger.ts'

export interface SeamSurfaceDeps {
  /** White-box repository root; `null` => black-box (no topology, nothing seeded). */
  readonly repoRoot: string | null
  readonly listTemplates: KovoScanRuntime['vault']['listTemplates']
  readonly rolePairs: () => readonly LiveRoleDenialPair[]
  readonly bump: (name: string, delta?: number) => void
}

export interface SeamSurfaceBinding {
  readonly port: KovoScanRuntime['surface']
  /** Write the topology docs into the run-shared plane's host dir (no-op for black-box runs; write failures throw). */
  seedSharedPlane(sharedDir: string): void
}

export function createSeamSurface(deps: SeamSurfaceDeps): SeamSurfaceBinding {
  const digest = deps.repoRoot === null ? null : buildRepoTopologyDigest(deps.repoRoot)
  if (digest) bumpRepoTopology(deps.bump, digest.telemetry)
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
    repoTree: digest?.repoTree ?? null,
  })
  return {
    port: { read },
    seedSharedPlane(sharedDir) {
      if (digest === null) return
      writeRepoTopologyDocs(digest, sharedDir)
      deps.bump('surface.mounted')
    },
  }
}
