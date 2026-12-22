/**
 * P24-BS1b: open the run's disposable-object custody port (`RunDisposableObjectLedger`) with every pre-session world
 * ID tainted as baseline, so a `shared_explore` hop can never delete / patch a seeded `S_0` row as "run-created":
 * - persona seeds: registered canary markers + DB-plant row PKs / plaintexts (`ResolvedPersona.plantedRows`);
 * - harvested resource samples (`Store.listResourceSamples`);
 * - Phase-0 captured wire frames (`CapturedWireFrame.entityIds`: path, request and response IDs).
 * Seeds are DB-level world state, not origin-bound: every ID taints every approved / observed origin (fail closed).
 * Only a local-lab run's grant reads the ledger (public targets never admit a shared-explore write): any other
 * environment opens the `untracked` port and holds no per-run ledger.
 */
import { assertNever } from '../../shared/run-status.ts'
import type { SeedEnvironment } from '../../domain/project-inputs.ts'
import type { ResolvedPersona } from '../boundary/custody/vault.ts'
import {
  RunDisposableObjectLedger,
  UNTRACKED_DISPOSABLE_OBJECTS,
  type RunDisposableObjectPort,
} from '../boundary/transport/run-disposable-objects.ts'
import type { CapturedWireFrame } from '../core/ports/run-graph.ts'
import type { ResourceSampleRow } from '../resource-harvest.ts'

export interface RunDisposableObjectSeeds {
  readonly environment: SeedEnvironment
  readonly approvedOrigins: readonly string[]
  readonly personas: ReadonlyMap<string, Pick<ResolvedPersona, 'canaryMarkers' | 'plantedRows'>>
  readonly resourceSamples: readonly Pick<ResourceSampleRow, 'origin' | 'resourceId'>[]
  readonly phase0Frames: readonly Pick<CapturedWireFrame, 'origin' | 'entityIds'>[]
}

export function openRunDisposableObjects(seeds: RunDisposableObjectSeeds): RunDisposableObjectPort {
  switch (seeds.environment) {
    case 'public':
      return UNTRACKED_DISPOSABLE_OBJECTS
    case 'local-lab':
      return { kind: 'tracked', ledger: seededLedger(seeds) }
    default:
      return assertNever(seeds.environment)
  }
}

function seededLedger(seeds: RunDisposableObjectSeeds): RunDisposableObjectLedger {
  const ids = new Set<string>()
  const origins = new Set(seeds.approvedOrigins)
  for (const persona of seeds.personas.values()) {
    for (const marker of persona.canaryMarkers) ids.add(marker)
    for (const row of persona.plantedRows ?? []) {
      ids.add(row.pk)
      ids.add(row.plaintext)
    }
  }
  for (const sample of seeds.resourceSamples) {
    ids.add(sample.resourceId)
    origins.add(sample.origin)
  }
  for (const frame of seeds.phase0Frames) {
    for (const id of frame.entityIds) ids.add(id)
    origins.add(frame.origin)
  }
  const ledger = new RunDisposableObjectLedger()
  for (const origin of origins) ledger.seedBaseline(origin, ids)
  return ledger
}
