/**
 * P24-BS1b: open the run's disposable-object custody port (`RunDisposableObjectLedger`) with every pre-session world
 * ID tainted as baseline, so a `shared_explore` hop can never delete / patch a seeded `S_0` row as "run-created":
 * - persona seeds: registered canary markers + DB-plant row PKs / plaintexts (`ResolvedPersona.plantedRows`);
 * - Phase-0 captured wire frames: `CapturedWireFrame.entityIds` (path, request and response IDs of a familiar shape), and
 *   the response itself read as a live one is, since a slug or a short ID names a row too.
 * Seeds are DB-level world state, not origin-bound: every ID taints every approved / observed origin (fail closed).
 * Only a local-lab run's grant reads the ledger (public targets never admit a shared-explore write): any other
 * environment opens the `untracked` port and holds no per-run ledger.
 */
import { assertNever } from '../../shared/run-status.ts'
import type { SeedEnvironment } from '../../domain/project-inputs.ts'
import type { ResolvedPersona } from '../boundary/custody/vault.ts'
import {
  decodedIdReading,
  type ResponseIdReading,
  RunDisposableObjectLedger,
  servedObjectIdsOf,
  UNTRACKED_DISPOSABLE_OBJECTS,
  type RunDisposableObjectPort,
} from '../boundary/transport/run-disposable-objects.ts'
import type { CapturedWireFrame } from '../core/ports/run-graph.ts'
import { decodeWireResponsePayload } from '../engine/captured-wire-vault.ts'

export interface RunDisposableObjectSeeds {
  readonly environment: SeedEnvironment
  readonly approvedOrigins: readonly string[]
  readonly personas: ReadonlyMap<string, Pick<ResolvedPersona, 'canaryMarkers' | 'plantedRows'>>
  readonly phase0Frames: readonly Phase0Frame[]
}

type Phase0Frame = Pick<
  CapturedWireFrame,
  | 'origin'
  | 'method'
  | 'pathAndQuery'
  | 'status'
  | 'entityIds'
  | 'responseHeaders'
  | 'rawResponseBody'
  | 'responseBodyTruncated'
>

/** What a captured response shows of its IDs: a cut or non-JSON body may have named any row. */
function idReadingOf(frame: Phase0Frame): ResponseIdReading {
  if (frame.responseBodyTruncated) return { kind: 'unobserved', why: 'truncated' }
  if (frame.rawResponseBody === null || frame.rawResponseBody === '') return { kind: 'empty' }
  const json = decodeWireResponsePayload(frame.rawResponseBody, frame.responseHeaders, frame.origin)
  return json === undefined || json === null
    ? { kind: 'unobserved', why: 'undecodable' }
    : decodedIdReading(json)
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
  const frames = seeds.phase0Frames.map(frame => ({ ...frame, response: idReadingOf(frame) }))
  for (const { origin, entityIds, response } of frames) {
    for (const id of entityIds) ids.add(id)
    if (response.kind === 'decoded') for (const id of servedObjectIdsOf(response.json)) ids.add(id)
    origins.add(origin)
  }
  const ledger = new RunDisposableObjectLedger()
  for (const origin of origins) ledger.seedBaseline(origin, ids)
  for (const frame of frames) ledger.recordReadExchange(frame)
  return ledger
}
