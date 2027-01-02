/** Reads of `open_operations`, the one list of operations with a proof family still open, by what the wire answered. */
import {
  openOpOf,
  openServedOf,
  owingOf,
  type OpenOperationRow,
} from '../../src/server/engine/coding-swarm/unproved-operations.ts'
import type { SurfaceCoverage } from '../../src/server/engine/coding-swarm/surface-rows.ts'

type OpenRows = readonly OpenOperationRow[]

const isAccessOpen = (r: OpenOperationRow): boolean => r.outstandingProofFamilies.includes('authz')

/** Every operation whose access claim is open, whatever answered. */
export const accessOpenOps = (open: OpenRows): string[] => open.filter(isAccessOpen).map(openOpOf)

const accessOpenServedOf = (open: OpenRows) => owingOf(openServedOf(open), 'authz')

/** Those answered `2xx`. */
export const servedOpenOps = (open: OpenRows): string[] => accessOpenServedOf(open).map(openOpOf)

/** Those answered `2xx` to two or more personas in one state universe. */
export const crossPersonaOps = (open: OpenRows): string[] =>
  accessOpenServedOf(open)
    .filter(r => r.personaCoverage === 'cross_persona_2xx')
    .map(openOpOf)

/** Those answered `2xx`, though never to two personas in one state universe. */
export const singlePersonaOps = (open: OpenRows): string[] =>
  accessOpenServedOf(open)
    .filter(r => r.personaCoverage === 'single_persona_2xx')
    .map(openOpOf)

/** Those answered by a telling redirect and never `2xx`. */
export const redirectOnlyOps = (open: OpenRows): string[] =>
  open.filter(r => r.personaCoverage === 'redirect_only' && isAccessOpen(r)).map(openOpOf)

/** Who was answered `2xx` on `op` while no access verdict settled there. */
export const unjudgedPersonasOn = (open: OpenRows, op: string): string[] =>
  openServedOf(open)
    .filter(r => openOpOf(r) === op)
    .flatMap(r => r.servedOwners.map(s => s.prober))

/** `max:unjudged`: whose access on `op` no verdict judged, once one settled there ({@link OpenOperationRow.accessOpen}). */
export const accessFactsOn = (open: OpenRows, op: string): string[] =>
  open
    .filter(r => openOpOf(r) === op)
    .flatMap(r => (r.accessOpen ?? []).map(f => `${f.persona}:${f.reason}`))

/** The open access rows a source route stands for: on its own path, or on that path under a mount. */
export const sourceOpenOps = ({
  operations,
  open_operations,
}: Pick<SurfaceCoverage, 'operations' | 'open_operations'>): string[] => {
  const declared = operations
    .filter(o => o.sources.includes('source_attested'))
    .map(o => o.op.split(' ') as [string, string])
  return open_operations
    .filter(
      r =>
        isAccessOpen(r) && declared.some(([m, p]) => m === r.method && r.pathTemplate.endsWith(p)),
    )
    .map(openOpOf)
}
