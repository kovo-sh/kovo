/**
 * Host-`2xx` owner readback narrowing of a seed-adoption `row_ambiguous` hit set (`layer: runtime`,
 * `lab-db-seed-adoption.ts` sibling).
 *
 * A marker several rows hold, every one already DB-proven the owner's, still names no single custody row when no row
 * FK-dominates the rest (`fkDominantRoot`). The operator may declare, per marker, the app route that shows one object
 * to its owner (`ownerReadback`, an origin-relative path with a `{pk}` slot). The host GETs it once per candidate row
 * as the owner (its own credential frame, redirects never followed) and the set narrows to the ONE candidate whose
 * `2xx` answer carries the marker, only when every other candidate was answered and did not show it (non-`2xx`, or a
 * `2xx` body without the marker). Two candidates shown, none shown, or any unverifiable read (no declared route, a
 * login persona with no static frame, a transport error) keeps the set ambiguous: the host never guesses a row.
 */
import type { DbRowRef } from './db-plant.ts'

/** The adoption request a readback is issued for (the marker is only matched, never echoed). */
export interface OwnerReadbackRequest {
  readonly persona: string
  readonly plaintext: string
}

/** One candidate row's owner readback over the wire. */
export type OwnerReadbackVerdict =
  | { readonly kind: 'shown' }
  | { readonly kind: 'not_shown' }
  | { readonly kind: 'denied'; readonly status: number }
  | { readonly kind: 'unverifiable' }

/** The operator's owner-readback declaration: none, or a host reader of one candidate row. */
export type OwnerReadbackPort =
  | { readonly kind: 'undeclared' }
  | {
      readonly kind: 'declared'
      readonly read: (
        req: OwnerReadbackRequest,
        row: DbRowRef,
        signal: AbortSignal,
      ) => Promise<OwnerReadbackVerdict>
    }

/** The ONE hit the owner's `2xx` readback shows the marker on, every other hit answered without it; else null. */
export async function narrowByOwnerReadback<H extends { readonly ref: DbRowRef }>(
  port: OwnerReadbackPort,
  req: OwnerReadbackRequest,
  hits: readonly H[],
  signal: AbortSignal,
): Promise<H | null> {
  if (port.kind === 'undeclared') return null
  const verdicts: OwnerReadbackVerdict[] = []
  for (const h of hits) verdicts.push(await port.read(req, h.ref, signal))
  if (verdicts.some(v => v.kind === 'unverifiable')) return null
  const shown = hits.filter((_, at) => verdicts[at]!.kind === 'shown')
  return shown.length === 1 ? shown[0]! : null
}
