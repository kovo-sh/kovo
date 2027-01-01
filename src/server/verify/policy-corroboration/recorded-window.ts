/**
 * The recorded order of a capsule, and whether another write may have run between two of its exchanges. Pure over sealed
 * facts: an order the host cannot prove is no order. It imports the sibling readings directly, never `wire-facts.ts`, whose
 * own readings use it.
 */
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { ranOnForeignFork } from './fork-universe-scope.ts'
import { statusMayHaveLanded } from './wire-answer.ts'
import { claimReferencedIds } from './wire-prior-run.ts'
import { decodedRequestOf } from './wire-request.ts'

/** `a` provably completed before `b` was sent: host stamps, else the sealed round order (never across scopes). */
export function surelyBefore(a: KisFact, b: KisFact, sameRound: boolean): boolean {
  if (typeof a.doneOrder === 'number' && typeof b.sentOrder === 'number')
    return a.doneOrder < b.sentOrder
  return sameRound && a.seq !== null && b.seq !== null && a.seq < b.seq
}

export interface RoundWindow {
  readonly precedes: (a: KisFact, b: KisFact) => boolean
  /** No write but the probe, `first` and `last` may have landed between `first` and `last`. */
  readonly isQuiet: (first: KisFact, last: KisFact) => boolean
}

export function windowOf(snapshot: KernelInputSnapshotV1, probe: KisFact): RoundWindow {
  const cited = claimReferencedIds(snapshot)
  const runWide = new Set((snapshot.claims.priorRunGrants ?? []).filter(id => !cited.has(id)))
  const inRound = (f: KisFact): boolean => !runWide.has(f.exchangeId)
  const precedes = (a: KisFact, b: KisFact): boolean => surelyBefore(a, b, inRound(a) && inRound(b))
  const writes = snapshot.facts.filter(
    f =>
      f !== probe &&
      !decodedRequestOf(f).isReadOperation &&
      statusMayHaveLanded(f.status) &&
      !ranOnForeignFork(f, [probe]),
  )
  const isQuiet = (first: KisFact, last: KisFact): boolean =>
    writes.every(w => w === first || w === last || precedes(w, first) || precedes(last, w))
  return { precedes, isQuiet }
}
