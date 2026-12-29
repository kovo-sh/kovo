/**
 * The facts of a run's capsules, one object per distinct fact. A run seals the same exchange into capsule after capsule
 * (`claims.priorRunGrants` most of all), and each decode builds it anew; handing every reader the first object lets what
 * was read off it (`per-fact-memo.ts`) hold for every capsule and every reading of the run.
 *
 * Two facts are one only when every recorded field is equal: the same exchange under another persona, header, body or
 * universe stays a fact of its own. Everything is held until the owner drops this object.
 */
import { isDeepStrictEqual } from 'node:util'
import {
  withRowUniverse,
  type RowUniverseReader,
} from '../verify/policy-corroboration/fork-universe-scope.ts'
import type { KisFact } from '../verify/replay/kernel-input-snapshot.ts'

export interface SharedFacts {
  /** `facts` in order, each as the run's one object for it. */
  readonly share: (facts: readonly KisFact[]) => readonly KisFact[]
  /** `share` of `facts`, each naming the universe its broker row states now (`withRowUniverse`). */
  readonly attest: (
    facts: readonly KisFact[],
    rowUniverseOf: RowUniverseReader,
  ) => readonly KisFact[]
}

export function createSharedFacts(): SharedFacts {
  const byExchange = new Map<string, KisFact[]>()
  /** What each fact became under the row universe it was last read with. */
  const attested = new Map<
    KisFact,
    { readonly row: ReturnType<RowUniverseReader>; fact: KisFact }
  >()

  const sharedOf = (f: KisFact): KisFact => {
    const known = byExchange.get(f.exchangeId)
    if (known === undefined) {
      byExchange.set(f.exchangeId, [f])
      return f
    }
    if (known.includes(f)) return f
    const same = known.find(k => isDeepStrictEqual(k, f))
    if (same === undefined) known.push(f)
    return same ?? f
  }

  const share = (facts: readonly KisFact[]): readonly KisFact[] => {
    const taken = new Set<KisFact>()
    return facts.map(f => {
      const shared = sharedOf(f)
      // Readers tell the facts of one capsule apart by object, so an exchange it lists twice stays two of them.
      if (taken.has(shared)) return f
      taken.add(shared)
      return shared
    })
  }

  const attest: SharedFacts['attest'] = (facts, rowUniverseOf) => {
    const read = facts.map(f => {
      const row = rowUniverseOf(f.exchangeId)
      const held = attested.get(f)
      const isCurrent = held !== undefined && held.row === row
      return { f, row, fact: isCurrent ? held.fact : withRowUniverse(f, () => row) }
    })
    const shared = share(read.map(r => r.fact))
    for (const [i, { f, row, fact }] of read.entries())
      attested.set(f, { row, fact: shared[i] ?? fact })
    return shared
  }

  return { share, attest }
}
