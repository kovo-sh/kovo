/**
 * C69-W1-K1-FLOORS-AND-VSI (G3 / M4): value provenance for victim-unique read evidence (pure k2 leaf).
 *
 * A served value proves the VICTIM's resource only when the setup principal put it there or the server freshly minted
 * it for that setup — never because a key name or an English word list calls it "substantive". Two admissions:
 *
 *   - `setupAuthoredValues` — values (>= 4 chars) the setup principal explicitly WROTE in the setup request body
 *     (decoded leaves the caller reads wire-first) that the prober never saw or sent. A generic server-returned enum
 *     (`{ category: 'work' }`) the principal never sent is not authored, whatever its key.
 *   - `freshLeaves` — setup-RESPONSE leaves passing E1–E5:
 *       E1 a decoded string leaf of the fully walked setup response (the caller excludes credential / scope keys);
 *       E2 not authored by the setup principal (authored values route through `setupAuthoredValues`);
 *       E3 never observed or supplied by the prober (prober requests, prior prober reads, bound minted ids);
 *       E4 a server-minted identifier: a digit-bearing k2 entity id (`isValidBaselineObjectId`) or a high-entropy canary;
 *       E5 ONLY when no decoded setup body can say what the principal wrote (`request_absent`, or an opaque /
 *          repeated-key / lossy body: `walk_ceiling`), distinctive multi-token prose stands in for E4. A decoded body
 *          never admits unauthored prose: the authored plane is exact there.
 *
 * Imports only the `entity-id-floors` leaf and the k0 wire fact shape (no kernel-SCC member, value or type).
 */
import type { UnobservedFact } from '../ir/types-wire.ts'
import {
  hasPeriodicBody,
  isHighEntropyTenancyCanary,
  isValidBaselineObjectId,
} from './entity-id-floors.ts'

/** What the setup principal wrote: the decoded setup request leaves, or why the caller could not read them. */
export type SetupAuthorship =
  | { readonly kind: 'observed'; readonly leaves: ReadonlySet<string> }
  | UnobservedFact<'request_absent' | 'walk_ceiling'>

export interface ValueProvenanceInput {
  readonly authorship: SetupAuthorship
  /** E1: string leaves of the fully walked setup response (credential / tenancy-scope keys already excluded). */
  readonly setupResponseLeaves: ReadonlySet<string>
  /** E3: the prober already observed or supplied this (lower-cased) value. */
  readonly proberObserved: (lowered: string) => boolean
}

/** Authored values keep the pre-C69 leaf floor; E5 prose needs >= 12 chars over >= 8 distinct characters. */
const MIN_AUTHORED_CHARS = 4
const MIN_DISTINCTIVE_CHARS = 12
const MIN_DISTINCTIVE_ALPHABET = 8

/** E4: an all-letter token is indistinguishable from a server enum word, so a minted id must carry a digit. */
const isMintedIdentifier = (v: string): boolean =>
  isHighEntropyTenancyCanary(v) || (isValidBaselineObjectId(v) && /\d/.test(v))
const isDistinctiveProse = (v: string): boolean =>
  /\S\s+\S/.test(v) &&
  v.length >= MIN_DISTINCTIVE_CHARS &&
  new Set(v.toLowerCase()).size >= MIN_DISTINCTIVE_ALPHABET &&
  !hasPeriodicBody(v)
const isAuthoredLeaf = (v: string): boolean => v.length >= MIN_AUTHORED_CHARS

function admitted(
  leaves: Iterable<string>,
  floor: (v: string) => boolean,
  input: ValueProvenanceInput,
  exclude: ReadonlySet<string>,
): ReadonlySet<string> {
  const out = new Set<string>()
  for (const raw of leaves) {
    const v = raw.trim(),
      lowered = v.toLowerCase()
    if (v && !exclude.has(lowered) && floor(v) && !input.proberObserved(lowered)) out.add(lowered)
  }
  return out
}

const authoredLowered = (a: SetupAuthorship): ReadonlySet<string> =>
  a.kind === 'observed' ? new Set([...a.leaves].map(v => v.trim().toLowerCase())) : new Set()

/** Lower-cased values the setup principal wrote that the prober never saw or sent (empty when unobserved). */
export function setupAuthoredValues(input: ValueProvenanceInput): ReadonlySet<string> {
  const a = input.authorship
  return a.kind === 'observed' ? admitted(a.leaves, isAuthoredLeaf, input, new Set()) : new Set()
}

/** Lower-cased setup-response leaves passing E1–E5 (see the module header). */
export function freshLeaves(input: ValueProvenanceInput): ReadonlySet<string> {
  const a = input.authorship
  const floor =
    a.kind === 'unobserved'
      ? (v: string) => isMintedIdentifier(v) || isDistinctiveProse(v)
      : isMintedIdentifier
  return admitted(input.setupResponseLeaves, floor, input, authoredLowered(a))
}
