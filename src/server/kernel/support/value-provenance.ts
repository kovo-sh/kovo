/**
 * C69-W1-K1-FLOORS-AND-VSI (G3 / M4): value provenance for principal_b-unique read evidence (pure k2 leaf).
 *
 * A served value proves the principal_b's resource only when the setup principal put it there or the server freshly minted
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
 * Imports only the `tenant-identity` leaf and the k0 wire fact shape (no kernel-SCC member, value or type).
 */
import type { UnobservedFact } from '../ir/types-wire.ts'
import { PUBLIC_TENANTS } from './tenant-identity.ts'

/*
 * The kernel's entity-id floors (CC-W1C: folded in from the deleted `entity-id-floors.ts` leaf, verbatim but for one
 * subtraction). The 22-word `GENERIC_BASELINE_RE` English wordlist is gone: every member but the host's public-tenant
 * labels already fails `BASELINE_ID_RE` (< 8 chars), the no-digit `>= 12`-char tail, or the snowflake floor (all-zero
 * ids end in `000`), so `PUBLIC_TENANTS` (`./tenant-identity.ts`, the one host public-tenant table) is the exact
 * remaining membership.
 */
const TENANCY_CANARY_PREFIX = 'kovo_tc_',
  LEGACY_CANARY_PREFIX = 'kovo_canary_'
const VALID_CANARY_RE = /^(?:kovo_tc_|kovo_canary_)[A-Za-z0-9_-]{22,128}$/
const BASELINE_ID_RE = /^[A-Za-z0-9_.:-]{8,128}$/
/** Wall-clock ISO-8601 calendar dates / timestamps (extended or basic) are never server-minted entity identifiers. */
const ISO_TIMESTAMP_RE =
  /^(?:\d{4}-\d{2}-\d{2}(?:[T_]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|-\d{2}:?\d{2})?)?|\d{8}T\d{6}(?:\.\d+)?Z?)$/i
const HEX_ONLY_RE = /^[0-9a-fA-F]+$/
const CANARY_PREFIXES: readonly string[] = Object.freeze([
  TENANCY_CANARY_PREFIX,
  LEGACY_CANARY_PREFIX,
])

export const hasPeriodicBody = (s: string): boolean =>
  [1, 2, 3, 4].some(p => [...s].every((c, i) => i < p || c === s[i % p]))

export function isHighEntropyTenancyCanary(token: unknown): token is string {
  if (typeof token !== 'string' || !VALID_CANARY_RE.test(token)) return false
  const pfx = CANARY_PREFIXES.find(p => token.startsWith(p))
  if (!pfx) return false
  const body = token.slice(pfx.length)
  if (body.length < (HEX_ONLY_RE.test(body) ? 32 : 22)) return false
  const counts = new Map<string, number>()
  for (const ch of body) counts.set(ch, (counts.get(ch) ?? 0) + 1)
  if (counts.size < 8) return false
  for (const c of counts.values()) if (c > Math.floor(body.length * 0.45)) return false
  return !hasPeriodicBody(body)
}
/**
 * C-SNOWFLAKE: an all-digit id is a baseline id only as a canonical (no leading zero) >= 15-digit integer — longer than
 * 10/13-digit epoch s/ms — with no ms-scaled `000` tail, >= 6 distinct digits, and no digit over 45% of the string.
 * Above 2^53 the id must not be a lossy double rendering (`String(Number(t)) === t`): a JSON number leaf collapses ~256
 * distinct wire ids onto that one string, so matching it would credit a foreign-but-adjacent id as principal_b's.
 */
const isSnowflakeDigitId = (t: string): boolean => {
  if (t.length < 15 || t.startsWith('0') || t.endsWith('000')) return false
  if (Number(t) > Number.MAX_SAFE_INTEGER && String(Number(t)) === t) return false
  const counts = new Map<string, number>()
  for (const ch of t) counts.set(ch, (counts.get(ch) ?? 0) + 1)
  return counts.size >= 6 && Math.max(...counts.values()) <= Math.floor(t.length * 0.45)
}
export function isValidBaselineObjectId(token: unknown): token is string {
  if (typeof token !== 'string' || token.trim() !== token || !BASELINE_ID_RE.test(token))
    return false
  if (
    PUBLIC_TENANTS.has(token.toLowerCase()) ||
    ISO_TIMESTAMP_RE.test(token) ||
    (/^\d+$/.test(token) && !isSnowflakeDigitId(token))
  )
    return false
  const u = new Set(token).size
  return u >= 4 && !hasPeriodicBody(token) && (/\d/.test(token) || (token.length >= 12 && u >= 6))
}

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
