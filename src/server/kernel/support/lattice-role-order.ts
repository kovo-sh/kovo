/**
 * Gen10-W2 (R3-05): behavioral role order of one principal against the holders of another role, read ONLY off the
 * observed capability lattice (`capability-lattice.ts`: served-vs-denied cells over ONF-identical operations inside one
 * tenant). No role label is ever read here, so a role order is never invented from a name.
 *
 *   - `refuted`: positive wire evidence the actor is NOT below the role: some holder sits below the actor
 *     (`reverse_dominance`), or the actor was served an operation some holder was denied (`counter_cell`; with a
 *     dominance edge elsewhere this is the incomparable / symmetric case). Refutation always wins over dominance.
 *   - `dominated`: the actor is strictly dominated by >= 1 holder and nothing refutes it.
 *   - `silent`: no holder, or no dominance cell either way: the lattice cannot order the pair.
 *   - `unobserved`: the tenant lattice overflowed a physical ceiling (its empty edge set would silence the veto).
 *
 * Callers fail closed on `refuted` and `unobserved`; only `dominated` is a behavioral `below` witness.
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import type { FactCustodyView } from '../evidence-view/custody-view.ts'
import { leafVisitor, walkJsonBounded } from './bounded-json-walk.ts'
import { basePath, queryValues } from './resource-identity.ts'
import { bodyNamesId, type BodyNaming } from './response-body-names.ts'
import {
  assessCapabilityCounter,
  assessCapabilityDominance,
  buildCapabilityLattice,
  classifyCapabilityOutcome,
  exactKey,
  unobservedCapabilityLattice,
  type CapabilityLattice,
  type CapabilityLatticeOverflow,
  type SealedCapabilityFact,
} from './capability-lattice.ts'

export type LatticeRoleOrder =
  | { readonly kind: 'dominated'; readonly superior: string }
  | {
      readonly kind: 'refuted'
      readonly reason: 'reverse_dominance' | 'counter_cell'
      readonly holder: string
    }
  | { readonly kind: 'silent' }
  | { readonly kind: 'unobserved'; readonly reason: CapabilityLatticeOverflow }

const SILENT: LatticeRoleOrder = Object.freeze({ kind: 'silent' })

/** The behavioral order of principal `actor` against the role whose principals are `holders` inside `tenant`. */
export function latticeRoleOrder(
  lattice: CapabilityLattice,
  tenant: string,
  actor: string,
  holders: readonly string[],
): LatticeRoleOrder {
  const others = [...new Set(holders)].filter(h => h !== actor)
  if (!actor || others.length === 0) return SILENT
  const gap = unobservedCapabilityLattice(lattice, tenant)
  if (gap !== null) return Object.freeze({ kind: 'unobserved', reason: gap })
  for (const holder of others) {
    if (assessCapabilityDominance(lattice, tenant, holder, actor))
      return Object.freeze({ kind: 'refuted', reason: 'reverse_dominance', holder })
    if (assessCapabilityCounter(lattice, tenant, actor, holder))
      return Object.freeze({ kind: 'refuted', reason: 'counter_cell', holder })
  }
  const superior = others.find(h => assessCapabilityDominance(lattice, tenant, actor, h))
  return superior === undefined ? SILENT : Object.freeze({ kind: 'dominated', superior })
}

/** `s` percent-decoded, or `null` for an undecodable escape (its raw spelling is then its only reading). */
function percentDecoded(s: string): string | null {
  try {
    return decodeURIComponent(s)
  } catch {
    return null
  }
}

/**
 * The values `pathAndQuery` addresses: every path segment and query value, raw and percent-decoded. A query the lossless
 * decoder refuses (`queryValues` null: repeated `?`, `;`, a bad escape) reads as every raw `&` / `;` / `=` piece on a
 * `cell` (over-inclusion only drops more cells) and contributes nothing on the `probe` (under-inclusion only leaves more
 * cell values foreign): both directions fail closed.
 */
function addressTokens(pathAndQuery: string, side: 'cell' | 'probe'): ReadonlySet<string> {
  const out = new Set<string>()
  const add = (v: string): void => {
    const t = v.trim()
    if (!t) return
    out.add(t)
    const decoded = percentDecoded(t)
    if (decoded !== null) out.add(decoded.trim())
  }
  for (const seg of basePath(pathAndQuery).split('/')) add(seg)
  const query = queryValues(pathAndQuery)
  if (query !== null) for (const vs of query.values()) for (const v of vs) add(v)
  else if (side === 'cell') {
    const raw = (pathAndQuery.split('#')[0] ?? '').slice(basePath(pathAndQuery).length)
    for (const amp of raw.split('&'))
      for (const semi of amp.split(';'))
        for (const piece of semi.split('?')) for (const part of piece.split('=')) add(part)
  }
  out.delete('')
  return out
}

/** Whitespace between the runs of one JSON string. */
const RUN_SPLIT_RE = /\s+/ // @syntactic-regex: whitespace run delimiter

/**
 * c60-07392278a0: a JSON scalar or object key spells `id` when its trimmed text is `id`, or when `id` is an address
 * token ({@link addressTokens}, over-inclusive `cell` side) of one of its path-shaped runs (whitespace-free, holding
 * `/`): a HAL `href` `/api/users/u-1`, a `self` URL, raw and percent-decoded.
 */
function spellsId(text: string, id: string): boolean {
  const t = text.trim()
  if (t === id) return true
  for (const run of t.split(RUN_SPLIT_RE))
    if (run.includes('/') && addressTokens(run, 'cell').has(id)) return true
  return false
}

/**
 * c60-07392278a0: `bodyNamesId`'s decoded-JSON reader for a foreign address value: a scalar leaf or an object key (an
 * id-keyed map) spelling it; a walk past the registered ceiling is `unknown`.
 */
function jsonSpellsId(root: unknown, id: string): BodyNaming {
  let hit = false
  const walk = walkJsonBounded(
    root,
    leafVisitor(v => void (hit ||= typeof v !== 'boolean' && spellsId(String(v), id)), {
      onEntry: k => ((hit ||= spellsId(k, id)) ? 'halt' : 'descend'),
    }),
  )
  return hit ? 'names' : walk.kind === 'complete' ? 'absent' : 'unknown'
}

/**
 * WRU-K4c r2: whether served `f` answers about an object its request addresses that the probe never addresses: some
 * address value of `f` absent from `probeAddress` is named by its response body on any plane (c60-07392278a0: read
 * through `bodyNamesId` over custody view `cv`: a decoded JSON leaf, object key or path-shaped href token, or the
 * complete sealed raw text of an HTML / non-JSON body). Anything short of a proven `absent` (a cut, lossy or unsealed
 * body, a walk past the ceiling, no custody view) counts: fail closed. The inferior's denial on such a cell may be that
 * unrelated object's own ACL (a per-user inbox served to its holder alone), never a role boundary over the probe.
 */
function answersForeignObject(
  f: SealedCapabilityFact,
  probeAddress: ReadonlySet<string>,
  cv: FactCustodyView | null,
): boolean {
  const foreign = [...addressTokens(f.pathAndQuery, 'cell')].filter(v => !probeAddress.has(v))
  if (foreign.length === 0) return false
  return cv === null || foreign.some(v => bodyNamesId(cv, f, v, jsonSpellsId) !== 'absent')
}

/**
 * WRU-K4c r2: the capability lattice that may ORDER roles for the request at `probePathAndQuery` (positive polarity):
 * every exact-request cell some served principal answered about an object the probe never addresses is dropped
 * (`answersForeignObject`, read over the sealed custody view `cv` of `facts`), so an unrelated object's ACL never ranks
 * two roles; object-free cells and cells on the probe's own object stay. Callers credit a `below` only on an edge present
 * in BOTH this lattice and the full one (dropping cells may lift an operation-wide impurity); every veto keeps reading the
 * full lattice.
 */
export function roleOrderLattice(
  facts: readonly SealedCapabilityFact[],
  probePathAndQuery: string,
  cv: FactCustodyView | null,
): CapabilityLattice {
  const probeAddress = addressTokens(probePathAndQuery, 'probe')
  const scoped = new Set<string>()
  for (const f of facts) {
    const k = exactKey(f)
    if (
      k !== null &&
      classifyCapabilityOutcome(f) === 'success' &&
      answersForeignObject(f, probeAddress, cv)
    )
      scoped.add(k)
  }
  return buildCapabilityLattice(
    scoped.size === 0
      ? facts
      : facts.filter(f => {
          const k = exactKey(f)
          return k === null || !scoped.has(k)
        }),
  )
}
