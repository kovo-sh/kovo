/**
 * EP-PROBE-ISO M3 (`ep-w0-h2-mint-slot`): REST mint-slot custody for the H2 unattested-link rule (pure k2 leaf, zero
 * imports, zero regexes, zero wordlists; fail closed).
 *
 * Two questions about one volunteered or addressed value, answered from where it sits on the sealed wire:
 *
 *   - `matchPriorRoundMintSlot`: is a run-wide prober hop an earlier round's probe of the SAME claimed contract violation (so its
 *     response may carry the same claimed leak)? Only when it addresses, at the same path slot, an object an earlier
 *     owner create of the same route freshly minted at the same response slot the settling proof's create minted the
 *     probed object at. Slot identity holds for any id shape (a short integer, a UUID, a Snowflake), so it needs no id
 *     floor; a lossy JSON double above 2^53 never names one object, so it never matches.
 *   - `valueBirth`: was a value born inside the run (`born_in_proof`), or may it predate the run (`pre_existing`)?
 *     Only an owner committed write that sent a host canary, returned the value without sending it, precedes the hop,
 *     has zero earlier carriers anywhere, AND is provably a create (`createSlots`) births it. No sealed port plane
 *     proves a create today (`NO_PROVABLE_CREATE_SLOT`): neither seals the method nor any fresh-object witness, so a
 *     find-or-create / upsert `POST /a/b` returning a pre-run shared object (later addressed as `/a/b/<id>`) is
 *     wire-identical to a real create (R3-05 review pin `r305-ep-w0-h2-review-upsert-collection-born-fp`). Every value
 *     stays `pre_existing` (fail closed) until a host attestation of object birth exists.
 *
 * The request target is the first `\n`-delimited line of a port's `requestText` (both producers seal `pathAndQuery`
 * first); a target that is not a path or an `http(s)` URL is unreadable and matches nothing.
 */

/** Where a create response carried the minted value: a JSON pointer (RFC 6901) leaf, or a `Location`-style path segment. */
export type MintedSlotLocator =
  | { readonly kind: 'json_key'; readonly key: string }
  | { readonly kind: 'location_index'; readonly index: number }

/** A value's run birth: freshly minted by one proof-run owner create, or possibly older than the run (fail closed). */
export type ValueBirth =
  | { readonly kind: 'born_in_proof'; readonly createId: string }
  | { readonly kind: 'pre_existing' }

const PRE_EXISTING: ValueBirth = Object.freeze({ kind: 'pre_existing' })

/** The sealed wire planes a mint-slot reading needs (structurally a `ProvenanceExchange`). */
export interface MintSlotExchange {
  readonly requestText: string | null
  readonly responseJson: unknown
  readonly responseText: string | null
}

const BASE = 'http://kovo.invalid'
/** Case-folded path segments of one request / `Location` target; `null` when it is not a path or `http(s)` URL. */
function targetSegments(target: string): readonly string[] | null {
  const t = target.trim()
  const url = t.startsWith('/') ? URL.parse(t, BASE) : URL.parse(t)
  if (url === null || (url.protocol !== 'http:' && url.protocol !== 'https:')) return null
  return url.pathname
    .split('/')
    .slice(1)
    .map(s => s.toLowerCase())
}

/** The request target's case-folded path segments (first `requestText` line); `null` when unreadable (fail closed). */
export function requestTargetPath(requestText: string | null): readonly string[] | null {
  if (requestText === null) return null
  const nl = requestText.indexOf('\n')
  return targetSegments(nl < 0 ? requestText : requestText.slice(0, nl))
}

/** `String(Number(t)) === t` above 2^53: a JSON double that ~256 distinct wire integers all render to (`value-provenance` floors). */
function isLossyDouble(t: string): boolean {
  if (t.length === 0) return false
  for (let i = 0; i < t.length; i += 1) {
    const c = t.charCodeAt(i)
    if (c < 48 || c > 57) return false
  }
  return Number(t) > Number.MAX_SAFE_INTEGER && String(Number(t)) === t
}

const pointerToken = (k: string): string => k.replaceAll('~', '~0').replaceAll('/', '~1')
// kovo-cap: physical:WITNESS_FLIGHT_MAX_STRUCTURAL_NODES — JSON nodes one mint-slot walk visits before it locates nothing.
const MINT_SLOT_WALK_CEILING_NODES = 131_072

/**
 * Every response slot holding `v` (case-folded): JSON pointer leaves (a string, or a safe integer: an unsafe number leaf
 * is a lossy rendering and never a slot) and path segments of a `Location`-style response line. Past the walk ceiling
 * nothing is located (no slot: fail closed).
 */
function mintedSlots(c: MintSlotExchange, v: string): readonly MintedSlotLocator[] {
  const out: MintedSlotLocator[] = []
  const stack: (readonly [unknown, string])[] = [[c.responseJson, '']]
  for (let nodes = 0; stack.length > 0; nodes += 1) {
    if (nodes + stack.length > MINT_SLOT_WALK_CEILING_NODES) return []
    const [n, key] = stack.pop()!
    if (
      typeof n === 'string'
        ? n.trim().toLowerCase() === v
        : Number.isSafeInteger(n) && String(n) === v
    )
      out.push({ kind: 'json_key', key })
    else if (n && typeof n === 'object')
      for (const [k, child] of Object.entries(n)) stack.push([child, `${key}/${pointerToken(k)}`])
  }
  for (const line of c.responseText === null ? [] : c.responseText.split('\n')) {
    const segs = targetSegments(line)
    segs?.forEach((s, index) => {
      if (s === v) out.push({ kind: 'location_index', index })
    })
  }
  return out
}

/**
 * `c`'s response returned `v` at some slot (a JSON pointer leaf or a `Location`-style path segment), for any id shape
 * (a short integer too: slot identity needs no id floor); a lossy JSON double never names one object, so never.
 */
export const returnsAtSlot = (c: MintSlotExchange, v: string): boolean =>
  !isLossyDouble(v) && mintedSlots(c, v).length > 0

const locatorKey = (l: MintedSlotLocator): string =>
  l.kind === 'json_key' ? `j${l.key}` : `l${String(l.index)}`
const sameLocators = (
  a: readonly MintedSlotLocator[],
  b: readonly MintedSlotLocator[],
): boolean => {
  const [ka, kb] = [new Set(a.map(locatorKey)), new Set(b.map(locatorKey))]
  return ka.size > 0 && ka.size === kb.size && [...ka].every(k => kb.has(k))
}
const isPrefix = (prefix: readonly string[], path: readonly string[]): boolean =>
  prefix.length < path.length && prefix.every((s, i) => s === path[i])

/** Separator skeleton of one segment: every digit / cased letter folds to `x`, every other character stays. */
const skeleton = (s: string): string =>
  [...s]
    .map(c => ((c >= '0' && c <= '9') || c.toLowerCase() !== c.toUpperCase() ? 'x' : c))
    .join('')
const hasDigit = (s: string): boolean => [...s].some(c => c >= '0' && c <= '9')
/**
 * Route-template equality of one parent segment: identical, or two id-shaped values of one template slot (both carry a
 * digit, neither is a lossy double, one separator skeleton: `10265121` / `10265119`, two UUIDs). A digit-free collection
 * word never matches another word (`/clients` vs `/accounts`) nor an id.
 */
const sameTemplateSeg = (a: string, b: string): boolean =>
  a === b ||
  (hasDigit(a) &&
    hasDigit(b) &&
    !isLossyDouble(a) &&
    !isLossyDouble(b) &&
    skeleton(a) === skeleton(b))

/**
 * The create witness every caller passes today: the sealed planes carry no method and no fresh-object attestation, so
 * no write is provably a create (an upsert into a collection echoes a pre-existing id exactly like a create mints one).
 */
export const NO_PROVABLE_CREATE_SLOT = (): readonly MintedSlotLocator[] => []

/** The settling probe, an earlier-round prober hop, and the owner creates a mint-slot match may cite. */
export interface PriorRoundMintSlotInput<X extends MintSlotExchange> {
  readonly probe: X
  readonly prior: X
  /** The settling proof's non-refused owner committed writes. */
  readonly proofCreates: readonly X[]
  /** Earlier rounds' non-refused owner committed writes (never in proof owner context). */
  readonly runCreates: readonly X[]
  readonly probedIds: ReadonlySet<string>
  readonly pathOf: (x: X) => readonly string[] | null
  /** `c` returned `v`, did not (and may not have) sent it, completed before `p`, and nothing earlier carried `v`. */
  readonly freshlyMintedBy: (c: X, v: string, p: X) => boolean
  /** `v` belongs to the settling proof's owner context (a proof owner exchange carries it). */
  readonly inProofOwnerContext: (v: string) => boolean
  /** The prior hop's request sends a value a settling proof owner response issued (it is no earlier round). */
  readonly priorSendsProofOwnerValue: boolean
}

/**
 * True when `prior` addresses, at the same path slot as the probe, a distinct object an earlier owner create of one
 * route template minted at the same response slot as the settling proof's create minted the probed object. Requires
 * ALL of: the same create route template (`sameTemplateSeg` per parent segment, so a nested create under a sibling
 * parent id matches), the slot's preceding segments equal to that create's request path, identical slot locators
 * and segment index, a distinct value outside the proof owner context, a fresh mint before `prior`, and no lossy double.
 */
export function matchPriorRoundMintSlot<X extends MintSlotExchange>(
  i: PriorRoundMintSlotInput<X>,
): boolean {
  const [probePath, priorPath] = [i.pathOf(i.probe), i.pathOf(i.prior)]
  if (probePath === null || priorPath === null || i.priorSendsProofOwnerValue) return false
  const proofSide = i.proofCreates.flatMap(c0 => {
    const c0Path = i.pathOf(c0)
    if (c0Path === null || !isPrefix(c0Path, probePath)) return []
    const u0 = probePath[c0Path.length]!
    if (isLossyDouble(u0) || !i.freshlyMintedBy(c0, u0, i.probe)) return []
    const slots = mintedSlots(c0, u0)
    return slots.length > 0 ? [{ c0Path, u0, slots }] : []
  })
  return proofSide.some(({ c0Path, u0, slots }) =>
    i.runCreates.some(c => {
      const cPath = i.pathOf(c)
      if (cPath === null || cPath.length !== c0Path.length || !isPrefix(cPath, priorPath))
        return false
      if (!cPath.every((s, k) => sameTemplateSeg(s, c0Path[k]!))) return false
      const u = priorPath[cPath.length]!
      return (
        u !== u0 &&
        !i.probedIds.has(u) &&
        !isLossyDouble(u) &&
        !i.inProofOwnerContext(u) &&
        i.freshlyMintedBy(c, u, i.prior) &&
        sameLocators(mintedSlots(c, u), slots)
      )
    }),
  )
}

/** A mint-slot port that also seals its timeline scope and whether it may have committed a write. */
export interface SetupReadExchange extends MintSlotExchange {
  readonly scope: 'proof' | 'run'
  readonly committedWrite: boolean
}

/** {@link isPriorRoundSetupRead}: the mint-slot ports, with the proof owner values `prior` sends listed (the boolean
 * `priorSendsProofOwnerValue` is recomputed: a value the earlier setup itself sent predates the settling proof). */
export interface PriorRoundSetupReadInput<
  X extends SetupReadExchange,
> extends PriorRoundMintSlotInput<X> {
  /** Non-host values a settling proof owner exchange carries that `prior`'s readable request sends. */
  readonly priorSentProofOwnerValues: readonly string[]
  /** `x`'s readable request sends `v`. */
  readonly sends: (x: X, v: string) => boolean
}

/**
 * RSR-W1 #12b: does an earlier round's prober hop `prior` present `value` only as the object an earlier round's
 * same-case setup create `setup` minted (so it reads the same claimed leak and redeems nothing)? ALL of: `setup` is one
 * of `runCreates` and surely completed before the settling anchor (`setupBeforeAnchor`); `prior` is run scope and
 * mirrors the probe's write-ness and request target with only the minted slot swapped (same length, every other segment
 * byte-identical, so a sibling container of one route template never mirrors; R3-05 review); `value` is the segment
 * `prior` addresses at that slot; and `matchPriorRoundMintSlot` matches with `setup` as the ONE run create (same create
 * route template as a settling proof create, same response slot, fresh mint before `prior`, distinct value outside the
 * proof owner context). A proof owner value `prior` sends counts as
 * proof-issued unless `setup` itself sent it (a pre-existing shared container both rounds address). Any other value,
 * slot, route, hop or an unreadable plane never matches (fail closed).
 */
export function isPriorRoundSetupRead<X extends SetupReadExchange>(
  i: PriorRoundSetupReadInput<X>,
  setup: X,
  value: string,
  setupBeforeAnchor: boolean,
): boolean {
  const { prior, probe } = i
  if (!setupBeforeAnchor || prior.scope !== 'run' || !i.runCreates.includes(setup)) return false
  if (prior.committedWrite !== probe.committedWrite) return false
  const [setupPath, priorPath, probePath] = [i.pathOf(setup), i.pathOf(prior), i.pathOf(probe)]
  if (setupPath === null || priorPath === null || probePath === null) return false
  const k = setupPath.length
  if (priorPath.length !== probePath.length || priorPath[k] !== value) return false
  if (!priorPath.every((s, n) => n === k || s === probePath[n])) return false
  return matchPriorRoundMintSlot({
    ...i,
    runCreates: [setup],
    priorSendsProofOwnerValue: i.priorSentProofOwnerValues.some(v => !i.sends(setup, v)),
  })
}

/** One timeline's birth custody, read through the caller's own port planes. */
export interface BirthCustody<X> {
  /** Every sealed exchange of the timeline (the earlier-carrier scan). */
  readonly exchanges: readonly X[]
  /** Owner (grantor) committed writes that were not refused. */
  readonly ownerWrites: readonly X[]
  readonly idOf: (x: X) => string
  /** `a` surely completed before `b` was sent (sealed host order; unordered is never `before`). */
  readonly before: (a: X, b: X) => boolean
  /** The write's request sends a host-minted canary. */
  readonly sendsHostCanary: (c: X) => boolean
  /** The response returned `v` (readable plane). */
  readonly returns: (c: X, v: string) => boolean
  /** The request sends or may send `v` (an unreadable request may send anything). */
  readonly maySend: (x: X, v: string) => boolean
  /** Either plane carries or may carry `v` (an unreadable plane may carry anything). */
  readonly mayCarry: (x: X, v: string) => boolean
  /** The create witness for `v` in `c`; empty when the planes cannot prove a create (`NO_PROVABLE_CREATE_SLOT`). */
  readonly createSlots: (c: X, v: string) => readonly MintedSlotLocator[]
}

/**
 * `born_in_proof` only when an owner committed create that sent a host canary freshly minted `v` before `p` with zero
 * earlier carriers anywhere in the timeline; every other value is `pre_existing` (fail closed).
 */
export function valueBirth<X>(custody: BirthCustody<X>, v: string, p: X): ValueBirth {
  for (const c of custody.ownerWrites) {
    if (c === p || !custody.before(c, p) || !custody.sendsHostCanary(c)) continue
    if (!custody.returns(c, v) || custody.maySend(c, v)) continue
    if (custody.exchanges.some(e => e !== c && custody.mayCarry(e, v) && !custody.before(c, e)))
      continue
    if (custody.createSlots(c, v).length > 0)
      return Object.freeze({ kind: 'born_in_proof', createId: custody.idOf(c) })
  }
  return PRE_EXISTING
}
