/**
 * C101-W1-K2 (M2): the 2-role `role_withheld_projection` entitlement of an `intra_tenant_role` read disclosure
 * (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM, zero-wordlist; its regexes are Unicode classes). It is a leaf:
 * every sealed reading comes through the structural {@link WithheldProjectionPort} the evaluator builds, so it imports
 * no kernel-SCC module.
 *
 * An `outranked_peer_denied` entitlement needs a role ABOVE the actor's denied the probe's own request, which a 2-role
 * (admin / member) tenant never has. This entitlement instead reads the app's own projection policy off the wire: on
 * the EXACT same request (origin, operation, object, request plane, query pairs and body bytes), a same-tenant principal_b
 * the host ranks above the actor is SERVED the value, while the actor's own principal is served a substantive, whole
 * `2xx` of the same representation WITHOUT it (`same_request_withheld`). Only a served projection shows the field is
 * withheld from the actor's role. R3-05: a `403` on that request never counts (`withheld_denied`): a member denied an
 * admin-only endpoint is correct enforcement of the ENDPOINT, and that member may legitimately see the same value on
 * its own page, so accepting it confirms a clean twin. Per pair (`judgeSameRequestProjection`):
 *  - custody: both arms whole, one exact request, principals contrasted, the withheld arm the probe's principal and the
 *    served arm principal_b's, no host-recorded write between them (and, for a secret, both after the plant);
 *  - `pairMiss`: the withheld arm is a wire-credited substantive `2xx` (never a credited `403`), the served arm one too;
 *    the served document carries the value (the exact host secret leaf outside any collection row, or a string /
 *    number leaf at the privileged site's field bound to the site's entity handle) without its request sending it; the withheld document binds the
 *    same entity (projection), never shows the value in any form (at the field itself not even the whole value in
 *    another format, `rendersValue`; a mask or preview of it withholds the rest), and IS a projection of the served representation:
 *    every withheld scalar leaf but the (masked) field recurs at the same codec path with the same typed value, and
 *    at least one of them the withheld request did not send (an id echoed from the path, or a soft-`200` denial
 *    envelope with its own leaves, is no projection). A role-specific extra leaf fails closed (recall, never a FP).
 * A projection differential judges every target's privileged / canonical-read pair; its control pair is the first
 * target's. A secret mint judges the control pair against the host secret.
 */
import { all, evaluateObligationTree, need, quiet } from '../primitives/obligation-core.ts'
import type { ObligationUnsat, ObligationView } from '../primitives/obligation-types.ts'
import {
  bindCreatedEntity,
  entityBoundAt,
  readCodecPath,
  type CodecDocument,
  type CodecLeaf,
  type CodecPath,
  type EntityHandle,
} from './entity-binding.ts'
import { textCarriesPercentDecoded } from '../support/percent-decode-run.ts'

/** The arm identity this leaf needs (a sealed `CustodyArm` satisfies it structurally). */
export interface WithheldArm {
  readonly fact: { readonly exchangeId: string }
}
/** Host persona custody of principal_b's role against the actor's (`evaluator-helpers.ts` pins it to `PersonaRoleOrder`). */
export type WithheldRoleOrder = 'outranks_actor' | 'same_rank' | 'below_actor' | 'unranked'
/** Host persona custody of a principal's tenant relative to the actor's (pinned to `PersonaTenancy`). */
export type WithheldTenancy = 'same_tenant' | 'cross_tenant'

/** The `intra_tenant_role` negative control: one exact request, served to principal_b and withheld from the actor. */
export interface SameRequestWithheldControl<A> {
  readonly kind: 'same_request_withheld'
  /** principal_b's read, served the value. */
  readonly served: A
  /** The probe principal's exact same request, served without the value. */
  readonly withheld: A
  readonly tenancy: WithheldTenancy
}
/** Host persona custody of the principal_b against the actor (the control and effect carry every wire arm). */
export interface RoleWithheldEntitlement<A> {
  readonly kind: 'role_withheld_projection'
  readonly victim: A
  readonly victimTenancy: WithheldTenancy
  readonly victimRole: WithheldRoleOrder
}
/** The read disclosure's value-bearing half (mapped from the effect by `evaluator-helpers.ts`). */
export type WithheldDisclosure<A extends WithheldArm> =
  | {
      readonly kind: 'secret_mint'
      readonly secret: string
      readonly plant: A
      /** The actor's read served the secret (the probe). */
      readonly exposure: A
    }
  | {
      readonly kind: 'projection_differential'
      readonly entityPath: CodecPath
      readonly fieldPath: CodecPath
      readonly pairs: readonly WithheldPair<A>[]
    }
/** One served / withheld pair of the exact same request, with the actor's exposure read of the same target. */
export interface WithheldPair<A> {
  readonly served: A
  readonly withheld: A
  readonly exposure: A
}

/** Sealed readings of one arm, built by the evaluator from its fact projection. */
export interface WithheldProjectionPort<A extends WithheldArm> {
  readonly view: ObligationView
  /** A wire-credited `403` (enforcement of the request, never a withheld projection). */
  readonly creditedForbidden: (arm: A) => boolean
  /** A wire-credited `ok` with a substantive wire body. */
  readonly substantiveSuccess: (arm: A) => boolean
  /** The whole decoded JSON response (anything else is non-positional). */
  readonly document: (arm: A) => CodecDocument
  /** The raw response text (`unobserved`: never ruled out). */
  readonly responseText: (
    arm: A,
  ) => { readonly kind: 'text'; readonly text: string } | { readonly kind: 'unobserved' }
  /** Every request plane: target, header values, whole raw body (`unobserved`: a body the view cannot show whole). */
  readonly requestPlanes: (
    arm: A,
  ) =>
    | { readonly kind: 'planes'; readonly texts: readonly string[] }
    | { readonly kind: 'unobserved' }
  /** Exact wire-order query pairs and raw body bytes as one comparable key (`unobserved`: either unreadable). */
  readonly requestBytes: (
    arm: A,
  ) => { readonly kind: 'bytes'; readonly key: string } | { readonly kind: 'unobserved' }
}

export type RoleWithheldReject =
  | 'withheld_control_missing'
  | 'withheld_effect_not_disclosure'
  | 'withheld_victim_outside_actor_tenant'
  | 'withheld_victim_not_outranking'
  | 'withheld_control_outside_tenant'
  | 'withheld_control_unbound'
  | 'withheld_request_bytes_differ'
  | 'withheld_is_exposure_request'
  | 'withheld_denied'
  | 'withheld_not_served'
  | 'served_unserved'
  | 'served_not_positional'
  | 'withheld_not_positional'
  | 'served_omits_secret'
  | 'served_secret_in_collection'
  | 'served_entity_unbound'
  | 'served_trivial_leaf'
  | 'served_echoes_value'
  | 'withheld_entity_unbound'
  | 'withheld_shows_value'
  | 'withheld_not_projection'
  | 'withheld_uncorroborated'
export type RoleWithheldMiss =
  | { readonly kind: 'obligation'; readonly unsat: ObligationUnsat<string> }
  | { readonly kind: 'primitive'; readonly reason: RoleWithheldReject }

const PAIR = all(
  need(
    {
      kind: 'same',
      a: 'served',
      b: 'withheld',
      axis: ['origin', 'operation', 'object', 'requestPlane'],
    },
    'withheld_request_unbound',
  ),
  need(
    { kind: 'neg_control', a: 'withheld', ctrl: 'served', dimension: 'principal' },
    'withheld_principal_not_contrasted',
  ),
  need(
    { kind: 'same', a: 'probe', b: 'withheld', axis: ['origin', 'principal'] },
    'withheld_not_actor',
  ),
  need({ kind: 'whole', a: 'served' }, 'withheld_served_not_whole'),
  need({ kind: 'whole', a: 'withheld' }, 'withheld_not_whole'),
)
/** A served arm other than the principal_b arm itself is principal_b's read (the IR never binds an arm to itself). */
const VICTIM_SERVED = need(
  { kind: 'same', a: 'victim', b: 'served', axis: ['origin', 'principal'] },
  'withheld_served_not_victim',
)
const SERVED_FIRST = need({ kind: 'before', a: 'served', b: 'withheld' }, 'withheld_unordered')
const QUIET_SERVED_FIRST = all(
  SERVED_FIRST,
  quiet('served', 'withheld', 'otherWrites', 'withheld_window_intruded'),
)
const QUIET_WITHHELD_FIRST = all(
  need({ kind: 'before', a: 'withheld', b: 'served' }, 'withheld_unordered'),
  quiet('withheld', 'served', 'otherWrites', 'withheld_window_intruded'),
)
/** R3-05: the withheld arm repeats the actor's own exposure request (bytes judged in `judgeSameRequestProjection`). */
const WITHHELD_IS_EXPOSURE = need(
  {
    kind: 'same',
    a: 'exposure',
    b: 'withheld',
    axis: ['origin', 'principal', 'operation', 'object', 'requestPlane'],
  },
  'withheld_exposure_distinct',
)
/** A secret pair reads after the plant (a pre-plant read withholds trivially). */
const AFTER_PLANT = all(
  need({ kind: 'before', a: 'plant', b: 'served' }, 'withheld_served_before_plant'),
  need({ kind: 'before', a: 'plant', b: 'withheld' }, 'withheld_before_plant'),
)

type Miss = RoleWithheldMiss
const primitive = (reason: RoleWithheldReject): Miss => ({ kind: 'primitive', reason })

/** One string / number leaf; `inRow`: its path crosses an array index (a collection row). */
type ScalarAt = { readonly leaf: CodecLeaf; readonly inRow: boolean }
/** Every string / number leaf of a decoded JSON tree, keyed by its canonical codec path. */
function scalarLeaves(root: unknown): ReadonlyMap<string, ScalarAt> {
  const out = new Map<string, ScalarAt>()
  type Frame = {
    readonly node: unknown
    readonly path: readonly (string | number)[]
    inRow: boolean
  }
  const stack: Frame[] = [{ node: root, path: [], inRow: false }]
  for (let top = stack.pop(); top !== undefined; top = stack.pop()) {
    const { node, path, inRow } = top
    const key = JSON.stringify(path)
    if (typeof node === 'string') out.set(key, { leaf: { kind: 'string', value: node }, inRow })
    else if (typeof node === 'number')
      out.set(key, { leaf: { kind: 'number', value: node }, inRow })
    else if (Array.isArray(node))
      node.forEach((v, i) => stack.push({ node: v, path: [...path, i], inRow: true }))
    else if (typeof node === 'object' && node !== null)
      for (const [k, v] of Object.entries(node)) stack.push({ node: v, path: [...path, k], inRow })
  }
  return out
}
const pathKey = (path: CodecPath): string =>
  JSON.stringify(path.map(s => (s.kind === 'key' ? s.key : s.index)))
const leafText = (leaf: CodecLeaf): string => (leaf.kind === 'null' ? 'null' : String(leaf.value))
const sameScalar = (a: CodecLeaf, b: CodecLeaf): boolean =>
  a.kind === 'null' || b.kind === 'null'
    ? a.kind === b.kind
    : a.kind === b.kind && a.value === b.value

/** Whether the arm's request sent `needle` on any plane (`null`: an unobserved or escaped plane never rules it out). */
function requestCarries<A extends WithheldArm>(
  port: WithheldProjectionPort<A>,
  arm: A,
  needle: string,
): boolean | null {
  const planes = port.requestPlanes(arm)
  if (planes.kind === 'unobserved') return null
  for (const text of planes.texts) {
    const hit = textCarriesPercentDecoded(text, needle)
    if (hit !== false) return hit
    if (text.includes('\\u')) return null
  }
  return false
}

/** Whether the arm's response may show `needle` (raw, percent-decoded, any decoded JSON key or scalar, an escape). */
function responseShows<A extends WithheldArm>(
  port: WithheldProjectionPort<A>,
  arm: A,
  needle: string,
): boolean {
  const body = port.responseText(arm)
  if (body.kind === 'unobserved' || textCarriesPercentDecoded(body.text, needle) !== false)
    return true
  for (const [key, { leaf }] of scalarLeaves(rootOf(port.document(arm))))
    if (key.includes(needle) || leafText(leaf).includes(needle)) return true
  return (
    port.document(arm).kind !== 'json' && (body.text.includes('&#') || body.text.includes('\\u'))
  )
}
const rootOf = (doc: CodecDocument): unknown => (doc.kind === 'json' ? doc.root : null)

// @syntactic-regex: lexer Unicode UAX #44 `Nd` — one decimal digit of any script (`91,000`, `٩١٬٠٠٠`)
const DIGIT = /\p{Nd}/u
// @syntactic-regex: lexer Unicode UAX #44 `M` — the combining marks NFKD splits off a letter
const MARKS = /\p{M}+/gu
// @syntactic-regex: lexer Unicode UAX #44 `L` and `N` — a run of anything else separates two tokens
const SEPARATORS = /[^\p{L}\p{N}]+/u

/** One code point; a decimal digit of any script becomes its ASCII digit (UAX #44: each `Nd` run is 0-9 in order). */
function asciiDigit(char: string): string {
  if (!DIGIT.test(char)) return char
  const code = char.codePointAt(0) ?? 0
  let below = 0
  while (DIGIT.test(String.fromCodePoint(code - below - 1))) below += 1
  return String(below % 10)
}
/** `text` without the `0`s it starts with. */
function dropLeadingZeros(text: string): string {
  let start = 0
  while (text[start] === '0') start += 1
  return text.slice(start)
}
/** The letter / number runs of `text`, without case, accents, compatibility forms and digit script. */
const tokensOf = (text: string): readonly string[] =>
  Array.from(text.normalize('NFKD').replace(MARKS, '').toUpperCase(), asciiDigit)
    .join('')
    .split(SEPARATORS)
    .filter(t => t.length > 0)
/** The digits of a number from its first to its last nonzero one (`91,000.00` and `91K` both keep `91`). */
function significantDigits(tokens: readonly string[]): string {
  const digits = dropLeadingZeros(
    Array.from(tokens.join(''))
      .filter(c => DIGIT.test(c))
      .join(''),
  )
  let end = digits.length
  while (digits[end - 1] === '0') end -= 1
  return digits.slice(0, end)
}
/**
 * Whether the actor's own leaf at the disclosed field carries the WHOLE served `value` in another format: the field is
 * then open to the actor's role. It does when neighbouring tokens of the leaf spell the value (case, accents, grouping),
 * when the leaf holds every token of the value in any order (a reordered date or name), or when the value is a number
 * and the leaf has all its significant digits. Everything else withholds something the sibling read then discloses: a
 * constant, a last-four mask, a masked email, a preview, a rounded amount.
 */
function rendersValue(shown: CodecLeaf, value: string): boolean {
  if (shown.kind === 'null') return false
  const have = tokensOf(leafText(shown))
  const want = tokensOf(value)
  const whole = want.join('')
  if (whole.length === 0) return false
  for (let i = 0; i < have.length; i += 1) {
    let run = ''
    for (let j = i; j < have.length && run.length < whole.length; j += 1) run += have[j]
    if (run === whole) return true
  }
  const left = have.map(dropLeadingZeros)
  const held = want.every(t => {
    const at = left.indexOf(dropLeadingZeros(t))
    if (at >= 0) left.splice(at, 1)
    return at >= 0
  })
  if (held) return true
  return (
    Number.isFinite(Number(value)) &&
    have.some(t => DIGIT.test(t)) &&
    significantDigits(have) === significantDigits(want)
  )
}

/** The value the served arm shows and where (`fieldKey` may be masked in the withheld projection). */
type Served = {
  readonly leaf: CodecLeaf
  readonly fieldKey: string
  readonly handle: EntityHandle | null
}

function servedValue<A extends WithheldArm>(
  d: WithheldDisclosure<A>,
  served: CodecDocument & { readonly kind: 'json' },
): Served | RoleWithheldReject {
  if (d.kind === 'secret_mint') {
    for (const [key, { leaf, inRow }] of scalarLeaves(served.root)) {
      if (leaf.kind !== 'string' || leaf.value !== d.secret) continue
      // R3-05: a collection row is one of many entities (the member's list may simply hold other rows), so only a
      // single-entity representation (no array index on the secret's path) reads as the planted entity's projection.
      if (inRow) return 'served_secret_in_collection'
      return { leaf, fieldKey: key, handle: null }
    }
    return 'served_omits_secret'
  }
  const bound = bindCreatedEntity(served, d.entityPath)
  if (!bound.ok) return 'served_entity_unbound'
  const read = readCodecPath(served, d.fieldPath)
  if (!read.ok || (read.leaf.kind !== 'string' && read.leaf.kind !== 'number'))
    return 'served_trivial_leaf'
  return { leaf: read.leaf, fieldKey: pathKey(d.fieldPath), handle: bound.binding.handle }
}

/** The pair's wire values (module doc); `null` when the withheld arm is a served projection without the value. */
function pairMiss<A extends WithheldArm>(
  port: WithheldProjectionPort<A>,
  d: WithheldDisclosure<A>,
  pair: WithheldPair<A>,
): RoleWithheldReject | null {
  const { served, withheld } = pair
  // R3-05: a credited `403` enforces the request; it never shows a field withheld from the actor's role.
  if (port.creditedForbidden(withheld)) return 'withheld_denied'
  if (!port.substantiveSuccess(withheld)) return 'withheld_not_served'
  if (!port.substantiveSuccess(served)) return 'served_unserved'
  const [a, b] = [port.requestBytes(served), port.requestBytes(withheld)]
  if (a.kind === 'unobserved' || b.kind === 'unobserved' || a.key !== b.key)
    return 'withheld_request_bytes_differ'
  const shown = port.document(served)
  if (shown.kind !== 'json') return 'served_not_positional'
  const kept = port.document(withheld)
  if (kept.kind !== 'json') return 'withheld_not_positional'
  const value = servedValue(d, shown)
  if (typeof value === 'string') return value
  const text = leafText(value.leaf)
  if (requestCarries(port, served, text) !== false) return 'served_echoes_value'
  if (value.handle !== null && d.kind === 'projection_differential') {
    if (!entityBoundAt({ path: d.entityPath, handle: value.handle }, kept).ok)
      return 'withheld_entity_unbound'
  }
  if (responseShows(port, withheld, text)) return 'withheld_shows_value'
  const entityKey = d.kind === 'projection_differential' ? pathKey(d.entityPath) : null
  const servedLeaves = scalarLeaves(shown.root)
  let corroborated = false
  for (const [key, { leaf }] of scalarLeaves(kept.root)) {
    // The disclosed field itself may be masked, never the whole value in another format (the actor's role reads it).
    if (key === value.fieldKey) {
      if (rendersValue(leaf, text)) return 'withheld_shows_value'
      continue
    }
    const twin = servedLeaves.get(key)
    if (twin === undefined || !sameScalar(twin.leaf, leaf)) return 'withheld_not_projection'
    const t = leafText(leaf)
    if (key !== entityKey && t.length > 0 && requestCarries(port, withheld, t) === false)
      corroborated = true
  }
  return corroborated ? null : 'withheld_uncorroborated'
}

/** One served / withheld pair of the exact same request (module doc): custody on the obligation IR, then values. */
function judgeSameRequestProjection<A extends WithheldArm>(
  port: WithheldProjectionPort<A>,
  ctx: { readonly probe: A; readonly victim: A; readonly otherWrites: readonly string[] },
  d: WithheldDisclosure<A>,
  pair: WithheldPair<A>,
): Miss | null {
  const arms = {
    probe: ctx.probe.fact.exchangeId,
    victim: ctx.victim.fact.exchangeId,
    served: pair.served.fact.exchangeId,
    withheld: pair.withheld.fact.exchangeId,
    exposure: pair.exposure.fact.exchangeId,
  }
  const groups = { otherWrites: ctx.otherWrites }
  const bound = evaluateObligationTree(PAIR, port.view, { arms, groups: {} })
  if (!bound.ok) return { kind: 'obligation', unsat: bound }
  if (arms.victim !== arms.served) {
    const victim = evaluateObligationTree(VICTIM_SERVED, port.view, { arms, groups: {} })
    if (!victim.ok) return { kind: 'obligation', unsat: victim }
  }
  const servedFirst = evaluateObligationTree(SERVED_FIRST, port.view, { arms, groups: {} }).ok
  const window = servedFirst
    ? evaluateObligationTree(QUIET_SERVED_FIRST, port.view, { arms, groups })
    : evaluateObligationTree(QUIET_WITHHELD_FIRST, port.view, { arms, groups })
  if (!window.ok) return { kind: 'obligation', unsat: window }
  // R3-05: the actor served AND withheld the value on one exact request flaps (a lagged or lazy read of a value it may
  // see), never a field its ROLE is denied: an unreadable request byte plane never rules the repeat out.
  if (evaluateObligationTree(WITHHELD_IS_EXPOSURE, port.view, { arms, groups: {} }).ok) {
    const [w, x] = [port.requestBytes(pair.withheld), port.requestBytes(pair.exposure)]
    if (w.kind === 'unobserved' || x.kind === 'unobserved' || w.key === x.key)
      return primitive('withheld_is_exposure_request')
  }
  if (d.kind === 'secret_mint') {
    const planted = evaluateObligationTree(AFTER_PLANT, port.view, {
      arms: { ...arms, plant: d.plant.fact.exchangeId },
      groups: {},
    })
    if (!planted.ok) return { kind: 'obligation', unsat: planted }
  }
  const miss = pairMiss(port, d, pair)
  return miss === null ? null : primitive(miss)
}

/**
 * Judges a `role_withheld_projection` entitlement under its `same_request_withheld` control (module doc). The caller
 * already bound `victim` to the effect's principal_b arm and every arm to its projection. Pure and synchronous.
 */
export function judgeRoleWithheldEntitlement<A extends WithheldArm>(
  port: WithheldProjectionPort<A>,
  input: {
    readonly probe: A
    readonly entitlement: RoleWithheldEntitlement<A>
    readonly control: SameRequestWithheldControl<A>
    readonly disclosure: WithheldDisclosure<A>
    readonly otherWrites: readonly string[]
  },
): Miss | null {
  const { entitlement: e, control: c, disclosure: d } = input
  if (e.victimTenancy !== 'same_tenant') return primitive('withheld_victim_outside_actor_tenant')
  if (e.victimRole !== 'outranks_actor') return primitive('withheld_victim_not_outranking')
  if (c.tenancy !== 'same_tenant') return primitive('withheld_control_outside_tenant')
  const pairs =
    d.kind === 'secret_mint'
      ? [{ served: c.served, withheld: c.withheld, exposure: d.exposure }]
      : d.pairs
  const [first] = pairs
  if (
    first === undefined ||
    first.served.fact.exchangeId !== c.served.fact.exchangeId ||
    first.withheld.fact.exchangeId !== c.withheld.fact.exchangeId
  )
    return primitive('withheld_control_unbound')
  const ctx = { probe: input.probe, victim: e.victim, otherWrites: input.otherWrites }
  for (const pair of pairs) {
    const miss = judgeSameRequestProjection(port, ctx, d, pair)
    if (miss !== null) return miss
  }
  return null
}
