/**
 * Arm-identity W1 R3 Part B (c60-8c7ee98750): the ONE body / argument relation of a denied control to its probe
 * (`evidence-binding.ts` `sameTargetExceptValue` `denied_control` / `csrf_valid_control`). A body field or a decoded
 * argument can select another object behind one route, so a denied control's refusal proves nothing about the probe's
 * own request unless the control re-sends it: every probe key, value and array element, and nothing added. Credential
 * custody never relaxes it (an anonymous or credential-free control swapping `{"org":"org-a"}` for `{"org":"org-b"}`
 * is refused for another object, not for its missing credential), and a body with no single field reading (mixed JSON
 * / urlencoded encodings, multipart, text, malformed or cut JSON) never binds unless byte-identical.
 *
 * Only two relations widen the equality, each named by the calling oracle: `factor_added` (a step-up wrong-factor
 * control and its anonymous replay: the probe's body plus exactly the host-attested factor field(s),
 * `stepUpFactorTwinOf`) and `one_leaf_caller_bound` (a twin differing in at most one leaf value whose differing value
 * the oracle binds itself: a rotated password, a swapped redemption secret). Pure and synchronous.
 */
import { hasMediaType } from '../../core/http/header-read.ts'
import { parseWireJsonText, type WireJson } from '../../core/json/wire-json.ts'
import { isObservedOperation, operationsAgree, requestOperation } from './observed-operation.ts'
import { isMaskedWireValue, type HeaderPlane } from './request-credentials.ts'
import {
  jsonLeafDiffs,
  jsonShapeCovers,
  pairKeysCover,
  pairValueDiffs,
  sortedPairs,
} from './request-plane-diffs.ts'

/** How a `denied_control`'s body and decoded arguments relate to the probe's (module doc). */
export type DeniedControlBody =
  /** Every probe body key, value and array element, nothing added (the default denied control). */
  | { readonly kind: 'equal' }
  /**
   * The probe's body plus only (any of) these host-attested factor fields (RFC 6901 pointers through object keys to a
   * scalar leaf), which the probe omits or fills with its own scalar factor value (an empty factor): a step-up
   * wrong-factor control, or its anonymous replay. Every other key, value and element binds by value.
   */
  | { readonly kind: 'factor_added'; readonly fields: readonly string[] }
  /** Same keys and shape; at most one leaf value differs, and the calling oracle binds that value itself. */
  | { readonly kind: 'one_leaf_caller_bound' }
  /**
   * Same keys, arity and containers; every leaf value is the calling oracle's to bind (a leaked-credential redemption's
   * own-client / wrong-secret twins differ in the client and secret leaves the oracle binds through its custody checks).
   */
  | { readonly kind: 'shape_caller_bound' }
  /**
   * The calling oracle credits nothing to this control's body (a login-stage step-up unauth control: every arm is
   * sessionless, so its refusal proves no missing credential; the attested wrong-factor twin, the enrollment witness
   * and the host-attested jar transition carry the proof). Its target, headers and identity still bind.
   */
  | { readonly kind: 'not_credited' }
  /**
   * Same keys and shape; a leaf may differ only where the probe's value is exactly the host-minted `canary` (a CSRF
   * unauth control writes its own value in the probe's canary slots; the oracle refuses a control carrying the canary).
   * `replayOf` is the raw request body of the accepted control this one may replay anonymously (`null` = none): a key
   * or form pair the probe omits binds only when that body carries it with the identical value (a body-carried
   * anti-forgery field the host's anonymous replay keeps), never any other addition.
   */
  | { readonly kind: 'canary_leaves'; readonly canary: string; readonly replayOf: string | null }

/** {@link DeniedControlBody}, or the accepted same-origin CSRF control (keys and arity bound, values free). */
export type DeniedBodyRelation = DeniedControlBody | { readonly kind: 'csrf_valid' }

/** A relation that reads the bodies (every one but `not_credited`). */
type ReadBodyRelation = Exclude<DeniedBodyRelation, { readonly kind: 'not_credited' }>

export const DENIED_BODY_EQUAL: DeniedControlBody = Object.freeze({ kind: 'equal' })

/** The request planes this relation reads (`null` = unobserved; a `null` body is the caller's operation verdict). */
interface BodyPlanes {
  readonly origin: string | null
  readonly method: string | null
  readonly pathAndQuery: string | null
  readonly headers: HeaderPlane | null
  readonly body: string | null
}

const declaresForm = (p: BodyPlanes): boolean =>
  p.headers !== null && hasMediaType(p.headers.requestHeaders, 'application/x-www-form-urlencoded')

const operationOf = (p: BodyPlanes) =>
  p.method === null || p.pathAndQuery === null || p.headers === null
    ? null
    : requestOperation({
        origin: p.origin ?? '',
        method: p.method,
        pathAndQuery: p.pathAndQuery,
        requestHeaders: p.headers.requestHeaders,
        requestBody: p.body ?? undefined,
      })

/** Differing leaves within `relation`'s budget (`equal`: none; `one_leaf_caller_bound`: at most one). */
const withinLeafBudget = (
  diffs: number | null,
  relation: Extract<ReadBodyRelation, { readonly kind: 'equal' | 'one_leaf_caller_bound' }>,
): boolean => diffs !== null && diffs <= (relation.kind === 'one_leaf_caller_bound' ? 1 : 0)

/**
 * `probe` and `control` share one JSON shape (keys, arity, container kinds) and every leaf is equal (exact numerals) or
 * one whose probe value is exactly `canary`; a masked leaf equals nothing.
 */
function differsOnlyAtCanary(
  probe: unknown,
  control: unknown,
  canary: string,
  exactP: ReadonlyMap<string, string>,
  exactC: ReadonlyMap<string, string>,
): boolean {
  const stack: [unknown, unknown, string][] = [[probe, control, '']]
  while (stack.length > 0) {
    const [p, c, at] = stack.pop()!
    const [pc, cc] = [typeof p === 'object' && p !== null, typeof c === 'object' && c !== null]
    if (!pc || !cc) {
      if (pc || cc) return false
      if ([p, c].some(v => typeof v === 'string' && isMaskedWireValue(v))) return false
      if ((p !== c || exactP.get(at) !== exactC.get(at)) && p !== canary) return false
      continue
    }
    if (Array.isArray(p) !== Array.isArray(c)) return false
    const [kp, kc] = [Object.keys(p as object).sort(), Object.keys(c as object).sort()]
    if (kp.length !== kc.length || kp.some((k, i) => k !== kc[i])) return false
    for (const k of kp)
      stack.push([
        (p as Record<string, unknown>)[k],
        (c as Record<string, unknown>)[k],
        `${at}/${escapePointerToken(k)}`,
      ])
  }
  return true
}

/**
 * c60-96d53360f6 G3 / c60-8c7ee98750: a denied control runs the probe's decoded operation over the probe's own body.
 * REST binds its body fields ({@link restBodyBinds}); a body- or carrier-addressed operation (GraphQL, tRPC, JSON-RPC)
 * binds its canonical arguments by value (`equal`: none differs; an added, dropped, renamed, swapped or masked argument
 * never binds), its raw JSON body minus the attested factor fields (`factor_added`), or its argument shape alone (the
 * accepted CSRF control writes its own value beside the probe's canary). An unobserved body or undecoded / other
 * operation on either side is the caller's own decoded-operation verdict (every caller binds `armOperation`).
 */
export function deniedBodyBinds(
  probe: BodyPlanes,
  control: BodyPlanes,
  relation: DeniedBodyRelation,
): boolean {
  if (probe.body === null || control.body === null || relation.kind === 'not_credited') return true
  const [a, b] = [operationOf(probe), operationOf(control)]
  if (a?.transport === 'rest' && b?.transport === 'rest')
    return restBodyBinds(probe, control, relation)
  if (!isObservedOperation(a) || !isObservedOperation(b) || !operationsAgree(a, b)) return true
  switch (relation.kind) {
    case 'csrf_valid':
    case 'shape_caller_bound':
      return jsonLeafDiffs(a.args, b.args) !== null
    case 'factor_added':
      return probe.body === control.body || restBodyBinds(probe, control, relation)
    case 'canary_leaves':
      return differsOnlyAtCanary(a.args, b.args, relation.canary, NO_NUMERALS, NO_NUMERALS)
    case 'equal':
    case 'one_leaf_caller_bound':
      return withinLeafBudget(jsonLeafDiffs(a.args, b.args), relation)
    default:
      return assertNeverRelation(relation)
  }
}

const NO_NUMERALS: ReadonlyMap<string, string> = new Map()

/**
 * systemic-26480daf7e / c60-8c7ee98750: a REST denied control's body under `relation`. Equal text binds; empty binds
 * only empty; two unique JSON bodies relate leaf by leaf ({@link jsonBodiesRelate}); two bodies both unparsed as JSON
 * relate as urlencoded pairs only when BOTH sealed `content-type`s declare it; a repeated JSON key, a masked body, or
 * any other reading (mixed encodings, multipart, text, malformed or budget-cut JSON) never binds.
 */
function restBodyBinds(
  probe: BodyPlanes,
  control: BodyPlanes,
  relation: ReadBodyRelation,
): boolean {
  const [a, b] = [probe.body!, control.body!]
  if (isMaskedWireValue(a) || isMaskedWireValue(b)) return false
  if (a === b) return true
  if (a === '' || b === '') return false
  const [ja, jb] = [parseWireJsonText(a), parseWireJsonText(b)]
  if (ja.kind === 'unique' && jb.kind === 'unique') return jsonBodiesRelate(ja, jb, relation)
  if (relation.kind === 'csrf_valid' || relation.kind === 'canary_leaves') {
    // A CSRF probe is a cross-site form (a CORS simple request) beside the app's own JSON write and its anonymous
    // replay: one flat field reading each (a urlencoded body, or a flat all-string JSON object) relates pair by pair.
    const [pa, pb] = [fieldPairsOf(probe, ja), fieldPairsOf(control, jb)]
    return pa !== null && pb !== null && formBodiesRelate(pa, pb, relation)
  }
  if (ja.kind !== 'invalid_or_truncated' || jb.kind !== 'invalid_or_truncated') return false
  if (!declaresForm(probe) || !declaresForm(control)) return false
  return formBodiesRelate(sortedPairs(a), sortedPairs(b), relation)
}

/**
 * The body's one flat field reading as sorted urlencoded pairs: a body its sealed `content-type` declares urlencoded
 * that is no JSON, or an undeclared flat JSON object of string leaves (`URLSearchParams` serialization); `null` = any
 * other reading (nested / non-string JSON, a JSON text declared urlencoded, multipart, text, malformed or cut JSON).
 */
function fieldPairsOf(p: BodyPlanes, json: WireJson): Pairs | null {
  const form = declaresForm(p)
  if (json.kind === 'invalid_or_truncated') return form ? sortedPairs(p.body!) : null
  return form || json.kind !== 'unique' ? null : jsonFieldPairs(json.value)
}

/** A flat all-string JSON object as sorted urlencoded pairs (`null` = nested, non-string or no object). */
function jsonFieldPairs(value: unknown): Pairs | null {
  if (!isPlainObject(value)) return null
  const entries = Object.entries(value)
  if (entries.length === 0 || !entries.every(([, v]) => typeof v === 'string')) return null
  return sortedPairs(new URLSearchParams(entries as [string, string][]).toString())
}

type UniqueJson = Extract<WireJson, { readonly kind: 'unique' }>

function jsonBodiesRelate(
  probe: UniqueJson,
  control: UniqueJson,
  relation: ReadBodyRelation,
): boolean {
  switch (relation.kind) {
    case 'csrf_valid':
      return jsonShapeCovers(control.value, probe.value, 'free')
    case 'shape_caller_bound':
      return jsonLeafDiffs(probe.value, control.value) !== null
    case 'factor_added': {
      const stripped = withoutFactorFields(control.value, probe.value, relation.fields)
      return (
        stripped !== null &&
        jsonLeafDiffs(
          stripped.probe,
          stripped.control,
          probe.exactNumerals,
          control.exactNumerals,
        ) === 0
      )
    }
    case 'canary_leaves': {
      const src = relation.replayOf === null ? null : parseWireJsonText(relation.replayOf)
      const ctrl =
        src?.kind === 'unique'
          ? withoutReplayedAdditions(control.value, probe.value, src.value)
          : control.value
      return differsOnlyAtCanary(
        probe.value,
        ctrl,
        relation.canary,
        probe.exactNumerals,
        control.exactNumerals,
      )
    }
    case 'equal':
    case 'one_leaf_caller_bound':
      return withinLeafBudget(
        jsonLeafDiffs(probe.value, control.value, probe.exactNumerals, control.exactNumerals),
        relation,
      )
    default:
      return assertNeverRelation(relation)
  }
}

type Pairs = readonly (readonly [string, string])[]

function formBodiesRelate(probe: Pairs, control: Pairs, relation: ReadBodyRelation): boolean {
  if (relation.kind === 'csrf_valid') return pairKeysCover(control, probe, 'free')
  if (relation.kind === 'shape_caller_bound') return pairValueDiffs(probe, control) !== null
  if ([...probe, ...control].some(([, v]) => isMaskedWireValue(v))) return false
  if (relation.kind === 'canary_leaves') {
    const replayed = new Set(replayedPairs(relation.replayOf).map(([k, v]) => `${k}${v}`))
    const probeKeys = new Set(probe.map(([k]) => k))
    const kept = control.filter(([k, v]) => probeKeys.has(k) || !replayed.has(`${k}${v}`))
    return pairsDifferOnlyAtCanary(probe, kept, relation.canary)
  }
  if (relation.kind !== 'factor_added')
    return withinLeafBudget(pairValueDiffs(probe, control), relation)
  // The attested factor pair(s) the control carries: dropped from both sides (the probe omits them or sends its own).
  const factor = (k: string): boolean => relation.fields.includes(`/${escapePointerToken(k)}`)
  const sent = new Set(control.filter(([k]) => factor(k)).map(([k]) => k))
  const rest = (pairs: Pairs) => pairs.filter(([k]) => !sent.has(k))
  return pairValueDiffs(rest(probe), rest(control)) === 0
}

/** The replayed accepted control's field pairs (a flat all-string JSON body reads as its urlencoded pairs). */
function replayedPairs(raw: string | null): Pairs {
  if (raw === null) return []
  const json = parseWireJsonText(raw)
  return json.kind === 'unique' ? (jsonFieldPairs(json.value) ?? []) : sortedPairs(raw)
}

/** Key-aligned pairs (`sortedPairs`: each value keeps its leading `=`) differing only where the probe's is the canary. */
function pairsDifferOnlyAtCanary(probe: Pairs, control: Pairs, canary: string): boolean {
  if (probe.length !== control.length) return false
  return probe.every(
    ([k, v], i) => control[i]![0] === k && (control[i]![1] === v || v === `=${canary}`),
  )
}

const escapePointerToken = (k: string): string => k.replaceAll('~', '~0').replaceAll('/', '~1')

/** RFC 6901 tokens of a pointer (`null` = not a pointer: no leading `/`, or an empty pointer). */
function pointerTokens(pointer: string): readonly string[] | null {
  if (!pointer.startsWith('/') || pointer.length < 2) return null
  return pointer
    .slice(1)
    .split('/')
    .map(t => t.replaceAll('~1', '/').replaceAll('~0', '~'))
}

const isPlainObject = (v: unknown): v is Readonly<Record<string, unknown>> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

/**
 * Both bodies without each attested factor field the control carries as a scalar leaf (`null` = a field is no RFC 6901
 * pointer). The probe either omits it, or carries its own scalar factor value there (a factorless probe sending an
 * empty factor: the factor slot is the one host-attested variation). A field the control omits, or that holds a
 * container on either side, stays in place, so it still compares (an added container never binds).
 */
function withoutFactorFields(
  control: unknown,
  probe: unknown,
  fields: readonly string[],
): { readonly control: unknown; readonly probe: unknown } | null {
  let [c, p] = [control, probe]
  for (const field of fields) {
    const tokens = pointerTokens(field)
    if (tokens === null) return null
    const cut = removedAt(c, tokens)
    if (cut === null) continue
    if (!reaches(p, tokens)) c = cut
    else {
      const probeCut = removedAt(p, tokens)
      if (probeCut !== null) [c, p] = [cut, probeCut]
    }
  }
  return { control: c, probe: p }
}

/**
 * `control` without each object key the probe omits (at the same path) that `source` carries with an identical value
 * (`jsonLeafDiffs` 0): the additions an anonymous replay of `source` keeps. Any other addition stays, so it still
 * fails the shape compare.
 */
function withoutReplayedAdditions(control: unknown, probe: unknown, source: unknown): unknown {
  if (!isPlainObject(control) || !isPlainObject(probe)) return control
  const src = isPlainObject(source) ? source : null
  const out = new Map<string, unknown>()
  for (const [k, v] of Object.entries(control)) {
    if (!Object.hasOwn(probe, k)) {
      if (src !== null && Object.hasOwn(src, k) && jsonLeafDiffs(src[k], v) === 0) continue
      out.set(k, v)
    } else out.set(k, withoutReplayedAdditions(v, probe[k], src?.[k]))
  }
  return Object.fromEntries(out)
}

/** Whether `v` carries an own value at `tokens` (object keys only). */
function reaches(v: unknown, tokens: readonly string[]): boolean {
  let at = v
  for (const t of tokens) {
    if (!isPlainObject(at) || !Object.hasOwn(at, t)) return false
    at = at[t]
  }
  return true
}

/** A copy of `v` without its scalar leaf at `tokens` (`null` = no such scalar leaf through object keys). */
function removedAt(v: unknown, tokens: readonly string[]): unknown | null {
  const [head, ...rest] = tokens
  if (head === undefined || !isPlainObject(v) || !Object.hasOwn(v, head)) return null
  const child = v[head]
  const copy: Record<string, unknown> = { ...v }
  if (rest.length === 0) {
    if (typeof child === 'object' && child !== null) return null
    delete copy[head]
    return copy
  }
  const inner = removedAt(child, rest)
  if (inner === null) return null
  copy[head] = inner
  return copy
}

function assertNeverRelation(r: never): never {
  throw new TypeError(`unknown denied-control body relation ${JSON.stringify(r)}`)
}
