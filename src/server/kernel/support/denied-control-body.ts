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
   * The probe's body plus only (any of) these host-attested factor fields the probe omits (RFC 6901 pointers through
   * object keys to a scalar leaf): a step-up wrong-factor control, or its anonymous replay.
   */
  | { readonly kind: 'factor_added'; readonly fields: readonly string[] }
  /** Same keys and shape; at most one leaf value differs, and the calling oracle binds that value itself. */
  | { readonly kind: 'one_leaf_caller_bound' }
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
  p.headers !== null &&
  hasMediaType(p.headers.requestHeaders, 'application/x-www-form-urlencoded')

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
  relation: Extract<DeniedBodyRelation, { readonly kind: 'equal' | 'one_leaf_caller_bound' }>,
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
  if (probe.body === null || control.body === null) return true
  const [a, b] = [operationOf(probe), operationOf(control)]
  if (a?.transport === 'rest' && b?.transport === 'rest')
    return restBodyBinds(probe, control, relation)
  if (!isObservedOperation(a) || !isObservedOperation(b) || !operationsAgree(a, b)) return true
  switch (relation.kind) {
    case 'csrf_valid':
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
function restBodyBinds(probe: BodyPlanes, control: BodyPlanes, relation: DeniedBodyRelation): boolean {
  const [a, b] = [probe.body!, control.body!]
  if (isMaskedWireValue(a) || isMaskedWireValue(b)) return false
  if (a === b) return true
  if (a === '' || b === '') return false
  const [ja, jb] = [parseWireJsonText(a), parseWireJsonText(b)]
  if (ja.kind === 'unique' && jb.kind === 'unique') return jsonBodiesRelate(ja, jb, relation)
  if (ja.kind !== 'invalid_or_truncated' || jb.kind !== 'invalid_or_truncated') return false
  if (!declaresForm(probe) || !declaresForm(control)) return false
  return formBodiesRelate(sortedPairs(a), sortedPairs(b), relation)
}

type UniqueJson = Extract<WireJson, { readonly kind: 'unique' }>

function jsonBodiesRelate(probe: UniqueJson, control: UniqueJson, relation: DeniedBodyRelation): boolean {
  switch (relation.kind) {
    case 'csrf_valid':
      return jsonShapeCovers(control.value, probe.value, 'free')
    case 'factor_added': {
      const stripped = withoutFactorFields(control.value, probe.value, relation.fields)
      return (
        stripped !== null &&
        jsonLeafDiffs(probe.value, stripped, probe.exactNumerals, control.exactNumerals) === 0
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

function formBodiesRelate(probe: Pairs, control: Pairs, relation: DeniedBodyRelation): boolean {
  if (relation.kind === 'csrf_valid') return pairKeysCover(control, probe, 'free')
  if ([...probe, ...control].some(([, v]) => isMaskedWireValue(v))) return false
  if (relation.kind === 'canary_leaves') {
    const replayed = new Set(
      (relation.replayOf === null ? [] : sortedPairs(relation.replayOf)).map(([k, v]) => `${k}${v}`),
    )
    const probeKeys = new Set(probe.map(([k]) => k))
    const kept = control.filter(([k, v]) => probeKeys.has(k) || !replayed.has(`${k}${v}`))
    return pairsDifferOnlyAtCanary(probe, kept, relation.canary)
  }
  if (relation.kind !== 'factor_added') return withinLeafBudget(pairValueDiffs(probe, control), relation)
  const probeKeys = new Set(probe.map(([k]) => k))
  const factor = (k: string): boolean =>
    !probeKeys.has(k) && relation.fields.includes(`/${escapePointerToken(k)}`)
  return pairValueDiffs(probe, control.filter(([k]) => !factor(k))) === 0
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
 * `control` without each attested factor field it carries as a scalar leaf the probe omits (`null` = a field is no
 * RFC 6901 pointer). A field the control omits, the probe carries too, or that holds a container stays in place, so it
 * still compares (and an added container never binds).
 */
function withoutFactorFields(
  control: unknown,
  probe: unknown,
  fields: readonly string[],
): unknown | null {
  let out: unknown = control
  for (const field of fields) {
    const tokens = pointerTokens(field)
    if (tokens === null) return null
    if (reaches(probe, tokens)) continue
    out = removedAt(out, tokens) ?? out
  }
  return out
}

/**
 * `control` without each object key the probe omits (at the same path) that `source` carries with an identical value
 * (`jsonLeafDiffs` 0): the additions an anonymous replay of `source` keeps. Any other addition stays, so it still
 * fails the shape compare.
 */
function withoutReplayedAdditions(control: unknown, probe: unknown, source: unknown): unknown {
  if (!isPlainObject(control) || !isPlainObject(probe)) return control
  const src = isPlainObject(source) ? source : null
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(control)) {
    if (!Object.hasOwn(probe, k)) {
      if (src !== null && Object.hasOwn(src, k) && jsonLeafDiffs(src[k], v) === 0) continue
      out[k] = v
    } else out[k] = withoutReplayedAdditions(v, probe[k], src?.[k])
  }
  return out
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
