/**
 * PROVE-DX W0-shape (`layer: verify`): the `readback_shape_diff` witness of a kernel `readback_shape_mismatch`
 * rejection. The kernel's `auth_state_machine` oracle requires the readback to re-send the baseline request verbatim
 * (origin, method, path, query, body and every non-credential header); this module names WHICH top-level request
 * entries differ, never their values. It reads the lossless wire (raw body text through `parseWireJsonText`, the
 * kernel's exported `decodeUrlencodedPlane` / `CRED_HDRS`) and never re-judges: the kernel's rejection stands, an
 * empty diff yields no witness. Both witnesses are keyed on the kernel's own reject code, never on hint text.
 */
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { decodeUrlencodedPlane } from '../../kernel/support/decoded-request-plane.ts'
import { CRED_HDRS } from '../../kernel/oracles/identity-binding.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { ECON_READBACK_ROLES } from './prove-explicit-binding-keys.ts'
import { firstRoleArm } from './prove-oracle-routing.ts'
import type { OracleModeSpec } from './oracle-spec-registry.ts'
import type { RoundRejectFacts } from './prove-reject-facts-types.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { decodedRequestOf, isHttp2xx } from './prove-request-targets.ts'
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'

type ReadbackShapeDiffFacts = Extract<RoundRejectFacts, { kind: 'readback_shape_diff' }>
type BaselineReadbackUnboundFacts = Extract<RoundRejectFacts, { kind: 'baseline_readback_unbound' }>
type ShapeRequest = Pick<
  RecordedProveExchange,
  'origin' | 'method' | 'pathAndQuery' | 'requestHeaders' | 'requestBody'
>

/** A request entry the readback must reproduce; `unreadable`: a plane the kernel's decoder refuses (never matches). */
type EntryValue =
  | { readonly kind: 'value'; readonly text: string }
  | { readonly kind: 'unreadable' }

const value = (text: string): EntryValue => ({ kind: 'value', text })
const UNREADABLE: EntryValue = { kind: 'unreadable' }
const CREDENTIAL_HEADERS: ReadonlySet<string> = new Set(CRED_HDRS)

function urlencodedEntries(prefix: string, text: string, out: Map<string, EntryValue>): void {
  const plane = decodeUrlencodedPlane(text, 'literal')
  if (plane.kind !== 'pairs') {
    out.set(prefix, UNREADABLE)
    return
  }
  const grouped = new Map<string, string[]>()
  for (const [k, v] of plane.pairs) grouped.set(k, [...(grouped.get(k) ?? []), v])
  for (const [k, vs] of grouped) out.set(`${prefix}.${k}`, value(JSON.stringify(vs)))
}

/** Sorted-key JSON (every level, like the kernel's request signature): key order never reads as a shape change. */
const canonicalJson = (v: unknown): string =>
  JSON.stringify(v, (_key, x: unknown) =>
    x !== null && typeof x === 'object' && !Array.isArray(x)
      ? Object.fromEntries(Object.entries(x).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
      : x,
  )

/**
 * Body entries off the lossless wire text: a JSON document through `parseWireJsonText` (a repeated key is unreadable,
 * never a last-wins fold), else the urlencoded form plane, else the raw body as one entry.
 */
function bodyEntries(req: ShapeRequest, out: Map<string, EntryValue>): void {
  const text = req.requestBody ?? ''
  if (text === '') return
  const wire = parseWireJsonText(text)
  if (wire.kind === 'duplicate_key') {
    out.set('body', UNREADABLE)
    return
  }
  if (wire.kind === 'unique') {
    const json = wire.value
    if (json !== null && typeof json === 'object' && !Array.isArray(json))
      for (const [k, v] of Object.entries(json)) out.set(`body.${k}`, value(canonicalJson(v)))
    else out.set('body', value(text))
    return
  }
  const type = Object.entries(req.requestHeaders).find(([k]) => k.toLowerCase() === 'content-type')
  const mediaType = (type?.[1] ?? '').split(';', 1)[0]?.trim().toLowerCase() ?? ''
  if (mediaType === '' || mediaType === 'application/x-www-form-urlencoded')
    urlencodedEntries('body', text, out)
  else out.set('body', value(text))
}

/** The request's top-level entries as the kernel's readback parity compares them (credential headers excluded). */
function requestShapeEntries(req: ShapeRequest): ReadonlyMap<string, EntryValue> {
  const out = new Map<string, EntryValue>()
  out.set('origin', value(req.origin))
  out.set('method', value(req.method.toUpperCase()))
  const target = req.pathAndQuery.split('#', 1)[0] ?? ''
  const at = target.indexOf('?')
  out.set('path', value((at < 0 ? target : target.slice(0, at)).toLowerCase()))
  if (at >= 0) urlencodedEntries('query', target.slice(at + 1), out)
  bodyEntries(req, out)
  for (const [k, v] of Object.entries(req.requestHeaders)) {
    const name = k.toLowerCase()
    if (!CREDENTIAL_HEADERS.has(name)) out.set(`header.${name}`, value(v))
  }
  return out
}

const sameEntry = (a: EntryValue | undefined, b: EntryValue | undefined): boolean =>
  a?.kind === 'value' && b?.kind === 'value' && a.text === b.text

/** Keys of `side` whose entry is absent from, or differs in, `other` (sorted; key names only, never values). */
function differing(
  side: ReadonlyMap<string, EntryValue>,
  other: ReadonlyMap<string, EntryValue>,
): string[] {
  return [...side].flatMap(([k, v]) => (sameEntry(v, other.get(k)) ? [] : [k])).sort()
}

/**
 * The readback-vs-baseline request shape diff (`step`: the readback's 1-based round step). `null` when every entry
 * matches: the diff never fabricates a witness the recorded requests do not show.
 */
function readbackShapeDiffOf(
  exchanges: readonly RecordedProveExchange[],
  baseline: ShapeRequest,
  readback: RecordedProveExchange,
): ReadbackShapeDiffFacts | null {
  const expected = requestShapeEntries(baseline)
  const observed = requestShapeEntries(readback)
  const expectedKeys = differing(expected, observed)
  const observedKeys = differing(observed, expected)
  if (expectedKeys.length === 0 && observedKeys.length === 0) return null
  const at = exchanges.indexOf(readback)
  return {
    kind: 'readback_shape_diff',
    step: at < 0 ? 0 : at + 1,
    expectedKeys,
    observedKeys,
  }
}

/** The kernel's missing baseline readback record (`checkRecord` over the `baselineReadback` role field). */
const MISSING_BASELINE_READBACK = 'missing_baseline_readback_record'

/**
 * Why the round's `baselineReadback` slot bound no record: no exchange played the slot, or the one that did fails a
 * recorded fact the window needs (2xx, a read, sent before the first state-changing step, the final readback's route).
 * `null` when the played slot fails none of them: the witness never names a predicate the round did not fail.
 */
function baselineReadbackUnboundOf(
  exchanges: readonly RecordedProveExchange[],
  modes: readonly OracleModeSpec[],
): BaselineReadbackUnboundFacts | null {
  const [baselineRole, finalRole] = ECON_READBACK_ROLES
  const isRead = (e: RecordedProveExchange) => decodedRequestOf(e).isReadOperation
  const candidateReadSteps = exchanges.flatMap((e, i) => (isRead(e) ? [i + 1] : []))
  const b = baselineRole === undefined ? undefined : firstRoleArm(exchanges, modes, baselineRole)
  const f = finalRole === undefined ? undefined : firstRoleArm(exchanges, modes, finalRole)
  const firstAction = exchanges.findIndex(e => !isRead(e))
  const route = (e: RecordedProveExchange) => normalizePathTemplate(e.path)
  const failedPredicate: BaselineReadbackUnboundFacts['failedPredicate'] | null =
    b === undefined
      ? 'not_recorded'
      : !isHttp2xx(b.status)
        ? 'status_not_ok'
        : !isRead(b)
          ? 'not_a_read'
          : firstAction >= 0 && exchanges.indexOf(b) > firstAction
            ? 'not_before_action'
            : f !== undefined && route(f) !== route(b)
              ? 'route_mismatch'
              : null
  return failedPredicate === null
    ? null
    : { kind: 'baseline_readback_unbound', candidateReadSteps, failedPredicate }
}

/** An `auth_state_machine` `readback_shape_mismatch`'s request shape diff (`null` for any other kernel code). */
export const readbackShapeRejectFactsOf = (
  reasonCode: string,
  exchanges: readonly RecordedProveExchange[],
  baseline: ShapeRequest,
  readback: RecordedProveExchange,
): RoundRejectFacts | null =>
  reasonCode === 'readback_shape_mismatch'
    ? readbackShapeDiffOf(exchanges, baseline, readback)
    : null

/** A `missing_baseline_readback_record`'s unbound baseline slot (`null` for any other kernel code). */
export const baselineReadbackRejectFactsOf = (
  reasonCode: string,
  exchanges: readonly RecordedProveExchange[],
  modes: readonly OracleModeSpec[],
): RoundRejectFacts | null =>
  reasonCode === MISSING_BASELINE_READBACK ? baselineReadbackUnboundOf(exchanges, modes) : null

/**
 * Hint only (verdict unchanged): a 2xx baseline, a 2xx state-changing arm, then a 2xx readback is the shape of a
 * credential that kept working after a revocation, which `temporal_revocation` `same_surface_reuse` settles.
 */
export function revocationPivotHint(
  rejectedBy: string | null,
  exchanges: readonly RecordedProveExchange[],
  baseline: RecordedProveExchange,
  readback: RecordedProveExchange,
): string {
  if (rejectedBy !== 'baseline_already_authorized') return ''
  if (!isHttp2xx(baseline.status) || !isHttp2xx(readback.status)) return ''
  const mutated = exchanges.some(
    e =>
      e.seq > baseline.seq &&
      e.seq < readback.seq &&
      isStateChangingMethod(e.method) &&
      isHttp2xx(e.status),
  )
  return mutated
    ? " Pivot: a credential still read 2xx after a 2xx state-changing step (e.g. logout) is oracle: 'temporal_revocation'," +
        " mode: 'same_surface_reuse'."
    : ''
}
