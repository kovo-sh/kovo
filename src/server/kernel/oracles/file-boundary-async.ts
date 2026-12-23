/**
 * `file_boundary` async readback (C55 M4; pure, sync, fail-closed; R3-05 confirmation kernel). An `out_of_root_read`
 * whose variant only triggers a background job / async worker proves the read on a later readback surface instead of
 * the variant response. The readbacks are host `kovo.settle` series (every read kept, issue order):
 *
 *   - `controlSeries` re-reads the readback surface after BOTH legitimate triggers (baseline, benign control) and
 *     strictly before the variant: it is the pre-trigger baseline readback and the clean twin. No read may carry the
 *     sentinel (a pre-existing witness is not caused by the variant), and its settled last read must be 2xx (a
 *     pending / failed readback proves nothing about the surface).
 *   - `variantSeries` re-reads it strictly after the variant trigger; its settled last read is the witness.
 *
 * Every read is a sealed host-witnessed exchange of the variant's origin and principal binding, a fully recorded read
 * method request that never carries the sentinel. Each series re-issues ONE request (same surface, bound operation);
 * both series share the route shape (concrete id segments folded, query exact) and decoded operation, so a static,
 * cached or unrelated surface cannot stand in for the triggered job's output. An id segment where the variant readback
 * differs from the control readback must be handed back by the variant trigger's response on the same response leaf
 * (JSON / form field, header, Location segment) that handed a legitimate trigger the control readback's id, and named by
 * no earlier arm or control readback response, so another (e.g. pre-arm) job's output cannot stand in for the variant's.
 * C60-S6h: "after" / "before" is the round's sealed `EvidenceView` host order (`probes.before`) and response text is the
 * view's complete raw wire (`probes.wireResponseText`); this module reads no raw custody field.
 */
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import {
  bindEvidence,
  evidenceBindingRejectSuffix,
  operationRequirement,
  type RecordedRequest,
} from '../support/evidence-binding.ts'
import { requestOperation } from '../support/observed-operation.ts'
import {
  exchangeSucceeded,
  exchangeSurface,
  isReadMethod,
  normalizeWireOrigin,
  responseWireLeaves,
  wireHeaderValues,
  witnessedExchangesError,
  type WitnessedWireExchange,
} from '../wire-leaves.ts'

export interface FileBoundaryAsyncReadback {
  /** Settle series of the readback after the baseline and benign-control triggers, before the variant. */
  readonly controlSeries: readonly WitnessedWireExchange[]
  /** Settle series of the same readback surface after the variant trigger; its last read is the witness. */
  readonly variantSeries: readonly WitnessedWireExchange[]
}

/** The `file_boundary` sentinel / recording predicates the readback checks reuse (owned by `file-boundary.ts`). */
export interface FileBoundaryReadbackProbes {
  /** A request plane carries the sentinel in any decoding. */
  readonly echoes: (ex: WitnessedWireExchange) => boolean
  /** The response (body or headers) carries the sentinel in any decoding. */
  readonly leaks: (ex: WitnessedWireExchange) => boolean
  readonly binding: (ex: WitnessedWireExchange) => string
  readonly recorded: (ex: WitnessedWireExchange) => RecordedRequest
  readonly requestRecorded: (ex: WitnessedWireExchange) => boolean
  readonly bodyRecorded: (ex: WitnessedWireExchange) => boolean
  /** C60-S6h: `a` surely completed before `b` was sent, in the round's sealed `EvidenceView` host order. */
  readonly before: (a: WitnessedWireExchange, b: WitnessedWireExchange) => boolean
  /** The complete raw response body as the round's sealed view holds it (`null` = unobserved). */
  readonly wireResponseText: (ex: WitnessedWireExchange) => string | null
}

export type FileBoundaryReadbackRejectCode =
  | 'malformed_input'
  | 'exchange_unattested'
  | 'origin_mismatch'
  | 'arm_method_mismatch'
  | 'arm_principal_mismatch'
  | 'chronology_mismatch'
  | 'request_unrecorded'
  | 'sentinel_echoed_in_request'
  | 'control_surface_mismatch'
  | 'control_operation_unbound'
  | 'control_operation_unobserved'
  | 'response_unrecorded'
  | 'baseline_not_2xx'
  | 'sentinel_in_baseline'
  | 'variant_not_2xx'

export type FileBoundaryReadbackResult =
  | {
      readonly ok: true
      readonly witness: WitnessedWireExchange
      /** The settled (last) control readback. */
      readonly controlSettled: WitnessedWireExchange
    }
  | {
      readonly ok: false
      readonly code: FileBoundaryReadbackRejectCode
      readonly evidence: Readonly<Record<string, unknown>>
    }

const no = (
  code: FileBoundaryReadbackRejectCode,
  evidence: Readonly<Record<string, unknown>> = {},
): FileBoundaryReadbackResult => ({ ok: false, code, evidence })

/** Route shape with the query kept exact: only concrete id path segments (a per-job result id) may differ. */
const routeShape = (ex: WitnessedWireExchange): string => {
  const q = ex.path.indexOf('?')
  return `${normalizePathTemplate(ex.path)}${q >= 0 ? ex.path.slice(q) : ''}`
}

/** Operation binding of `b` to `a`: `null` when bound, else the reject code. */
function operationUnbound(
  probes: FileBoundaryReadbackProbes,
  a: WitnessedWireExchange,
  b: WitnessedWireExchange,
): FileBoundaryReadbackRejectCode | null {
  const op = bindEvidence([operationRequirement(probes.recorded(a), probes.recorded(b))])
  if (op.bound) return null
  return evidenceBindingRejectSuffix(op) === 'operation_unbound'
    ? 'control_operation_unbound'
    : 'control_operation_unobserved'
}

/**
 * Raw-wire directory segments of `ex`'s request-target (query / fragment and the final segment dropped), cut at the first
 * segment that is empty, a dot segment, or carries a `%` escape or a backslash (never a literal mount segment).
 */
function rawMount(ex: WitnessedWireExchange): string[] {
  const segs = ex.path.split('?', 1)[0]!.split('#', 1)[0]!.split('/').slice(1, -1)
  const cut = segs.findIndex(
    s => !s || s === '.' || s === '..' || s.includes('%') || s.includes('\\'),
  )
  return cut < 0 ? segs : segs.slice(0, cut)
}

/**
 * W2A-B P0-4: the read arms bind one operation. Each legitimate arm (baseline, benign control) binds the variant's
 * decoded operation; failing that, REST arms (all three decode as REST) still bind when the variant's raw-wire path
 * starts with the non-empty mount prefix both legitimate arms share (a path-parameter traversal changes the template but
 * leaves the mount it escapes from). A second route serving another directory never binds. `null` when bound.
 */
export function readArmsUnbound(
  probes: FileBoundaryReadbackProbes,
  arms: {
    readonly baseline: WitnessedWireExchange
    readonly benignControl: WitnessedWireExchange
    readonly variant: WitnessedWireExchange
  },
): FileBoundaryReadbackRejectCode | null {
  const { baseline: b, benignControl: c, variant: v } = arms
  const unbound = operationUnbound(probes, b, v) ?? operationUnbound(probes, c, v)
  if (unbound === null) return null
  const rest = [b, c, v].every(x => requestOperation(probes.recorded(x))?.transport === 'rest')
  const [mb, mc] = [rawMount(b), rawMount(c)]
  const split = mb.findIndex((s, k) => s !== mc[k]),
    mount = split < 0 ? mb : mb.slice(0, split)
  const vs = v.path.split('?', 1)[0]!.split('#', 1)[0]!.split('/').slice(1)
  return rest && mount.length > 0 && mount.every((s, k) => vs[k] === s) ? null : unbound
}

/** Path segments as `normalizePathTemplate` splits them (query / fragment dropped, empty segments skipped). */
const pathSegments = (ex: WitnessedWireExchange): string[] =>
  ex.path.split('?', 1)[0]!.split('#', 1)[0]!.split('/').filter(Boolean)

/** Lowercased response body + header values: the planes a trigger hands its job / result id back on (`null` = unobserved). */
function responseText(
  probes: FileBoundaryReadbackProbes,
  ex: WitnessedWireExchange,
): string | null {
  const body = probes.wireResponseText(ex)
  if (body === null) return null
  return [body, ...[...wireHeaderValues(ex.responseHeaders).values.values()].flat()]
    .join('\n')
    .toLowerCase()
}

const isAlnum = (code: number): boolean =>
  (code >= 48 && code <= 57) || (code >= 65 && code <= 90) || (code >= 97 && code <= 122)

/** `id` occurs in `text` as a whole token (no ASCII letter / digit on either side). */
function hasToken(text: string, id: string): boolean {
  for (let at = text.indexOf(id); at >= 0; at = text.indexOf(id, at + 1)) {
    const end = at + id.length
    if (
      (at === 0 || !isAlnum(text.charCodeAt(at - 1))) &&
      (end >= text.length || !isAlnum(text.charCodeAt(end)))
    )
      return true
  }
  return false
}

/** Response leaf paths whose value is `id` whole, or names it as one `/` segment (a Location / URL field). */
function idLeafPaths(ex: WitnessedWireExchange, id: string): Set<string> {
  const out = new Set<string>()
  for (const l of responseWireLeaves(ex).leaves) {
    const value = l.value.trim().toLowerCase()
    if (value === id || value.split('?', 1)[0]!.split('#', 1)[0]!.split('/').includes(id))
      out.add(l.path)
  }
  return out
}

/**
 * A variant readback id segment that differs from the control readback's (same route shape) must be handed back by the
 * variant trigger on the very response leaf that handed a legitimate trigger (baseline / benign control) the control
 * readback's id, and no earlier arm / control readback response may already name it. A token that merely occurs in
 * the variant response (a queue position, length, timestamp part) does not name the variant's job, so the witness may
 * be an unrelated (e.g. pre-arm) job's output. Returns the first unbound id, else `null`.
 */
function readbackIdUnbound(
  probes: FileBoundaryReadbackProbes,
  c0: WitnessedWireExchange,
  v0: WitnessedWireExchange,
  arms: {
    readonly baseline: WitnessedWireExchange
    readonly benignControl: WitnessedWireExchange
    readonly variant: WitnessedWireExchange
  },
  earlier: readonly WitnessedWireExchange[],
): string | null {
  const [cSeg, vSeg] = [pathSegments(c0), pathSegments(v0)]
  if (cSeg.length !== vSeg.length) return vSeg.join('/')
  const before = earlier.map(x => responseText(probes, x))
  for (const [k, seg] of vSeg.entries()) {
    if (seg === cSeg[k]) continue
    const id = seg.toLowerCase(),
      planes = idLeafPaths(arms.variant, id),
      controlId = cSeg[k]!.toLowerCase()
    const samePlane = [arms.baseline, arms.benignControl].some(t =>
      [...idLeafPaths(t, controlId)].some(p => planes.has(p)),
    )
    // An earlier response the view cannot show may name the id: it vetoes (fail closed).
    if (!samePlane || before.some(t => t === null || hasToken(t, id))) return seg
  }
  return null
}

/** Each read follows its predecessor, the first every `floor` arm, in sealed host order (never raw `seq`). */
const inOrderAfter = (
  probes: FileBoundaryReadbackProbes,
  floor: readonly WitnessedWireExchange[],
  series: readonly WitnessedWireExchange[],
): boolean =>
  series.every((r, k) => (k === 0 ? floor : [series[k - 1]!]).every(f => probes.before(f, r)))
/** Reject evidence cites the sealed exchange id (custody positions stay inside the view). */
const cite = (x: WitnessedWireExchange): Readonly<Record<string, unknown>> => ({
  exchangeId: x.hostWitness.signedExchangeId,
})

/**
 * Admit the async readback of an `out_of_root_read` whose arms already passed the synchronous checks (sealed, same
 * origin / method / binding, plant < baseline, control < variant); returns the witness read or the first defect.
 */
export function assessFileBoundaryAsyncReadback(
  readback: unknown,
  arms: {
    readonly baseline: WitnessedWireExchange
    readonly benignControl: WitnessedWireExchange
    readonly variant: WitnessedWireExchange
  },
  probes: FileBoundaryReadbackProbes,
): FileBoundaryReadbackResult {
  const r = readback as FileBoundaryAsyncReadback | null
  if (r === null || typeof r !== 'object') return no('malformed_input')
  const { controlSeries: cs, variantSeries: vs } = r
  if (!Array.isArray(cs) || !Array.isArray(vs) || cs.length === 0 || vs.length === 0)
    return no('malformed_input', { detail: 'readback_series_missing' })
  const { baseline: b, benignControl: c, variant: v } = arms
  const reads = [...cs, ...vs]
  const exErr = witnessedExchangesError([
    [b, 'baseline'],
    [c, 'benign_control'],
    [v, 'variant'],
    ...cs.map((x, k) => [x, `control_readback_${k}`] as const),
    ...vs.map((x, k) => [x, `variant_readback_${k}`] as const),
  ])
  if (exErr) return no('exchange_unattested', { detail: exErr })
  const origin = normalizeWireOrigin(v.origin)
  if (reads.some(x => normalizeWireOrigin(x.origin) !== origin)) return no('origin_mismatch')
  if (!reads.every(x => isReadMethod(x.method))) return no('arm_method_mismatch')
  if (reads.some(x => probes.binding(x) !== probes.binding(v))) return no('arm_principal_mismatch')
  if (
    !inOrderAfter(probes, [b, c], cs) ||
    !probes.before(cs[cs.length - 1]!, v) ||
    !inOrderAfter(probes, [v], vs)
  )
    return no('chronology_mismatch')
  const unrecorded = reads.find(x => !probes.requestRecorded(x))
  if (unrecorded) return no('request_unrecorded', cite(unrecorded))
  const echo = reads.find(probes.echoes)
  if (echo) return no('sentinel_echoed_in_request', cite(echo))
  const [c0, v0] = [cs[0]!, vs[0]!]
  for (const [head, series] of [
    [c0, cs],
    [v0, vs],
  ] as const) {
    const drift = series.find(
      x =>
        !(
          exchangeSurface(x) === exchangeSurface(head) && operationUnbound(probes, head, x) === null
        ),
    )
    if (drift) return no('control_surface_mismatch', cite(drift))
  }
  const crossOp = operationUnbound(probes, c0, v0)
  if (crossOp) return no(crossOp, cite(v0))
  const sameReadback =
    v0.method === c0.method &&
    routeShape(v0) === routeShape(c0) &&
    operationUnbound(probes, c0, v0) === null
  if (!sameReadback) return no('control_surface_mismatch', cite(v0))
  if (!reads.every(probes.bodyRecorded)) return no('response_unrecorded')
  const unboundId = readbackIdUnbound(probes, c0, v0, arms, [b, c, ...cs])
  if (unboundId !== null)
    return no('control_surface_mismatch', { ...cite(v0), detail: 'readback_id_not_from_variant' })
  const leaked = cs.find(probes.leaks)
  if (leaked) return no('sentinel_in_baseline', cite(leaked))
  const settledControl = cs[cs.length - 1]!
  if (!exchangeSucceeded(settledControl))
    return no('baseline_not_2xx', { status: settledControl.status })
  const witness = vs[vs.length - 1]!
  if (!exchangeSucceeded(witness)) return no('variant_not_2xx', { status: witness.status })
  return { ok: true, witness, controlSettled: settledControl }
}
