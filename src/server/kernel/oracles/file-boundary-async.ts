/**
 * `file_boundary` async readback (C55 M4; pure, sync, fail-closed; R3-05 confirmation kernel). An `out_of_root_read`
 * whose variant only triggers a background job / async worker proves the read on a later readback surface instead of
 * the variant response. The readbacks are host `kovo.settle` series (every read kept, issue order):
 *
 *   - `controlSeries` re-reads the readback surface after BOTH legitimate triggers (baseline, benign control) and
 *     strictly before the variant: it is the pre-trigger baseline readback and the clean twin. No read may carry the
 *     sentinel (a pre-existing witness is not caused by the variant), and its settled last read must be 2xx (a
 *     pending / failed readback proves nothing about the surface).
 *   - `variantSeries` re-reads it strictly after the variant trigger; its settled last read is the witness (2xx, or a
 *     failed read whose complete body still discloses the sentinel).
 *
 * Every read is a sealed host-witnessed exchange of the variant's origin and principal binding, a fully recorded read
 * method request that never carries the sentinel. Each series re-issues ONE request (same surface, bound operation);
 * both series share the route shape (concrete id segments folded, query exact) and decoded operation, so a static,
 * cached or unrelated surface cannot stand in for the triggered job's output. An id segment where the variant readback
 * differs from the control readback must be handed back by the variant trigger's response on the same response leaf
 * (JSON / form field, header, Location segment) that handed a legitimate trigger the control readback's id, and named by
 * no earlier arm or control readback response, so another (e.g. pre-arm) job's output cannot stand in for the variant's.
 * A trigger that redirects to one job list instead names its job by the list's single new id (`readJobListDiff`).
 * C60-S6h: "after" / "before" is the round's sealed `EvidenceView` host order (`probes.before`) and response text is the
 * view's complete raw wire (`probes.wireResponseText`); this module reads no raw custody field. It also owns the arm
 * binding both directions share: the read mounts and the write triggers (staged upload-then-process chains).
 */
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import {
  bindEvidence,
  evidenceBindingRejectSuffix,
  operationRequirement,
  type RecordedRequest,
} from '../support/evidence-binding.ts'
import { parseQueryPairs } from '../evidence-view/wire-completeness.ts'
import type { DecodedSentinelScan } from '../support/decoded-sentinel-scan.ts'
import { exchangeIsPostRedirectGet } from '../support/typed-outcome.ts'
import { isObservedOperation, requestOperation } from '../support/observed-operation.ts'
import {
  decodeComponentOrNull,
  exchangePathname,
  exchangeSucceeded,
  exchangeSurface,
  extractWireLeafSet,
  isReadMethod,
  normalizeWireOrigin,
  responseWireLeaves,
  wholeWireLeaves,
  wireHeaderValues,
  wireLeafValuesAt,
  witnessedExchangesError,
  type WireLeaf,
  type WitnessedWireExchange,
} from '../wire-leaves.ts'

export interface FileBoundaryAsyncReadback {
  /** Settle series of the readback after the baseline and benign-control triggers, before the variant. */
  readonly controlSeries: readonly WitnessedWireExchange[]
  /** Settle series of the same readback surface after the variant trigger; its last read is the witness. */
  readonly variantSeries: readonly WitnessedWireExchange[]
  /** Two reads of one job list around the variant, for a trigger whose response names no job; absent: none were sent. */
  readonly jobListDiff?: FileBoundaryJobListDiff
}

/** The job list before and after the variant, and everything else the round sent ({@link readJobListDiff}). */
export interface FileBoundaryJobListDiff {
  readonly preVariantList: WitnessedWireExchange
  readonly postVariantList: WitnessedWireExchange
  /** Every other exchange the round recorded: the arms, both series and the two lists are left out. */
  readonly otherExchanges: readonly WitnessedWireExchange[]
}

/** The `file_boundary` sentinel / recording predicates the readback checks reuse (owned by `file-boundary.ts`). */
export interface FileBoundaryReadbackProbes {
  /** A request plane carries the sentinel in any decoding. */
  readonly echoes: (ex: WitnessedWireExchange) => boolean
  /** The response (body and headers) scanned in every decoding: only `absent` credits a clean control. */
  readonly scan: (ex: WitnessedWireExchange) => DecodedSentinelScan
  readonly binding: (ex: WitnessedWireExchange) => string
  readonly recorded: (ex: WitnessedWireExchange) => RecordedRequest
  readonly requestRecorded: (ex: WitnessedWireExchange) => boolean
  readonly bodyRecorded: (ex: WitnessedWireExchange) => boolean
  /** C60-S6h: `a` surely completed before `b` was sent, in the round's sealed `EvidenceView` host order. */
  readonly before: (a: WitnessedWireExchange, b: WitnessedWireExchange) => boolean
  /** The complete recorded response body discloses the sentinel (verbatim or an exact encoded form); a cut one never. */
  readonly discloses: (ex: WitnessedWireExchange) => boolean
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

declare const HTTP_2XX: unique symbol
/** A response status proven 2xx (minted only by {@link readWitnessOf}). */
type Http2xx = number & { readonly [HTTP_2XX]: true }
/**
 * What may prove a read. `body`: the complete response body discloses the sentinel, whatever its status (an error page
 * that quotes the file read it). `vfs_open`: the body does not, so only a kernel-resolved open of the planted inode can,
 * and only behind a 2xx (a server that opens the file and answers 403 disclosed nothing).
 */
export type ReadWitness =
  | { readonly kind: 'body' }
  | { readonly kind: 'vfs_open'; readonly status: Http2xx }

/** The witness `ex` can still give, body first; `null` when a non-2xx response discloses nothing. */
export function readWitnessOf(
  probes: Pick<FileBoundaryReadbackProbes, 'discloses'>,
  ex: WitnessedWireExchange,
): ReadWitness | null {
  if (probes.discloses(ex)) return { kind: 'body' }
  return exchangeSucceeded(ex) ? { kind: 'vfs_open', status: ex.status as Http2xx } : null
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

/** The mount REST read arms share: a literal path prefix, or a root-mounted service whose traversal clamps at `/`. */
type ReadMount =
  | { readonly kind: 'prefix'; readonly segments: readonly string[] }
  | { readonly kind: 'root_clamped'; readonly clampedPath: string }
  | { readonly kind: 'unbound' }
const UNBOUND_MOUNT: ReadMount = Object.freeze({ kind: 'unbound' })

/** The raw path and the raw query (`null`: none sent) of a request-target. */
function splitTarget(ex: WitnessedWireExchange): {
  readonly path: string
  readonly query: string | null
} {
  const at = ex.path.indexOf('?')
  return at < 0
    ? { path: ex.path, query: null }
    : { path: ex.path.slice(0, at), query: ex.path.slice(at + 1) }
}

/**
 * Components of `path` after exactly one percent-decoding, or `null` where a proxy and the app may read it differently:
 * a backslash or NUL (raw or escaped), a second escape layer (`%25`), a malformed escape, or a fragment.
 */
function unambiguousComponents(path: string): readonly string[] | null {
  const text = decodeComponentOrNull(path)
  if (text === null || !text.startsWith('/') || path.includes('#')) return null
  return text.includes('\\') || text.includes('\0') || text.includes('%')
    ? null
    : text.split('/').slice(1)
}

/**
 * The root-mounted read (`GET /:file`): the baseline is one literal segment, the variant's decoded path starts with `..`,
 * and the benign control requested the very path URL normalisation clamps the variant to, with the variant's exact query.
 * A sanctioned route at the clamped path then trips the control, so only an unclamped filesystem read tells them apart.
 */
function rootClampedMount(
  b: WitnessedWireExchange,
  c: WitnessedWireExchange,
  v: WitnessedWireExchange,
): ReadMount {
  const [bt, ct, vt] = [splitTarget(b), splitTarget(c), splitTarget(v)]
  const [bs, cs, vs] = [bt, ct, vt].map(t => unambiguousComponents(t.path))
  if (!bs || !cs || !vs || ct.query !== vt.query || vs[0] !== '..') return UNBOUND_MOUNT
  const literal = (s: string): boolean => s !== '' && s !== '.' && s !== '..'
  if (bs.length !== 1 || !literal(bs[0]!) || bt.path !== `/${bs[0]}`) return UNBOUND_MOUNT
  const clamped: string[] = []
  for (const s of vs) {
    if (s === '..') clamped.pop()
    else if (literal(s)) clamped.push(s)
  }
  const clampedPath = `/${clamped.join('/')}`
  // An escaped `/` in the control would be one segment to the router, never the clamped path.
  const sameDepth = ct.path.split('/').length === cs.length + 1
  return clamped.length > 0 && sameDepth && `/${cs.join('/')}` === clampedPath
    ? { kind: 'root_clamped', clampedPath }
    : UNBOUND_MOUNT
}

/** The mount the three REST read arms share (`unbound`: none). */
function readMountOf(
  b: WitnessedWireExchange,
  c: WitnessedWireExchange,
  v: WitnessedWireExchange,
): ReadMount {
  const [mb, mc] = [rawMount(b), rawMount(c)]
  const split = mb.findIndex((s, k) => s !== mc[k]),
    segments = split < 0 ? mb : mb.slice(0, split)
  if (segments.length === 0) return rootClampedMount(b, c, v)
  const vs = v.path.split('?', 1)[0]!.split('#', 1)[0]!.split('/').slice(1)
  return segments.every((s, k) => vs[k] === s) ? { kind: 'prefix', segments } : UNBOUND_MOUNT
}

/**
 * W2A-B P0-4: the read arms bind one operation. Each legitimate arm (baseline, benign control) binds the variant's
 * decoded operation; failing that, REST arms (all three decode as REST) still bind when they share a `ReadMount`: the
 * variant's raw-wire path starts with the non-empty mount prefix both legitimate arms share (a path-parameter traversal
 * changes the template but leaves the mount it escapes from), or the service is mounted at `/` and the control covers
 * the clamped path. A second route serving another directory never binds. `null` when bound.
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
  return rest && readMountOf(b, c, v).kind !== 'unbound' ? null : unbound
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

type JobListReading =
  | { readonly kind: 'unneeded' }
  | { readonly kind: 'named'; readonly preVariantList: WitnessedWireExchange }
  | {
      readonly kind: 'rejected'
      readonly detail:
        | 'readback_id_not_from_variant'
        | 'job_list_unusable'
        | 'job_list_window_not_quiet'
        | 'job_list_not_one_new_id'
    }

/** Leaf values by path with every array / element index dropped (one list column), or `null` when not decoded whole. */
function listColumns(ex: WitnessedWireExchange): ReadonlyMap<string, ReadonlySet<string>> | null {
  const leaves = wholeWireLeaves(responseWireLeaves(ex))
  if (leaves === null) return null
  const out = new Map<string, Set<string>>()
  for (const l of leaves.filter(isBodyLeaf)) {
    // @syntactic-regex: lexer the kernel's own leaf-path grammar: `[n]` is an array / element index
    const column = l.path.replace(/\[\d+\]/g, '[]')
    const values = out.get(column) ?? new Set<string>()
    out.set(column, values.add(l.value.trim().toLowerCase()))
  }
  return out
}

/**
 * The variant's job named by a job list instead of by the trigger's response (a Post-Redirect-Get app redirects every
 * trigger to one list page). The round read one list surface after the control readbacks and again between the variant
 * and its first readback. It binds the one path segment in which the two readbacks differ only when:
 *   - both lists are whole 2xx reads of one request, sent as the variant's principal, neither request
 *     naming the sentinel, and the first list free of it;
 *   - the window is quiet: between the two lists the round sent only the variant and re-reads of that list, and since
 *     the baseline it sent no other write (an earlier job could surface late and pass for the variant's);
 *   - in every list column that names the control's job before and the readback's job after, all earlier values are
 *     still there and every new value names that one id, which no earlier response had shown.
 */
function readJobListDiff(
  probes: FileBoundaryReadbackProbes,
  diff: FileBoundaryJobListDiff | undefined,
  arms: {
    readonly baseline: WitnessedWireExchange
    readonly benignControl: WitnessedWireExchange
    readonly variant: WitnessedWireExchange
  },
  series: Pick<FileBoundaryAsyncReadback, 'controlSeries' | 'variantSeries'>,
): JobListReading {
  // Evidence detail only: the reject code the oracle emits for every one of these is `control_surface_mismatch`.
  const unnamed = (detail: Extract<JobListReading, { kind: 'rejected' }>['detail']) =>
    ({ kind: 'rejected', detail }) as const
  if (diff === undefined) return unnamed('readback_id_not_from_variant')
  if (diff === null || typeof diff !== 'object' || !Array.isArray(diff.otherExchanges))
    return unnamed('job_list_unusable')
  const { baseline: b, benignControl: c, variant: v } = arms
  const { controlSeries: cs, variantSeries: vs } = series
  const { preVariantList: pre, postVariantList: post, otherExchanges: others } = diff
  const sealed = witnessedExchangesError(
    [b, c, v, ...cs, ...vs, pre, post, ...others].map((x, k) => [x, `round_${k}`] as const),
  )
  if (sealed !== null) return unnamed('job_list_unusable')
  const sameList = (x: WitnessedWireExchange): boolean =>
    isReadMethod(x.method) &&
    exchangeSurface(x) === exchangeSurface(pre) &&
    operationUnbound(probes, pre, x) === null &&
    probes.binding(x) === probes.binding(v)
  const usable = [pre, post].every(
    x =>
      sameList(x) &&
      normalizeWireOrigin(x.origin) === normalizeWireOrigin(v.origin) &&
      exchangeSucceeded(x) &&
      probes.requestRecorded(x) &&
      probes.bodyRecorded(x) &&
      !probes.echoes(x),
  )
  if (!usable) return unnamed('job_list_unusable')
  const ordered =
    probes.before(cs[cs.length - 1]!, pre) &&
    probes.before(pre, v) &&
    probes.before(v, post) &&
    probes.before(post, vs[0]!)
  const quiet = others.every(
    x =>
      probes.before(x, b) ||
      probes.before(post, x) ||
      sameList(x) ||
      (isReadMethod(x.method) && probes.before(x, pre)),
  )
  if (!ordered || !quiet) return unnamed('job_list_window_not_quiet')
  const [cSeg, vSeg] = [pathSegments(cs[0]!), pathSegments(vs[0]!)]
  const moved = vSeg.flatMap((s, k) => (s === cSeg[k] ? [] : [[cSeg[k]!, s] as const]))
  const [was, now] = [listColumns(pre), listColumns(post)]
  if (cSeg.length !== vSeg.length || moved.length !== 1 || was === null || now === null)
    return unnamed('job_list_not_one_new_id')
  const [controlId, id] = moved[0]!.map(s => s.toLowerCase()) as [string, string]
  const seen = [b, c, ...cs, pre].map(x => responseText(probes, x))
  if (seen.some(t => t === null || hasToken(t, id))) return unnamed('job_list_not_one_new_id')
  const columns = [...now].flatMap(([column, after]) => {
    const before = was.get(column)
    return before !== undefined &&
      [...before].some(x => names(x, controlId)) &&
      [...after].some(x => names(x, id))
      ? [{ before, after }]
      : []
  })
  const oneNew = columns.every(
    ({ before, after }) =>
      [...before].every(x => after.has(x)) && [...after].every(x => before.has(x) || names(x, id)),
  )
  return columns.length > 0 && oneNew
    ? { kind: 'named', preVariantList: pre }
    : unnamed('job_list_not_one_new_id')
}

/**
 * A write trigger answered by a Post-Redirect-Get bounce: one `Location`, `302` / `303` only, on its own origin, naming
 * neither a login / SSO sink nor the same path re-spelled (the shared wire-outcome reading). It proves no read by itself.
 */
export function isPostRedirectTrigger(ex: WitnessedWireExchange): boolean {
  const { values, malformed } = wireHeaderValues(ex.responseHeaders)
  const [location, ...repeated] = values.get('location') ?? []
  return (
    !malformed &&
    location !== undefined &&
    repeated.length === 0 &&
    !isReadMethod(ex.method) &&
    exchangeIsPostRedirectGet({
      status: ex.status,
      origin: ex.origin,
      method: ex.method,
      pathAndQuery: ex.path,
      responseHeaders: { location },
    })
  )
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
  const lists: JobListReading =
    unboundId === null
      ? { kind: 'unneeded' }
      : readJobListDiff(probes, r.jobListDiff, arms, { controlSeries: cs, variantSeries: vs })
  if (lists.kind === 'rejected')
    return no('control_surface_mismatch', { ...cite(v0), detail: lists.detail })
  const controlReads = lists.kind === 'named' ? [...cs, lists.preVariantList] : cs
  const leaked = controlReads.find(x => probes.scan(x).kind !== 'absent')
  if (leaked) return no('sentinel_in_baseline', cite(leaked))
  const settledControl = cs[cs.length - 1]!
  if (!exchangeSucceeded(settledControl))
    return no('baseline_not_2xx', { status: settledControl.status })
  const witness = vs[vs.length - 1]!
  // A redirect only says the server moved the browser on: the job's own readback has to settle 2xx.
  const redirected = [b, v].some(x => !exchangeSucceeded(x))
  if (readWitnessOf(probes, witness) === null || (redirected && !exchangeSucceeded(witness)))
    return no('variant_not_2xx', { status: witness.status })
  return { ok: true, witness, controlSettled: settledControl }
}

/**
 * Write-trigger binding of the write modes: which control request(s)
 * and variant request(s) an `out_of_root_write` / `archive_slip` round compares, and whether they name one operation.
 *
 *   - `SurfaceBinding` (one control / variant pair): the same path and decoded operation, or, for a path-parameter
 *     write, one REST mount: the variant keeps the control's non-empty literal mount byte for byte and its remaining
 *     path is a traversal (a decoded `..` component or an absolute path) whose destination spells the attested sentinel
 *     directory in full. A sibling route reached by `..` (`<mount>/../exports/x`) names another destination and never
 *     binds.
 *   - `WriteTrigger`: one request per side, or a staged chain (upload, then process). Both chains have one length and pair
 *     stage by stage. The first stage binds by `SurfaceBinding`. Every later stage binds causally: it is the
 *     identical request surface on both sides (a queue-scoped processor), or it carries a value an earlier stage of its
 *     own chain handed back, on one response leaf and one request position across both chains.
 *
 * Chronology, nonce absence, principals and the exact-replica rule for every other exchange stay with `file-boundary.ts`.
 */
type WWE = WitnessedWireExchange
/** How the round reads one exchange's request (the raw custody stays behind the round's sealed view). */
export interface WriteRequestReader {
  readonly recorded: (ex: WWE) => RecordedRequest
  /** Whole request body text; `null`: none sent, or not observable whole. */
  readonly bodyText: (ex: WWE) => string | null
}

export type SurfaceBinding =
  | { readonly kind: 'same_operation' }
  | { readonly kind: 'shared_rest_mount'; readonly mount: readonly string[] }
  | {
      readonly kind: 'unbound'
      readonly code:
        | 'control_surface_mismatch'
        | 'control_operation_unbound'
        | 'control_operation_unobserved'
    }
type SurfaceReject = Extract<SurfaceBinding, { readonly kind: 'unbound' }>

/** The requests whose effect the directory snapshots bracket: one per side, or one equally long chain per side. */
export type WriteTrigger =
  | { readonly kind: 'single'; readonly control: WWE; readonly variant: WWE }
  | {
      readonly kind: 'staged'
      readonly controlStages: readonly WWE[]
      readonly variantStages: readonly WWE[]
    }
/** The stages sent before `benignControl` / `variant` (the last stage of each chain), in send order. */
export interface FileBoundaryEarlierStages {
  readonly control: readonly WWE[]
  readonly variant: readonly WWE[]
}

/** The round's trigger; `null` when the supplied stages do not pair one to one (malformed). */
export function writeTriggerOf(
  control: WWE,
  variant: WWE,
  earlier: FileBoundaryEarlierStages | undefined,
): WriteTrigger | null {
  if (earlier === undefined) return { kind: 'single', control, variant }
  if (earlier === null || typeof earlier !== 'object') return null
  const { control: cs, variant: vs } = earlier
  if (!Array.isArray(cs) || !Array.isArray(vs) || cs.length === 0 || cs.length !== vs.length)
    return null
  return { kind: 'staged', controlStages: [...cs, control], variantStages: [...vs, variant] }
}

const assertNever = (x: never): never => {
  throw new TypeError(`unhandled write trigger: ${JSON.stringify(x)}`)
}
/** Both sides of a trigger as chains (a single trigger is a chain of one stage). */
export function triggerStages(t: WriteTrigger): {
  readonly control: readonly WWE[]
  readonly variant: readonly WWE[]
} {
  switch (t.kind) {
    case 'single':
      return { control: [t.control], variant: [t.variant] }
    case 'staged':
      return { control: t.controlStages, variant: t.variantStages }
    default:
      return assertNever(t)
  }
}

/** Raw-wire path segments (query and fragment dropped, empty segments kept). */
const rawSegments = (ex: WWE): string[] =>
  ex.path.split('?', 1)[0]!.split('#', 1)[0]!.split('/').slice(1)

/**
 * The raw path remainder below a mount is a traversal into `dir`: in some percent-decoding of it, the components after the
 * last `..` (or the whole of an absolute path) start with every component of `dir`. Each decoding round shortens the
 * text, so the loop ends; a malformed escape ends it with no further reading.
 */
function traversesInto(rest: readonly string[], dir: string): boolean {
  const want = dir.split('/').filter(Boolean)
  let text: string | null = rest.join('/')
  while (text !== null) {
    const parts: readonly string[] = text.split('/')
    const up = parts.lastIndexOf('..')
    if (up >= 0 || text.startsWith('/')) {
      const dest = parts.slice(up + 1).filter(p => p !== '' && p !== '.')
      if (want.length > 0 && want.every((s, k) => dest[k] === s)) return true
    }
    const next = decodeComponentOrNull(text)
    text = next === text ? null : next
  }
  return false
}

const operationReject = (read: WriteRequestReader, c: WWE, v: WWE): SurfaceReject | null => {
  const op = bindEvidence([operationRequirement(read.recorded(c), read.recorded(v))])
  if (op.bound) return null
  const unbound = evidenceBindingRejectSuffix(op) === 'operation_unbound'
  return {
    kind: 'unbound',
    code: unbound ? 'control_operation_unbound' : 'control_operation_unobserved',
  }
}
const isObservedRest = (r: RecordedRequest): boolean => {
  const op = requestOperation(r)
  return isObservedOperation(op) && op.transport === 'rest'
}

/** How `v` binds the operation of its control `c` (module doc); `dir` is the attested out-of-root sentinel directory. */
export function bindWriteSurface(
  read: WriteRequestReader,
  c: WWE,
  v: WWE,
  dir: string,
): SurfaceBinding {
  if (exchangePathname(c) === exchangePathname(v))
    return operationReject(read, c, v) ?? { kind: 'same_operation' }
  const mount = rawMount(c)
  const vs = rawSegments(v)
  const shared =
    c.method === v.method &&
    [c, v].every(x => isObservedRest(read.recorded(x))) &&
    mount.length > 0 &&
    vs.length >= mount.length + 1 &&
    mount.every((s, k) => vs[k] === s) &&
    traversesInto(vs.slice(mount.length), dir)
  return shared
    ? { kind: 'shared_rest_mount', mount }
    : { kind: 'unbound', code: 'control_surface_mismatch' }
}

/** One request position (`place`) and the value it carries. */
interface Carried {
  readonly place: string
  readonly value: string
}
const isBodyLeaf = (l: WireLeaf): boolean => l.format !== 'hdr' && l.format !== 'cookie'
/** The query and body values of a request by position; a query or body not decoded whole contributes none. */
function carriedValues(read: WriteRequestReader, ex: WWE): Carried[] {
  const query = parseQueryPairs(ex.path.split('#', 1)[0]!)
  const contentType = wireHeaderValues(ex.requestHeaders).values.get('content-type')?.[0] ?? ''
  const leaves = wholeWireLeaves(extractWireLeafSet({ body: read.bodyText(ex), contentType })) ?? []
  const seen = new Map<string, number>()
  return [
    ...(query.kind === 'parsed' ? query.pairs : []).map(([k, value]) => ({
      place: `query:${k}`,
      value,
    })),
    ...leaves.filter(isBodyLeaf).map(l => ({ place: `body:${l.path}`, value: l.value })),
  ].map(({ place, value }) => {
    const n = seen.get(place) ?? 0
    seen.set(place, n + 1)
    return { place: JSON.stringify([place, n]), value }
  })
}

/** A response leaf names `id`: its whole value, or one `/` segment of it (a `Location` / URL field). */
const names = (leafValue: string, id: string): boolean => {
  const value = leafValue.trim()
  return value === id || value.split('?', 1)[0]!.split('#', 1)[0]!.split('/').includes(id)
}
type StageReply = { readonly control: readonly WireLeaf[]; readonly variant: readonly WireLeaf[] }
/**
 * Some earlier stage handed `a` to the control chain and `b` to the variant chain on one response leaf path, and the
 * control reply does not name `b` there too (a listing that shows both chains' ids binds neither).
 */
const handedOver = (earlier: readonly StageReply[], a: string, b: string): boolean =>
  a !== '' &&
  b !== '' &&
  a !== b &&
  earlier.some(r =>
    r.control.some(
      l =>
        names(l.value, a) &&
        wireLeafValuesAt(r.variant, l.path).some(x => names(x, b)) &&
        !wireLeafValuesAt(r.control, l.path).some(x => names(x, b)),
    ),
  )

/** Why a later stage pair is not bound to its own chain, or `null` when it is (module doc). */
function laterStageReject(
  read: WriteRequestReader,
  c: WWE,
  v: WWE,
  dir: string,
  earlier: readonly StageReply[],
): SurfaceReject | null {
  const mismatch: SurfaceReject = { kind: 'unbound', code: 'control_surface_mismatch' }
  const surface = bindWriteSurface(read, c, v, dir)
  if (surface.kind === 'same_operation' && exchangeSurface(c) === exchangeSurface(v)) return null
  let carried = false
  if (surface.kind === 'unbound') {
    // Only a path that differs in handed-over ids of one route template stays bound.
    if (surface.code !== 'control_surface_mismatch') return surface
    const op = operationReject(read, c, v)
    if (op !== null) return op
    const [cs, vs] = [rawSegments(c), rawSegments(v)]
    if (cs.length !== vs.length) return mismatch
    for (const [k, seg] of vs.entries()) {
      if (seg === cs[k]) continue
      const [a, b] = [decodeComponentOrNull(cs[k]!), decodeComponentOrNull(seg)]
      if (a === null || b === null || !handedOver(earlier, a, b)) return mismatch
      carried = true
    }
  }
  if (carried) return null
  const control = new Map(carriedValues(read, c).map(x => [x.place, x.value.trim()]))
  const bound = carriedValues(read, v).some(x =>
    handedOver(earlier, control.get(x.place) ?? '', x.value.trim()),
  )
  return bound ? null : mismatch
}

/** The first stage pair the trigger leaves unbound, or `null` when every pair binds (module doc). */
export function writeTriggerReject(
  trigger: WriteTrigger,
  read: WriteRequestReader,
  dir: string,
): { readonly code: SurfaceReject['code']; readonly stage: number } | null {
  const { control, variant } = triggerStages(trigger)
  const replies: StageReply[] = []
  for (const [stage, v] of variant.entries()) {
    const c = control[stage]!
    const first = stage === 0 ? bindWriteSurface(read, c, v, dir) : null
    const reject =
      first === null
        ? laterStageReject(read, c, v, dir, replies)
        : first.kind === 'unbound'
          ? first
          : null
    if (reject !== null) return { code: reject.code, stage }
    if (stage < variant.length - 1)
      replies.push({
        control: responseWireLeaves(c).leaves,
        variant: responseWireLeaves(v).leaves,
      })
  }
  return null
}
