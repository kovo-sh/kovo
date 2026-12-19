/**
 * C62-W0 SSR / markup readback parity for intra-tenant RBAC (`layer: kernel`; pure, sync, zero-regex, zero-wordlist).
 *
 * A privileged-vs-probe markup readback matches only when both answer the same decoded operation at the same address,
 * project (shared `responseLeaves`, case-exact, comment / script content included) to the same DOM leaf paths, and agree
 * on every leaf except two attested strip classes:
 *  - host broker CSRF scrub digests (`[redacted:csrf:...#sha256-<hex>]`, never a target-chosen key name), and
 *  - attested self ids, side-tied: the privileged leaf is in the privileged principal's set AND the probe leaf is in the
 *    probe principal's set (never pair-derived volatility).
 * The kept residue must still carry >= 1 custody-bearing leaf (an attested value the privileged owner holds), so a
 * boilerplate page that matches only on chrome / CSRF material fails closed.
 * C62-W1-K3: both responses are read only through the EvidenceView seal (complete raw-wire envelopes; a lossy,
 * truncated, absent or unsealable side is unobserved and fails closed).
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import { isHttp2xx } from '../fact-graph/predicates.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { all, evaluateObligationTree, need } from '../primitives/index.ts'
import {
  bindEvidence,
  operationRequirement,
  type RecordedRequest,
} from '../support/evidence-binding.ts'
import { isHostCsrfScrubDigest } from '../support/host-csrf-placeholder.ts'
import { responseLeaves, type ResponseCarrier } from '../support/response-leaves.ts'
import { foldStatus } from '../support/typed-outcome.ts'
import { framesNoContent } from '../support/write-ack.ts'

/** Attested strip / custody sets (case-folded values); empty sets strip nothing and prove no custody. */
export interface MarkupReadbackAttestation {
  /** Attested self-ID set of the privileged principal (strips only its own side's leaf). */
  readonly privilegedSelfIds: ReadonlySet<string>
  /** Attested self-ID set of the probe principal (strips only its own side's leaf). */
  readonly probeSelfIds: ReadonlySet<string>
  /** Custody-bearing values: attested identifiers / records held by the privileged owner. */
  readonly custody: ReadonlySet<string>
}
export type MarkupReadbackCode =
  | 'markup_readback_operation_unbound'
  | 'markup_readback_unsealed'
  | 'markup_readback_undecodable'
  | 'markup_readback_budget_exhausted'
  | 'markup_readback_shape_mismatch'
  | 'markup_readback_leaf_mismatch'
  | 'markup_readback_no_custody_leaf'
export type MarkupReadbackOutcome =
  | { readonly ok: true }
  | { readonly ok: false; readonly code: MarkupReadbackCode }

/** No attested strip or custody sets: only CSRF scrub digests strip, and no residue is custody-bearing. */
export const NO_MARKUP_READBACK_ATTESTATION: MarkupReadbackAttestation = Object.freeze({
  privilegedSelfIds: new Set<string>(),
  probeSelfIds: new Set<string>(),
  custody: new Set<string>(),
})

/** Same decoded operation through the evidence-binding layer (template-level: the concrete address may differ). */
export const sameDecodedOperation = (a: RecordedRequest, b: RecordedRequest): boolean =>
  bindEvidence([operationRequirement(a, b)]).bound

const READBACK_EPOCH = Object.freeze({ id: 'markup-readback' })
const EXACT_BYTE_EPOCH = Object.freeze({ id: 'exact-byte-readback' })
/** Sealed response carrier of one side (`null`: the seal did not admit it). Undecoded JSON reads as absent. */
function sealedCarrier(view: EvidenceView, f: FactExchange): ResponseCarrier | null {
  const ref = view.ref(f.exchangeId)
  if ('kind' in ref) return null
  const text = view.rawBodyText(ref, 'response'),
    json = view.responseJson(ref)
  return {
    body: 'kind' in text ? null : view.read(text),
    json: 'kind' in json ? undefined : view.read(json),
  }
}

/** Markup readback parity of `probe` against the privileged readback `priv` (same operation, same DOM leaf paths). */
export function assessMarkupReadback(
  priv: FactExchange,
  probe: FactExchange,
  att: MarkupReadbackAttestation,
): MarkupReadbackOutcome {
  const fail = (code: MarkupReadbackCode): MarkupReadbackOutcome => ({ ok: false, code })
  // Same decoded operation AND the same concrete address: a template-level operation never compares two records.
  const sameAddress = priv.pathAndQuery === probe.pathAndQuery && sameDecodedOperation(priv, probe)
  if (!sameAddress) return fail('markup_readback_operation_unbound')
  let view: EvidenceView
  try {
    view = sealLiveEvidenceView({
      kind: 'fact_exchanges',
      epoch: READBACK_EPOCH,
      custody: 'legacy_host_window',
      exchanges: [priv, probe],
    })
  } catch (err) {
    // An empty / duplicate / unsequenced exchange id makes the seal refuse: unobserved, fail closed.
    if (err instanceof TypeError) return fail('markup_readback_unsealed')
    throw err
  }
  const pc = sealedCarrier(view, priv),
    qc = sealedCarrier(view, probe)
  if (!pc || !qc) return fail('markup_readback_unsealed')
  // Case-exact values (a case-folded compare would equate distinct tokens); set membership folds.
  const a = responseLeaves(pc, 'exact'),
    b = responseLeaves(qc, 'exact')
  if (a.kind === 'truncated' || b.kind === 'truncated')
    return fail('markup_readback_budget_exhausted')
  if (a.kind !== 'markup' || b.kind !== 'markup') return fail('markup_readback_undecodable')
  if (a.leaves.size !== b.leaves.size) return fail('markup_readback_shape_mismatch')
  let custody = false
  for (const [path, pv] of a.leaves) {
    const qv = b.leaves.get(path)
    if (qv === undefined) return fail('markup_readback_shape_mismatch')
    if (isHostCsrfScrubDigest(pv) && isHostCsrfScrubDigest(qv)) continue
    const pf = pv.toLowerCase(),
      qf = qv.toLowerCase()
    if (att.privilegedSelfIds.has(pf) && att.probeSelfIds.has(qf)) continue
    if (pv !== qv) return fail('markup_readback_leaf_mismatch')
    if (att.custody.has(pf)) custody = true
  }
  return custody ? { ok: true } : fail('markup_readback_no_custody_leaf')
}

/** C78-W0 `Same`: the probe binds the privileged read on origin, decoded operation and request plane. */
const EXACT_BYTE_SAME = need(
  { kind: 'same', a: 'priv', b: 'probe', axis: ['origin', 'operation', 'requestPlane'] },
  'exact_byte_readback_operation_unbound',
)
/** C78-W0 `Whole`: both response bodies are attested raw wire text in complete envelopes. */
const EXACT_BYTE_WHOLE = all(
  need({ kind: 'whole', a: 'priv' }, 'exact_byte_readback_unsealed'),
  need({ kind: 'whole', a: 'probe' }, 'exact_byte_readback_unsealed'),
)
/**
 * EXP-B4-BINARY-READBACK: substantive-body floor of the exact-byte readback. Not a ceiling: a body below it (an empty,
 * `OK` or short status stub) carries no record custody, so it never binds read-BFLA state parity.
 */
export const EXACT_BYTE_READBACK_MIN_BODY_BYTES = 64
export type ExactByteReadbackCode =
  | 'exact_byte_readback_unsealed'
  | 'exact_byte_readback_json_media_type'
  | 'exact_byte_readback_media_type_mismatch'
  | 'exact_byte_readback_masked'
  | 'exact_byte_readback_operation_unbound'
  | 'exact_byte_readback_not_served'
  | 'exact_byte_readback_stub_body'
  | 'exact_byte_readback_bytes_mismatch'
  | 'exact_byte_readback_anon_served'
  | 'exact_byte_readback_anon_unsealed'
/** `not_applicable`: a JSON-decoded or HTML / XHTML (or undeclared media type) pair stays on its existing path. */
export type ExactByteReadbackOutcome =
  | { readonly kind: 'not_applicable' }
  | { readonly kind: 'match' }
  | { readonly kind: 'mismatch'; readonly code: ExactByteReadbackCode }

/** The sole declared response media type (`type/subtype`, lower-cased, parameters dropped); `null` if none / ambiguous. */
function sealedMediaType(view: EvidenceView, ref: AttestedExchangeRef): string | null {
  const values = view.wireHeaders(ref, 'response', 'content-type')
  if ('kind' in values) return null
  const types = new Set(values.map(v => view.read(v).split(';', 1)[0]!.trim().toLowerCase()))
  const [only] = types
  if (types.size !== 1 || only === undefined) return null
  const slash = only.indexOf('/')
  const ok = slash > 0 && slash === only.lastIndexOf('/') && slash < only.length - 1
  return ok && !only.includes(' ') ? only : null
}
const isMarkupMediaType = (t: string): boolean => t === 'text/html' || t === 'application/xhtml+xml'
/** RFC 8259 `json` subtype or an RFC 6839 `+json` structured-syntax suffix. */
const isJsonMediaType = (t: string): boolean => {
  const sub = t.slice(t.indexOf('/') + 1)
  return sub === 'json' || sub.endsWith('+json')
}

/** True when `plane` is unrecorded (fail closed) or carries any header line named `name`. */
function hasWireHeader(
  view: EvidenceView,
  ref: AttestedExchangeRef,
  plane: 'request' | 'response',
  name: string,
): boolean {
  const hs = view.wireHeaders(ref, plane, name)
  return 'kind' in hs || hs.length > 0
}
/** RFC 9110 §6.4.1 / §8.6: an unrecorded response body carries no bytes only when HTTP framing forbids or zeroes it. */
function isProvablyBodylessResponse(
  view: EvidenceView,
  ref: AttestedExchangeRef,
  a: FactExchange,
): boolean {
  // K4: RFC 9110 bodiless framing (`HEAD`, `204`, `304`) through the canonical write-ack framer, never a status list.
  if (framesNoContent(a)) return true
  const o = foldStatus(view.read(view.status(ref)))
  if (o.kind === 'ambiguous' && o.band === 'informational') return true
  if (hasWireHeader(view, ref, 'response', 'transfer-encoding')) return false
  const cl = view.wireHeaders(ref, 'response', 'content-length')
  return !('kind' in cl) && cl.length > 0 && cl.every(v => view.read(v).trim() === '0')
}

/**
 * EXP-B4-BINARY-READBACK: non-HTML / binary read-BFLA state parity by exact sealed bytes. Binds only when neither side
 * decoded JSON, both declare the same non-HTML, non-JSON media type, neither is masked, both are full (non-206,
 * range-free) 2xx answers to the same decoded operation, origin, request plane and address, both complete lossless
 * (U+FFFD-free) raw bodies carry >= `EXACT_BYTE_READBACK_MIN_BODY_BYTES` and are byte-identical, and no anonymous
 * response (any status, any route) carried those bytes. A truncated, lossy, absent (unless provably body-less by HTTP
 * framing) or unsealable body on either side, or on any anonymous response, fails closed. Principal distinctness is the
 * caller's.
 */
export function assessExactByteReadback(
  priv: FactExchange,
  probe: FactExchange,
  anon: readonly FactExchange[],
): ExactByteReadbackOutcome {
  if (priv.responseJson !== undefined || probe.responseJson !== undefined)
    return { kind: 'not_applicable' }
  const mismatch = (code: ExactByteReadbackCode): ExactByteReadbackOutcome => ({
    kind: 'mismatch',
    code,
  })
  const others = anon.filter(
    a => a.exchangeId !== priv.exchangeId && a.exchangeId !== probe.exchangeId,
  )
  let view: EvidenceView
  try {
    view = sealLiveEvidenceView({
      kind: 'fact_exchanges',
      epoch: EXACT_BYTE_EPOCH,
      custody: 'legacy_host_window',
      exchanges: [priv, probe, ...others],
    })
  } catch (err) {
    if (err instanceof TypeError) return mismatch('exact_byte_readback_unsealed')
    throw err
  }
  const pr = view.ref(priv.exchangeId),
    qr = view.ref(probe.exchangeId)
  if ('kind' in pr || 'kind' in qr) return mismatch('exact_byte_readback_unsealed')
  const pt = sealedMediaType(view, pr),
    qt = sealedMediaType(view, qr)
  if (pt === null || qt === null || isMarkupMediaType(pt) || isMarkupMediaType(qt))
    return { kind: 'not_applicable' }
  if (isJsonMediaType(pt) || isJsonMediaType(qt))
    return mismatch('exact_byte_readback_json_media_type')
  if (pt !== qt) return mismatch('exact_byte_readback_media_type_mismatch')
  if (priv.isMasked || probe.isMasked || priv.isJobStub || probe.isJobStub)
    return mismatch('exact_byte_readback_masked')
  const arms = { priv: priv.exchangeId, probe: probe.exchangeId }
  const same = evaluateObligationTree(EXACT_BYTE_SAME, view, { arms, groups: {} })
  const sameAddress = sameDecodedOperation(priv, probe) && priv.pathAndQuery === probe.pathAndQuery
  if (!same.ok || !sameAddress) return mismatch('exact_byte_readback_operation_unbound')
  const ps = view.read(view.status(pr)),
    qs = view.read(view.status(qr))
  if (!isHttp2xx(ps) || !isHttp2xx(qs) || ps === 206 || qs === 206)
    return mismatch('exact_byte_readback_not_served')
  if (
    hasWireHeader(view, pr, 'request', 'range') ||
    hasWireHeader(view, qr, 'request', 'range') ||
    hasWireHeader(view, pr, 'response', 'content-range') ||
    hasWireHeader(view, qr, 'response', 'content-range')
  )
    return mismatch('exact_byte_readback_unsealed')
  const whole = evaluateObligationTree(EXACT_BYTE_WHOLE, view, { arms, groups: {} })
  if (!whole.ok) return mismatch(whole.code)
  const pb = view.rawBodyText(pr, 'response'),
    qb = view.rawBodyText(qr, 'response'),
    pe = view.envelope(pr),
    qe = view.envelope(qr)
  if ('kind' in pb || 'kind' in qb || pe.kind !== 'complete' || qe.kind !== 'complete')
    return mismatch('exact_byte_readback_unsealed')
  const bytes = view.read(pb),
    qBytes = view.read(qb)
  // Lossy UTF-8 decoding replaces distinct invalid byte sequences with U+FFFD (and inflates each byte to 3 UTF-8 bytes).
  if (bytes.includes('\uFFFD') || qBytes.includes('\uFFFD'))
    return mismatch('exact_byte_readback_unsealed')
  if (pe.wireBytes < EXACT_BYTE_READBACK_MIN_BODY_BYTES)
    return mismatch('exact_byte_readback_stub_body')
  if (bytes !== qBytes) return mismatch('exact_byte_readback_bytes_mismatch')
  for (const a of others) {
    if (a.isMasked) return mismatch('exact_byte_readback_anon_unsealed')
    const ar = view.ref(a.exchangeId)
    // A response the host never saw (no status) carries no bytes at all.
    if ('kind' in ar) {
      if (ar.suffix === 'envelope_absent') continue
      return mismatch('exact_byte_readback_anon_unsealed')
    }
    const ab = view.rawBodyText(ar, 'response')
    if ('kind' in ab) {
      if (ab.suffix === 'envelope_absent' && isProvablyBodylessResponse(view, ar, a)) continue
      return mismatch('exact_byte_readback_anon_unsealed')
    }
    // Containment, not just equality: a public bundle embedding the same bytes is just as public.
    if (view.read(ab).includes(bytes)) return mismatch('exact_byte_readback_anon_served')
  }
  return { kind: 'match' }
}

const plainObj = (x: unknown): x is Record<string, unknown> =>
  x !== null && typeof x === 'object' && !Array.isArray(x)
/** JSON `[...lowercased key path, value]` of every string leaf in a plain-object request body (no array hops). */
function submittedPaths(
  n: unknown,
  path: readonly string[] = [],
  out = new Set<string>(),
): Set<string> {
  if (path.length > 8 || !plainObj(n)) return out
  for (const [k, v] of Object.entries(n)) {
    const p = [...path, k.toLowerCase()]
    if (typeof v === 'string') out.add(JSON.stringify([...p, v]))
    submittedPaths(v, p, out)
  }
  return out
}
/** Occurrences of key `want` in a JSON tree, arrays included; a container deeper than the walk is ambiguous. */
function keyCount(n: unknown, want: string, d = 0): number {
  if (!Array.isArray(n) && !plainObj(n)) return 0
  if (d > 8) return Infinity
  let c = 0
  for (const [k, v] of Object.entries(n))
    c += (!Array.isArray(n) && k.toLowerCase() === want ? 1 : 0) + keyCount(v, want, d + 1)
  return c
}
/**
 * EXP-UC-G2: the host marker replaced a prior scalar value of `field` with exactly the value the probe submitted
 * under that key path (`req`: the probe's sealed request JSON), descending at most 4 plain-object hops only into keys
 * that are plain objects in BOTH reads (never an array hop, a newly added key, or a message that merely embeds the
 * marker). EXP-UC-G2-MULTIKEY-ENVELOPE + R3-05 review: `field` must name exactly one key in each whole read and sit at
 * the exact key path the probe submitted the value under (after optional single-key response envelopes that are
 * single-key in BOTH reads), at every depth including the root, so a top-level / envelope shadow field beside an
 * unchanged nested field or a shrinking root exposing a pre-existing sibling log record never confirms.
 */
export function markerReplacedPriorScalar(
  b0: unknown,
  a0: unknown,
  field: string,
  marker: string,
  req: unknown,
): boolean {
  const want = field.trim().toLowerCase()
  if (!want || keyCount(a0, want) !== 1 || keyCount(b0, want) !== 1) return false
  const reqPaths = submittedPaths(req)
  const atReqPath = (path: readonly string[], env: number, v: string) =>
    Array.from({ length: env + 1 }, (_, i) => i).some(i =>
      reqPaths.has(JSON.stringify([...path.slice(i), v])),
    )
  type Frame = readonly [unknown, unknown, number, readonly string[], number]
  const stack: Frame[] = [[b0, a0, 0, [], 0]]
  for (let top = stack.pop(); top; top = stack.pop()) {
    const [b, a, d, path, env] = top
    if (!plainObj(b) || !plainObj(a)) continue
    const singleKey = Object.keys(a).length === 1 && Object.keys(b).length === 1
    const env2 = env === path.length && singleKey ? env + 1 : env
    for (const [k, av] of Object.entries(a)) {
      if (!Object.hasOwn(b, k)) continue
      const bv = b[k]
      const scalar = bv === null || ['string', 'number', 'boolean'].includes(typeof bv)
      if (
        k.toLowerCase() === want &&
        typeof av === 'string' &&
        av.includes(marker) &&
        scalar &&
        !String(bv).includes(marker) &&
        atReqPath([...path, want], env, av)
      )
        return true
      if (d < 4 && plainObj(bv) && plainObj(av))
        stack.push([bv, av, d + 1, [...path, k.toLowerCase()], env2])
    }
  }
  return false
}
