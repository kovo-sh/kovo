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
 * WRU-K4b: the K3 field-only PATCH parity (with main's BLK-P1 privilege key/value floor, the one legacy wordlist here)
 * and the C20-M1 non-self lattice subject moved verbatim from the deleted `oracles/intra-tenant-rbac-helpers.ts`.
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
import { USER_AGENT_BASELINE_REQUEST_HEADERS } from '../../core/http/credential-headers.ts'
import { isHostCsrfScrubDigest } from '../support/host-csrf-placeholder.ts'
import { responseLeaves, type ResponseCarrier } from '../support/response-leaves.ts'
import { foldStatus } from '../support/typed-outcome.ts'
import { framesNoContent } from '../support/write-ack.ts'
import {
  hasReflectionInRequest,
  hasSubstantiveJson,
  isObjectIdKey,
  isSubstantiveSuccess,
} from '../fact-graph/predicates.ts'
import { canonicalizeReflectionText } from '../fact-graph/text-codecs.ts'
import { leafVisitor, walkJsonBounded } from './bounded-json-walk.ts'
import { isHostMarkerToken, ownerCreateMints, ownerMarkupCustody } from './collection-membership.ts'
import { repeatsJsonKey } from './json-leaves.ts'
import type { PrincipalRelation } from './rbac-markup-readback.ts'
import { exchangeAuthHeaderPredicate, principalCredParity } from './request-credentials.ts'
import { type FactCustodyView, sealFactCustodyView } from './scoped-capability-lattice.ts'
import {
  asPlainObject,
  type CallerCalibration,
  custodyResponseHdrs,
  jsonDiffPaths,
  NO_CALIBRATION,
  pruneCalibrated,
  sealedRequest,
  sealedRequestJson,
  withinCalibration,
} from './rbac-wire-premise-kit.ts'
import {
  jsonLeafDiffPaths,
  losslessJson,
  type ValidatedPremiseCalibrationResult,
  valueAt as jsonValueAt,
} from './rbac-wire-visibility-calibration.ts'
import { normStr } from './tenant-identity.ts'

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
  // A repeated JSON key (two readings) is never re-read as markup or text: the carrier is unseen.
  if ('kind' in json && json.kind === 'contradicted') return null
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

/* Read-BFLA wire parity (request tokens, owner-minted markup custody, parity arms) over the readback assessors. */
/**
 * C20-M1 R3-05: whole path segments, query values, JSON leaves and decoded args (form body via the shared codec),
 * case-folded; never a header or a raw substring. BH78: `null` (unknown) when a body decodes through neither carrier.
 * BH78 R3-05 review: each token is also kept trimmed (callers compare `normStr` ids, so a padded own id is still self),
 * and a walk exhausted by depth is `null` (a hidden deep leaf could name self).
 */
export function requestTokens(pf: FactExchange): Set<string> | null {
  // C60: a lossy, unobservable or repeated-key body may name any id (unknown); see `sealedRequest`.
  const body = sealedRequest(pf)
  if (body.kind === 'lossy' || body.kind === 'unobserved') return null
  const json = body.kind === 'wire' ? body.json : undefined
  if (body.kind === 'wire' && json === undefined && body.text.trim() && !pf.decodeSucceeded)
    return null
  const out = new Set<string>(),
    raw = pf.pathAndQuery.split('#')[0] ?? '',
    qi = raw.indexOf('?')
  const add = (v: string): void => {
    const l = v.toLowerCase()
    out.add(l)
    out.add(l.trim())
  }
  for (const seg of (qi >= 0 ? raw.slice(0, qi) : raw).split('/')) {
    let d = seg
    try {
      d = decodeURIComponent(seg)
    } catch {
      d = seg
    }
    add(d)
  }
  if (qi >= 0) for (const [, v] of new URLSearchParams(raw.slice(qi + 1))) add(v)
  let exhausted = false
  const walk = (n: unknown, depth: number): void => {
    if (n === null || n === undefined) return
    if (depth > 8) exhausted = true
    else if (typeof n === 'string' || typeof n === 'number') add(String(n))
    else if (typeof n === 'object')
      for (const v of Object.values(n as Record<string, unknown>)) walk(v, depth + 1)
  }
  walk(json, 0)
  walk(pf.args, 0)
  return exhausted ? null : out
}
/**
 * N3 + R3-05 K5: read-BFLA privileged-vs-probe state match. JSON: every differing path lies in the empirical caller
 * calibration `dcal` (`D_cal`; empty: exact equality) and the probe keeps substantive JSON outside `D_cal`; no key-name
 * stripping. C62: markup goes through the SSR readback parity (`assessMarkupReadback`), never raw text equality; only
 * host CSRF digests strip. C68-W2-K2: the custody-bearing leaf must be in `custody` (`ownerMintedCustody`); the
 * unattested default proves no markup custody (fail closed).
 */
export function readBflaStatesMatch(
  privFact: FactExchange,
  probeFact: FactExchange,
  custody: ReadonlySet<string> = NO_MARKUP_READBACK_ATTESTATION.custody,
  dcal: CallerCalibration = NO_CALIBRATION,
): boolean {
  if (privFact.responseJson !== undefined && probeFact.responseJson !== undefined) {
    const diff = jsonDiffPaths(privFact.responseJson, probeFact.responseJson)
    return (
      diff !== null &&
      diff.every(p => withinCalibration(p, dcal)) &&
      hasSubstantiveJson(pruneCalibrated(probeFact.responseJson, dcal))
    )
  }
  if (privFact.responseJson !== undefined || probeFact.responseJson !== undefined) return false
  const att = { ...NO_MARKUP_READBACK_ATTESTATION, custody }
  return assessMarkupReadback(privFact, probeFact, att).ok
}
const hasRedirectHeader = (f: FactExchange): boolean =>
  Boolean(
    (f.responseHeaders['location'] ?? '').trim() ||
    (f.responseHeaders['x-nextjs-redirect'] ?? '').trim() ||
    (f.responseHeaders['x-action-redirect'] ?? '').trim(),
  )
const isCustodyWordCode = (c: number): boolean => (c >= 48 && c <= 57) || (c >= 97 && c <= 122)
function carriesCustodyToken(s: string, v: string): boolean {
  const vl = isCustodyWordCode(v.charCodeAt(0)),
    vr = isCustodyWordCode(v.charCodeAt(v.length - 1))
  for (let i = s.indexOf(v); i >= 0; i = s.indexOf(v, i + 1)) {
    const j = i + v.length
    if (
      (!vl || i === 0 || !isCustodyWordCode(s.charCodeAt(i - 1))) &&
      (!vr || j >= s.length || !isCustodyWordCode(s.charCodeAt(j)))
    )
      return true
  }
  return false
}
/** Push folded JSON object keys into `out`; `false` when the walk exhausts the registered node/depth budget. */
function collectJsonKeys(root: unknown, out: string[]): boolean {
  if (root === undefined || root === null) return true
  const walk = walkJsonBounded(
    root,
    leafVisitor(() => {}, {
      onEntry: k => {
        if (k) out.push(k.toLowerCase())
        return 'descend'
      },
    }),
  )
  return walk.kind === 'complete'
}
/** Request reflection across all lengths (covers 2..3-char ids in non-auth headers / path / sealed body too). */
function requestReflectsCustody(view: FactCustodyView, g: FactExchange, v: string): boolean {
  if (hasReflectionInRequest(g, v)) return true
  const body = view.requestPayload(g)
  if (body.kind === 'lossy' || body.kind === 'unobserved') return true
  if (v.length >= 4) return false
  const isAuth = exchangeAuthHeaderPredicate(g)
  const raw = [
    g.pathAndQuery,
    body.kind === 'wire' ? body.text : '',
    ...Object.entries(g.requestHeaders)
      .filter(([k]) => !isAuth(k))
      .map(([, hv]) => hv),
  ]
    .join('\n')
    .toLowerCase()
  return carriesCustodyToken(raw, v)
}
/** C68-W2-K2: markup custody of the `owner` vs `probe` readback (`ownerMarkupCustody` over host-sealed readers). */
export const ownerMintedCustody = (
  graph: readonly FactExchange[],
  owner: FactExchange,
  probe: FactExchange,
): ReadonlySet<string> => {
  const view = sealFactCustodyView(graph)
  if (!view) return new Set()
  const isProbeSide = (g: FactExchange): boolean =>
    g.canonicalActor === probe.canonicalActor || sameCredKey(g, probe)
  const isOwn = (g: FactExchange): boolean =>
    !g.isAnonymous &&
    g.canonicalActor === owner.canonicalActor &&
    g.tenant === owner.tenant &&
    !isProbeSide(g)
  const isServedWrite = (g: FactExchange): boolean =>
    g.origin === owner.origin &&
    !hasRedirectHeader(g) &&
    !g.isReadOperation &&
    isSubstantiveSuccess(g)
  const sealedJson = (g: FactExchange): unknown => {
    const body = view.responseText(g)
    return body !== null && !repeatsJsonKey(body) ? g.responseJson : undefined
  }
  const raw = ownerMarkupCustody(graph, owner, probe, {
    requestTokens,
    servedWrite: isServedWrite,
    okWrite: g =>
      g.origin === owner.origin &&
      !hasRedirectHeader(g) &&
      !g.isReadOperation &&
      isHttp2xx(g.status) &&
      g.semanticOutcome === 'ok' &&
      !g.hasTypedDenialError &&
      !g.isMasked &&
      !g.isJobStub,
    response: g => ({ body: null, json: sealedJson(g) }),
    probeSide: isProbeSide,
    precedesProbe: g => view.before(g, probe),
    seenCarrier: g => {
      const body = view.responseText(g)
      return body === null ? null : { body, json: g.responseJson }
    },
    isIdKey: isObjectIdKey,
  })
  if (raw.size === 0) return raw
  // pmr-aa30899406ea + R3-05 review: every non-owner principal's sightings veto custody; no role-name ranking decides
  // who is exempt, duplicate-key JSON responses fail closed, and JSON object keys + encoded bodies/headers count as seen.
  const peerSeen: string[] = []
  for (const g of graph) {
    if (g === probe || isOwn(g)) continue
    const hdrs = custodyResponseHdrs(g)
    if (hdrs) peerSeen.push(hdrs, canonicalizeReflectionText(hdrs).text.toLowerCase())
    const body = view.responseText(g)
    if (body === null || repeatsJsonKey(body)) return new Set()
    const l = responseLeaves({ body, json: g.responseJson }, 'folded')
    if (l.kind === 'truncated' || !collectJsonKeys(g.responseJson, peerSeen)) return new Set()
    if (body) peerSeen.push(body.toLowerCase(), canonicalizeReflectionText(body).text.toLowerCase())
    if (l.kind !== 'undecodable') peerSeen.push(...l.leaves.values())
  }
  const nonOwn = graph.filter(g => !isOwn(g))
  const ownWrites = graph.filter(g => isOwn(g) && view.before(g, probe) && isServedWrite(g))
  const namesValue = (f: FactExchange, v: string): boolean => {
    const toks = requestTokens(f)
    if (!toks || toks.has(v) || f.objectIds.some(o => o.toLowerCase() === v)) return true
    const hdrs = custodyResponseHdrs(f)
    if (hdrs.includes(v) || canonicalizeReflectionText(hdrs).text.toLowerCase().includes(v))
      return true
    const body = view.responseText(f)
    if (body === null || repeatsJsonKey(body)) return true
    if (
      body.toLowerCase().includes(v) ||
      canonicalizeReflectionText(body).text.toLowerCase().includes(v)
    )
      return true
    const keys: string[] = []
    if (!collectJsonKeys(f.responseJson, keys) || keys.some(k => k.includes(v))) return true
    const l = responseLeaves({ body, json: f.responseJson }, 'folded')
    return (
      l.kind === 'truncated' ||
      (l.kind !== 'undecodable' && [...l.leaves.values()].some(x => x.includes(v)))
    )
  }
  const causallyMinted = (v: string): boolean =>
    ownWrites.some(
      w =>
        !requestReflectsCustody(view, w, v) &&
        ownerCreateMints(
          [{ response: { body: null, json: sealedJson(w) }, requested: requestTokens(w) }],
          isObjectIdKey,
        ).has(v) &&
        graph.every(f => f === w || view.before(w, f) || !namesValue(f, v)),
    )
  const out = new Set<string>()
  for (const v of raw) {
    const marker = isHostMarkerToken(v)
    if (
      peerSeen.some(s => s.includes(v)) ||
      nonOwn.some(g => (marker || !view.before(probe, g)) && requestReflectsCustody(view, g, v)) ||
      (!marker && !causallyMinted(v))
    )
      continue
    out.add(v)
  }
  return out
}
const sameCredKey = (a: FactExchange, b: FactExchange): boolean =>
  principalCredParity(a, b) === 'same'
/**
 * EXP-B4-BINARY-READBACK: the main read-BFLA state parity. A declared non-HTML, non-JSON pair (PDF, CSV, image, octet
 * stream) binds only by exact sealed bytes between provably distinct principals (`binaryPrincipalsDistinct`: host
 * broker fingerprints joined with a `distinct` or scrubbed `none` principal credential plane, never an `unknown` one),
 * disjoint from every unattributed / anonymous response in `graph` (`assessExactByteReadback`);
 * every other pair keeps `readBflaStatesMatch` under `dcal`
 * (`validatedPremiseCalibration`, never one rebuilt here for the pair).
 */
export function readBflaReadbackParity(
  privFact: FactExchange,
  probeFact: FactExchange,
  graph: readonly FactExchange[],
  dcal: CallerCalibration,
  principals: PrincipalRelation,
): boolean {
  return readBflaParityArm(privFact, probeFact, graph, dcal, principals) !== 'mismatch'
}
/**
 * DJ-SDR S1 Gate 2: the `visibility_item_collection_parity` leaf-diff read parity under the premise's single-source
 * leaf `D_cal` (`deriveVisibilityCalibration`): both whole bodies decode losslessly (never `responseJson`), every
 * leaf-granular difference lies in the body calibration, and the probe keeps substantive JSON outside it, body-wide and
 * at its `R` row (outside the row calibration).
 */
export function readVisibilityLeafParity(
  privFact: FactExchange,
  probeFact: FactExchange,
  graph: readonly FactExchange[],
  cal: Extract<ValidatedPremiseCalibrationResult, { diff: 'leaf' }>,
): boolean {
  const v = sealFactCustodyView(graph)
  const pj = v ? losslessJson(privFact, v) : undefined,
    qj = v ? losslessJson(probeFact, v) : undefined
  if (pj === undefined || qj === undefined) return false
  const diff = jsonLeafDiffPaths(pj, qj),
    row = jsonValueAt(qj, cal.rowPath)
  return (
    diff !== null &&
    diff.every(p => withinCalibration(p, cal.dcal)) &&
    hasSubstantiveJson(pruneCalibrated(qj, cal.dcal)) &&
    row !== undefined &&
    hasSubstantiveJson(pruneCalibrated(row, cal.rowCalibration))
  )
}
/**
 * C88-W0-K1: which read-BFLA parity arm bound the pair (`binary`: exact sealed bytes; `structured`: JSON / markup
 * `readBflaStatesMatch`), or `mismatch`. A `binary` match carries no leaf-level custody: callers that need custody
 * (the parent-entity read gate) must prove it over the bytes themselves.
 */
export function readBflaParityArm(
  privFact: FactExchange,
  probeFact: FactExchange,
  graph: readonly FactExchange[],
  dcal: CallerCalibration,
  principals: PrincipalRelation,
): 'binary' | 'structured' | 'mismatch' {
  const anon = graph.filter(f => f.isAnonymous || f.canonicalActor === null || f.tenant === null)
  const bin = assessExactByteReadback(privFact, probeFact, anon)
  if (bin.kind === 'not_applicable')
    return readBflaStatesMatch(
      privFact,
      probeFact,
      ownerMintedCustody(graph, privFact, probeFact),
      dcal,
    )
      ? 'structured'
      : 'mismatch'
  return bin.kind === 'match' &&
    binaryPrincipalsDistinct(privFact, probeFact, principals) &&
    !(privFact.canonicalActor && privFact.canonicalActor === probeFact.canonicalActor)
    ? 'binary'
    : 'mismatch'
}

/**
 * R3-05 P0 3027895eb7: the binary arm's distinct-principal premise. `principals.distinct` must hold, and the principal
 * credential plane must itself be `distinct` or absent on both sides (`none` with no projected custody: a scrubbed /
 * pre-custody header plane, where only the recorded host fingerprints isolate; projected custody with zero atoms is
 * broker-attested anonymous wire on both hops and never isolates). An `unknown` plane (one-sided custody, or keyed custody sharing a
 * credential atom beside an ambient one) never binds by fingerprints: the broker fingerprint covers every jar atom,
 * so one shared session plus one ambient cookie still records two differing fingerprints.
 */
function binaryPrincipalsDistinct(
  privFact: FactExchange,
  probeFact: FactExchange,
  principals: PrincipalRelation,
): boolean {
  const parity = principalCredParity(privFact, probeFact)
  // Review: `none` isolates only on the scrubbed header plane; projected custody with zero atoms is anonymous wire.
  const scrubbed =
    parity === 'none' && privFact.wireAuthCustody === null && probeFact.wireAuthCustody === null
  return (parity === 'distinct' || scrubbed) && principals.distinct(privFact, probeFact)
}

/* K3 field-only PATCH parity + C20-M1 non-self lattice subject (moved from `oracles/intra-tenant-rbac-helpers.ts`). */
// BLK-P1 R3-05: main's privilege key/value floor stays under the structural parity (parity may only add).
const FORBIDDEN_PATCH_KEY_RE =
  /(?:role|perm|admin|owner|priv|scope|grant|acl|access|capab|rank|level|authority|staff|super|root|entitl|policy|member_?type|group)/i
const PRIV_WORD_RE =
  /(?:^|[^a-z])(?:admin|administrator|owner|super_?admin|org_?admin|root|sys_?admin|sysadmin|staff|operator|privileg\w*|role|perm\w*)(?:$|[^a-z])/i
const isPrivKey = (k: string): boolean => FORBIDDEN_PATCH_KEY_RE.test(k) || PRIV_WORD_RE.test(k)
const isPrivText = (v: string): boolean => PRIV_WORD_RE.test(v)
// @syntactic-regex: wire-grammar
const SAFE_REQ_HDRS: ReadonlySet<string> = new Set([
  ...USER_AGENT_BASELINE_REQUEST_HEADERS,
  'authorization',
  'cookie',
  'content-type',
  'content-length',
  'if-match',
  'if-none-match',
  'x-request-id',
  'x-csrf-token',
  'x-xsrf-token',
])
/** The probe exchange's request method (the only field the PATCH parity reads off the transcript exchange). */
type MethodOf = { readonly method: string }

/**
 * C20-M1 R3-05: a sibling lattice subject is id-shaped, token-bound in the probe request, and provably not the actor: a
 * host-attested actor subject must differ and stay unnamed (self-service `/users/<own-id>/...` and `me`/`self` aliases fail).
 */
export function isNonSelfLatticeSubject(
  pf: FactExchange,
  target: unknown,
  actor: unknown,
): boolean {
  const t = normStr(typeof target === 'string' ? target : null),
    a = normStr(typeof actor === 'string' ? actor : null)
  if (
    t.length < 3 ||
    a.length < 3 ||
    t === a ||
    t === normStr(pf.canonicalActor) ||
    !(/\d/.test(t) || t.length >= 16)
  )
    return false
  const toks = requestTokens(pf)
  return !!toks && toks.has(t) && !toks.has(a)
}
type FieldWrite = readonly [readonly string[], string]
/** Flat string field writes of a plain-object body; `false` on any non-string leaf, array, or over-depth node. */
function fieldWrites(n: unknown, at: readonly string[], out: FieldWrite[], d: number): boolean {
  if (typeof n === 'string') {
    out.push([at, n])
    return true
  }
  if (d > 8 || !n || typeof n !== 'object' || Array.isArray(n)) return false
  return Object.entries(n as Record<string, unknown>).every(([k, v]) =>
    fieldWrites(v, [...at, k], out, d + 1),
  )
}
const valueAt = (n: unknown, path: readonly string[]): unknown =>
  path.reduce<unknown>(
    (o, k) =>
      o && typeof o === 'object' && !Array.isArray(o)
        ? (o as Record<string, unknown>)[k]
        : undefined,
    n,
  )
const foldKey = (k: string): string => k.toLowerCase().replace(/[^a-z0-9]/g, '')
function jsonKeys(n: unknown, out: Set<string>, d = 0): Set<string> {
  if (d > 8 || !n || typeof n !== 'object') return out
  for (const [k, v] of Object.entries(n as Record<string, unknown>)) {
    if (!Array.isArray(n)) out.add(foldKey(k))
    jsonKeys(v, out, d + 1)
  }
  return out
}
/**
 * Field-only PATCH shape: query-free, plain-object string writes, each echoed verbatim by its own response. C60: the
 * query and body are read from the sealed wire of `f` (built from `ex`, whose query is merged into `f.pathAndQuery`);
 * a lossy, unobservable or repeated-key body has no observed writes.
 */
export function fieldOnlyPatchWrites(ex: MethodOf, f: FactExchange): readonly FieldWrite[] | null {
  if (ex.method.toUpperCase() !== 'PATCH' || f.pathAndQuery.includes('?')) return null
  const body = asPlainObject(sealedRequestJson(f)?.json),
    out: FieldWrite[] = []
  if (!body || !fieldWrites(body, [], out, 0)) return null
  return out.every(([p, v]) => valueAt(f.responseJson, p) === v) ? out : null
}
/**
 * K3 structural PATCH parity: a PATCH readback is benign only when it is a field-only write disjoint from the probe's
 * write surface (no key the probe wrote or the readback field, no value token the probe carried) and sends no
 * non-protocol request header the probe did not send with the same value; privilege-named keys/values never pass.
 */
export function isBenignFieldOnlyPatch(
  ex: MethodOf,
  f: FactExchange,
  probe: FactExchange,
  readField: string,
): boolean {
  const writes = fieldOnlyPatchWrites(ex, f)
  const probeBody = sealedRequestJson(probe)
  if (!writes || !probeBody) return false
  const keys = jsonKeys(probeBody.json, new Set([foldKey(readField)])),
    toks = requestTokens(probe)
  if (!toks) return false
  const bad = (p: readonly string[], v: string) =>
    p.some(k => isPrivKey(k) || keys.has(foldKey(k))) || isPrivText(v) || toks.has(v.toLowerCase())
  if (writes.some(([p, v]) => bad(p, v))) return false
  return Object.entries(f.requestHeaders).every(
    ([k, v]) =>
      SAFE_REQ_HDRS.has(k.toLowerCase()) ||
      (probe.requestHeaders[k] === v && !isPrivKey(k) && !isPrivText(v)),
  )
}
/** K3 PATCH parity (subject-bound stage): every write edits a field already observed as a string on a witness response. */
export function editsObservedFields(
  ex: MethodOf,
  f: FactExchange,
  witnesses: readonly FactExchange[],
): boolean {
  const writes = fieldOnlyPatchWrites(ex, f) ?? []
  return writes.every(([p]) => witnesses.some(w => typeof valueAt(w.responseJson, p) === 'string'))
}
