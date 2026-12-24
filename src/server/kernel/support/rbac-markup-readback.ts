/**
 * Reader isolation and the server-rendered (markup) readback rule for intra-tenant RBAC (`layer: kernel`; pure, sync).
 *
 * A JSON readback binds the probe's host marker to a decoded response key. A readback with no decoded JSON on either
 * side (a server-rendered page) binds the marker to nothing, so it is never observed, and it is never refuted either
 * (`markup_unbound`, an inconclusive reject: pmr-59b3c9f2a1b5). DJ7-S3: a page's embedded JSON (`storeJsonOf`) only
 * locates the readback field: it is never shown to be the page's record, so it never binds the marker either. R3-05
 * (`kernel-r305-fix-p0-kernel-r3-4c043473bbdf-p0-9468a8d24d`, `-b14a997312`, `-f4745ad722`): a refused write (no
 * durable state change) renders wire-identically to a committed one as a last-attempt notice that showed the
 * control's value before (in place), an activity log listing the control's write beside the refused attempt (sibling
 * row), or an attempt log that is the sole verbatim slot while the record renders the committed value transformed.
 * A page read in the prober's own session can also echo the refused submission (flash, sticky form) with no durable
 * write: the same unbound outcome.
 */
import type { FactCustodyView } from '../evidence-view/custody-view.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { sealedResponseJsonReadings } from './principal-planes.ts'
import { storeJsonOf } from './html-store-readback.ts'
import { hasFieldWithMarker } from './rbac-probe-marker.ts'
import {
  credentialHeaderEntries,
  principalCredIdentity,
  principalCredParity,
} from './request-credentials.ts'
import { isAnonExchange, normStr, type TenantActor } from './tenant-identity.ts'

/** A sealed exchange's actor: persona, tenant, role and the host-recorded credential fingerprint. */
type ReaderActor = TenantActor & { readonly credentialFingerprint?: string | null }

/**
 * `x` (sealed as `f`) and `y` (sealed as `g`) are provably distinct principals: any proven sameness (an equal host
 * credential fingerprint, or a `same` principal credential, sealed broker custody first) vetoes; otherwise both host
 * fingerprints are recorded and differ, or the principal credentials are provably `distinct`. A scrubbed header plane
 * (`none`), masked or one-sided credential and a missing fingerprint prove nothing, so they never isolate.
 * c60-1b9cb7045d: the host fingerprint salts the persona label, so one credential sent under two labels fingerprints
 * apart. Two keyed credential planes of one kind (both sealed custody or both header) that parity leaves `unknown`
 * share an observed credential value (or contrast unreadably): differing fingerprints then prove only two labels,
 * unless the host vault attests the two principals apart (`vaultAttestsDistinct`).
 */
export function principalsProvablyDistinct(
  x: ReaderActor,
  f: FactExchange,
  y: ReaderActor,
  g: FactExchange,
): boolean {
  const xfp = normStr(x.credentialFingerprint),
    yfp = normStr(y.credentialFingerprint),
    parity = principalCredParity(f, g)
  if ((xfp && xfp === yfp) || parity === 'same') return false
  if (parity === 'distinct') return true
  return (
    xfp !== '' &&
    yfp !== '' &&
    !(parity === 'unknown' && keyedOnOnePlane(f, g) && !vaultAttestsDistinct(f, g))
  )
}
/** Both sides keyed on one credential plane (sealed custody atoms, or the request header plane). */
const keyedOnOnePlane = (f: FactExchange, g: FactExchange): boolean =>
  (f.wireAuthCustody === null) === (g.wireAuthCustody === null) &&
  principalCredIdentity(f).kind === 'key' &&
  principalCredIdentity(g).kind === 'key'
/**
 * QA p1-18: sealed broker custody binds each hop to a different persona (`hostPersonaBinding`) whose vault put its own
 * credential on its own wire and never on the other's, so the atom value both wires share (an ambient jar cookie such as
 * a locale) is not a persona credential. A liveness-ablated hop (persona deliberately degraded) or a caller-supplied
 * credential header on either recorded request plane (a self-minted token that may authenticate instead of the vault's)
 * attests nothing, and the header plane alone never says which value is the session.
 */
function vaultAttestsDistinct(f: FactExchange, g: FactExchange): boolean {
  const [cf, cg] = [f.wireAuthCustody, g.wireAuthCustody]
  if (
    cf === null ||
    cg === null ||
    cf.livenessAblatedAtomHmac !== null ||
    cg.livenessAblatedAtomHmac !== null
  )
    return false
  const [bf, bg] = [cf.hostPersonaBinding, cg.hostPersonaBinding]
  if (bf.kind !== 'persona' || bg.kind !== 'persona' || bf.personaHandle === bg.personaHandle)
    return false
  if (credentialHeaderEntries(f).length > 0 || credentialHeaderEntries(g).length > 0) return false
  const [wf, wg] = [cf, cg].map(c => new Set<string>(c.wireCredentialAtoms.map(a => a.valueHmac)))
  const [vf, vg] = [bf.atomHmacs.filter(h => wf!.has(h)), bg.atomHmacs.filter(h => wg!.has(h))]
  return vf.length > 0 && vg.length > 0 && !vf.some(h => wg!.has(h)) && !vg.some(h => wf!.has(h))
}
/** Proven principal sameness / distinctness between two sealed facts (never defaulted from an absent plane). */
export interface PrincipalRelation {
  readonly same: (f: FactExchange, g: FactExchange) => boolean
  readonly distinct: (f: FactExchange, g: FactExchange) => boolean
}

/**
 * R3-05: `x` (sealed as `f`) is read by a named non-anonymous principal other than the prober `probe` (sealed as `pf`):
 * a distinct persona that is a provably distinct principal (`principalsProvablyDistinct`). A readback by such a reader
 * sees only committed shared state, never a session-scoped echo of the probe's own submission (flash, sticky form,
 * draft / old-input stash, per-session cache).
 */
export function readerIsolatedFromProber(
  x: ReaderActor,
  f: FactExchange,
  probe: ReaderActor,
  pf: FactExchange,
): boolean {
  const xp = normStr(x.actorPersona)
  return (
    !isAnonExchange(x) &&
    !!xp &&
    xp !== normStr(probe.actorPersona) &&
    principalsProvablyDistinct(x, f, probe, pf)
  )
}

/**
 * The closed outcome of a marker readback pair (`before`, `after`). `observed`: the decoded JSON `field` carries the
 * marker after and not before. `json_marker_absent`: a native decoded JSON readback pair that does not show it, which is
 * counter-evidence the write committed (a refutation). `markup_unbound`: either read did not decode as native JSON on
 * both sides (a server-rendered or binary page, a body that only failed to decode, a mixed codec pair, or an embedded
 * page reading). That is ambiguity, never a refutation: the kernel did not judge the write, whichever session read the
 * page (pmr-59b3c9f2a1b5). R305-ITR-MARKER-ONE-BINDING: a decoded before-read never turns an undecoded after-read into
 * counter-evidence.
 */
export type MarkerReadbackOutcome = 'observed' | 'json_marker_absent' | 'markup_unbound'

/**
 * SV05 (DJ7-S3): how a sealed readback shows its JSON. `native`: the fact's own decoded JSON body. `embedded`: a
 * complete `text/html` page whose unique-key embedded JSON documents (`storeJsonOf`: `<script>` bodies outside
 * `<template>` and decoded attribute values, keyed `#<n>`; a sole document unwrapped) decode. An embedded reading only
 * locates the readback field; it never binds the marker to the probed record (`markerReadbackOutcome`).
 * `unbound`: anything else (no embedded document, an ambiguous or over-ceiling document, a non-HTML, cut, lossy or
 * unsealed body), which binds no record.
 */
export type MarkerReading =
  | { readonly kind: 'native'; readonly json: unknown }
  | { readonly kind: 'embedded'; readonly json: unknown }
  | { readonly kind: 'unbound' }

const UNBOUND: MarkerReading = Object.freeze({ kind: 'unbound' })

/**
 * `f`'s native JSON over its sealed readings ({@link sealedResponseJsonReadings}): `none` when no reading holds JSON,
 * `sole` when every reading (both copies of a repeated key, the builder's fold) serializes identically, else
 * `ambiguous` (a repeated key whose copies differ, or a cut / unobserved body). R3-05 (r305-qa-05ed P1): never the
 * last-wins fold alone. Identity is exact serialization, so a deep record past a canonical walk ceiling still reads.
 */
type NativeJson =
  | { readonly kind: 'none' }
  | { readonly kind: 'sole'; readonly json: unknown }
  | { readonly kind: 'ambiguous' }
function nativeJson(f: FactExchange): NativeJson {
  const sealed = sealedResponseJsonReadings(f)
  if (sealed.kind === 'cut') return { kind: 'ambiguous' }
  const { readings } = sealed
  if (readings.every(r => r === undefined)) return { kind: 'none' }
  const texts = new Set(readings.map(r => (r === undefined ? null : JSON.stringify(r))))
  return texts.size === 1 && !texts.has(null)
    ? { kind: 'sole', json: readings[readings.length - 1] }
    : { kind: 'ambiguous' }
}

/** `f`'s marker reading over the sealed custody view `cv` (see {@link MarkerReading}). */
export function markerReading(cv: FactCustodyView, f: FactExchange): MarkerReading {
  const native = nativeJson(f)
  if (native.kind === 'ambiguous') return UNBOUND
  if (native.kind === 'sole') return { kind: 'native', json: native.json }
  const rawText = cv.responseText(f)
  if (rawText === null) return UNBOUND
  const store = storeJsonOf(f, rawText)
  if (store.kind !== 'json') return UNBOUND
  // A page embedding ONE document reads as that document (a JSON body would), never behind the `#0` envelope.
  const docs = Object.entries(store.json as Record<string, unknown>)
  return { kind: 'embedded', json: docs.length === 1 ? docs[0]![1] : store.json }
}

/**
 * Classify the marker readback of `field` / `marker` over the `before` / `after` readings (see above). Only a native
 * pair is judged. R3-05 (`kernel-r305-dj7-s3-html-json-0690627f2884-p0-cc9f7c284c`): an embedded pair is
 * `markup_unbound` whatever its JSON shows. Nothing on the wire proves an embedded document is the page's resource
 * rather than a component beside it: a last-submission notice whose data attribute holds the target id and the
 * refused value is shaped like the record and can be the page's sole document, spelling the marker once, while the
 * record renders the committed value in markup. A mixed codec pair or an unbound side is `markup_unbound` too.
 */
export function markerReadbackOutcome(
  before: MarkerReading,
  after: MarkerReading,
  field: string,
  marker: string,
): MarkerReadbackOutcome {
  if (before.kind !== 'native' || after.kind !== 'native') return 'markup_unbound'
  return hasFieldWithMarker(after.json, field, marker) &&
    !hasFieldWithMarker(before.json, field, marker)
    ? 'observed'
    : 'json_marker_absent'
}
