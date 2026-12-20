/**
 * Reader isolation and the server-rendered (markup) readback rule for intra-tenant RBAC (`layer: kernel`; pure, sync).
 *
 * A JSON readback binds the probe's host marker to a decoded response key. A readback with no decoded JSON on either
 * side (a server-rendered page) binds the marker to nothing, so it is never observed, and it is never refuted either
 * (`markup_unbound`, an inconclusive reject: pmr-59b3c9f2a1b5). DJ7-S3: a page's unique-key embedded JSON
 * (`storeJsonOf`) binds the marker like a JSON body, but only when the page spells it once (`markerReadbackOutcome`). R3-05
 * (`kernel-r305-fix-p0-kernel-r3-4c043473bbdf-p0-9468a8d24d`, `-b14a997312`, `-f4745ad722`): a refused write (no
 * durable state change) renders wire-identically to a committed one as a last-attempt notice that showed the
 * control's value before (in place), an activity log listing the control's write beside the refused attempt (sibling
 * row), or an attempt log that is the sole verbatim slot while the record renders the committed value transformed.
 * A page read in the prober's own session can also echo the refused submission (flash, sticky form) with no durable
 * write: the same unbound outcome.
 */
import { decodeHtmlWireCharRefs } from '../../core/http/html-wire-codec.ts'
import type { FactCustodyView } from '../evidence-view/custody-view.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { storeJsonOf } from './html-store-readback.ts'
import { hasFieldWithMarker } from './rbac-probe-marker.ts'
import { principalCredParity } from './request-credentials.ts'
import { isAnonExchange, normStr, type TenantActor } from './tenant-identity.ts'

/** A sealed exchange's actor: persona, tenant, role and the host-recorded credential fingerprint. */
type ReaderActor = TenantActor & { readonly credentialFingerprint?: string | null }

/**
 * `x` (sealed as `f`) and `y` (sealed as `g`) are provably distinct principals: any proven sameness (an equal host
 * credential fingerprint, or a `same` principal credential, sealed broker custody first) vetoes; otherwise both host
 * fingerprints are recorded and differ, or the principal credentials are provably `distinct`. A scrubbed header plane
 * (`none`), masked or one-sided credential and a missing fingerprint prove nothing, so they never isolate.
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
  return (xfp !== '' && yfp !== '') || parity === 'distinct'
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
 * both sides (a server-rendered or binary page, a body that only failed to decode, a mixed codec pair), or an embedded
 * page reading did not bind the marker to one record slot. That is ambiguity, never a refutation: the kernel did not
 * judge the write, whichever session read the page (pmr-59b3c9f2a1b5). R305-ITR-MARKER-ONE-BINDING: a decoded
 * before-read never turns an undecoded after-read into counter-evidence.
 */
export type MarkerReadbackOutcome = 'observed' | 'json_marker_absent' | 'markup_unbound'

/**
 * SV05 (DJ7-S3): how a sealed readback shows its record. `native`: the fact's own decoded JSON body. `embedded`: a
 * complete `text/html` page whose unique-key embedded JSON documents (`storeJsonOf`: `<script>` bodies outside
 * `<template>` and decoded attribute values, keyed `#<n>`; a sole document unwrapped) decode, with the page's complete
 * sealed text (`rawText`).
 * `unbound`: anything else (no embedded document, an ambiguous or over-ceiling document, a non-HTML, cut, lossy or
 * unsealed body), which binds no record.
 */
export type MarkerReading =
  | { readonly kind: 'native'; readonly json: unknown }
  | { readonly kind: 'embedded'; readonly json: unknown; readonly rawText: string }
  | { readonly kind: 'unbound' }

const UNBOUND: MarkerReading = Object.freeze({ kind: 'unbound' })

/** `f`'s marker reading over the sealed custody view `cv` (see {@link MarkerReading}). */
export function markerReading(cv: FactCustodyView, f: FactExchange): MarkerReading {
  if (f.responseJson !== undefined) return { kind: 'native', json: f.responseJson }
  const rawText = cv.responseText(f)
  if (rawText === null) return UNBOUND
  const store = storeJsonOf(f, rawText)
  if (store.kind !== 'json') return UNBOUND
  // A page embedding ONE document reads as that document (a JSON body would), never behind the `#0` envelope.
  const docs = Object.entries(store.json as Record<string, unknown>)
  const json = docs.length === 1 ? docs[0]![1] : store.json
  return { kind: 'embedded', json, rawText }
}

/** Non-overlapping occurrences of the non-empty `needle` in `text`. */
function occurrences(text: string, needle: string): number {
  let n = 0
  for (let i = text.indexOf(needle); i >= 0; i = text.indexOf(needle, i + needle.length)) n++
  return n
}

/**
 * Classify the marker readback of `field` / `marker` over the `before` / `after` readings (see above). A native pair
 * keeps its JSON outcome. An embedded pair is `observed` only when `field` carries the marker in the after-page's
 * embedded JSON and not the before-page's, the before-page text never spells it, and the after-page spells it exactly
 * once both raw and character-reference decoded (an echo beside the record, a flash or sticky form, is a second
 * occurrence); every other embedded case, a mixed codec pair or an unbound side is `markup_unbound`, never a refutation.
 */
export function markerReadbackOutcome(
  before: MarkerReading,
  after: MarkerReading,
  field: string,
  marker: string,
): MarkerReadbackOutcome {
  if (before.kind === 'native' && after.kind === 'native')
    return hasFieldWithMarker(after.json, field, marker) &&
      !hasFieldWithMarker(before.json, field, marker)
      ? 'observed'
      : 'json_marker_absent'
  if (before.kind !== 'embedded' || after.kind !== 'embedded' || !marker) return 'markup_unbound'
  return hasFieldWithMarker(after.json, field, marker) &&
    !hasFieldWithMarker(before.json, field, marker) &&
    !decodeHtmlWireCharRefs(before.rawText).includes(marker) &&
    !before.rawText.includes(marker) &&
    occurrences(after.rawText, marker) === 1 &&
    occurrences(decodeHtmlWireCharRefs(after.rawText), marker) === 1
    ? 'observed'
    : 'markup_unbound'
}
