/**
 * Reader isolation and the server-rendered (markup) readback rule for intra-tenant RBAC (`layer: kernel`; pure, sync).
 *
 * A JSON readback binds the probe's host marker to a decoded response key. A readback with no decoded JSON on either
 * side (a server-rendered page) binds the marker to nothing, so it is never observed, and it is never refuted either
 * (`markup_unbound`, an inconclusive reject: pmr-59b3c9f2a1b5). R3-05
 * (`kernel-r305-fix-p0-kernel-r3-4c043473bbdf-p0-9468a8d24d`, `-b14a997312`, `-f4745ad722`): a refused write (no
 * durable state change) renders wire-identically to a committed one as a last-attempt notice that showed the
 * control's value before (in place), an activity log listing the control's write beside the refused attempt (sibling
 * row), or an attempt log that is the sole verbatim slot while the record renders the committed value transformed.
 * A page read in the prober's own session can also echo the refused submission (flash, sticky form) with no durable
 * write: the same unbound outcome.
 */
import type { FactExchange } from '../fact-graph/types.ts'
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
 * marker after and not before. `json_marker_absent`: a decoded JSON readback that does not show it, which is
 * counter-evidence the write committed (a refutation). `markup_unbound`: the after-read did not decode as JSON (a
 * server-rendered or binary page, or a body that only failed to decode), so the marker binds to no record slot. That is
 * ambiguity, never a refutation: the kernel did not judge the write, whichever session read the page
 * (pmr-59b3c9f2a1b5). R305-ITR-MARKER-ONE-BINDING: a decoded before-read never turns an undecoded after-read into
 * counter-evidence.
 */
export type MarkerReadbackOutcome = 'observed' | 'json_marker_absent' | 'markup_unbound'

/** Classify the marker readback of `field` / `marker` over the sealed `before` and `after` reads (see above). */
export function markerReadbackOutcome(
  before: FactExchange,
  after: FactExchange,
  field: string,
  marker: string,
): MarkerReadbackOutcome {
  if (after.responseJson === undefined) return 'markup_unbound'
  return hasFieldWithMarker(after.responseJson, field, marker) &&
    !hasFieldWithMarker(before.responseJson, field, marker)
    ? 'observed'
    : 'json_marker_absent'
}
