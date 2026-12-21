/**
 * DJ-RCP S1: the kernel bracketing seal of a rolling session cookie (pure k2 support of the minted-int legs).
 *
 * A rolling session rewrites its cookie value on every response, so two hops of ONE prober session never share a
 * credential fingerprint and the exact plane (`exactCredentialPlane`) never pairs a refusal with the probe. A refusal
 * (`d` / `c`) still binds the probe's session when the host-sealed jar lineage (`BindingExchange.jarLineage`) brackets
 * them with no gap (`sealedLineage`):
 *   - one jar core (`sameJarLineageCore`): origin, persona + jar, the exact sent cookie sources (vault / jar entry
 *     keys, never values) and the non-cookie selector-context digest;
 *   - every bracket hop is quiet: no redirect hop, nothing else in flight at send, no request started during it, and
 *     its incarnation and principal epoch unchanged from send to settle and equal across the bracket (a Branch 1
 *     probe is checked send-side only, `probeSendGap`: its own rolled `Set-Cookie` moves its settle counters);
 *   - every jar request started between the two (`startSeq`) is a sealed ledger hop (a missing one is a gap), and
 *     every hop that may lie in the window (`mayLieInBindingWindow`: concurrent / unordered included) is clean
 *     (`cleanWindow`): another principal's hop is a read or a 403 / non-gone 404 (never on the prober's jar); a prober
 *     hop is on the same quiet jar AND either a 403 / non-gone 404 read or a same-operation unissued-int control.
 * Branch 1 (`before_probe`): `candidate < probe`, the candidate a 403 / non-gone 404 denial or a 400 / 422 validation
 * refusal (never 401, never 5xx). Branch 2 (`after_read_probe`): `probe < candidate`, the probe a replay-safe read that
 * set no cookie (`mayHaveSetCookie`: an unobserved `Set-Cookie` may have), the candidate a 403 / non-gone 404 only.
 *
 * Credit polarity (`creditPlane`) is the exact plane OR the seal; veto polarity (`vetoPlane`) is the principal alone,
 * so a rolled cookie never hides a refusal from a veto scan.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { JarLineage } from '../../core/ports/kernel-host-ports.ts'
import { statusOf, surelyBefore } from './object-binding-types.ts'
import type { BindingExchange, BindingView, LineageGap } from './object-binding-types.ts'
import { foldStatus } from './typed-outcome.ts'

type AttestedLineage = Extract<JarLineage, { readonly kind: 'attested' }>

/** The seal's verdict: bracketed, or the first gap found. */
export type LineageSeal = { readonly ok: true } | { readonly ok: false; readonly gap: LineageGap }

const SEALED: LineageSeal = { ok: true }
const gapOf = (gap: LineageGap): LineageSeal => ({ ok: false, gap })

/** Same custody principal and the same recorded (fresh) credential fingerprint: the legacy exact plane. */
export const exactCredentialPlane = (probe: BindingExchange, x: BindingExchange): boolean =>
  x.principal === probe.principal &&
  x.credentialFingerprint !== null &&
  x.credentialFingerprint === probe.credentialFingerprint

/** Veto polarity: every hop of the probe's custody principal, whatever cookie value it sent. */
export const vetoPlane = (probe: BindingExchange, x: BindingExchange): boolean =>
  x.principal === probe.principal

function attestedOf(x: BindingExchange): AttestedLineage | LineageGap {
  const l = x.jarLineage
  if (l === undefined) return 'lineage_unattested'
  if (l.kind === 'unattested')
    return l.reason === 'cookie_shadowed'
      ? 'lineage_unattested:cookie_shadowed'
      : 'lineage_unattested'
  return l
}

function sameSources(a: AttestedLineage, b: AttestedLineage): boolean {
  const x = a.sentCookieSources,
    y = b.sentCookieSources
  return (
    x.length === y.length &&
    x.every((s, i) => {
      const t = y[i]!
      return s.name === t.name && s.source === t.source && s.entryKeyHmac === t.entryKeyHmac
    })
  )
}

/** The first core mismatch of two hops' jar lineage (`null` = one jar core). */
function coreGap(a: BindingExchange, b: BindingExchange): LineageGap | null {
  const la = attestedOf(a),
    lb = attestedOf(b)
  if (typeof la === 'string') return la
  if (typeof lb === 'string') return lb
  if (a.origin !== b.origin) return 'lineage_mismatch:origin'
  if (la.personaHandle !== lb.personaHandle || la.jarId !== lb.jarId || !sameSources(la, lb))
    return 'lineage_mismatch:cookie_sources'
  if (la.nonCookieContextHeaderDigest !== lb.nonCookieContextHeaderDigest)
    return 'lineage_mismatch:selector_context'
  return null
}

/** Both hops carry an attested lineage of one origin, persona + jar, sent cookie sources and selector context. */
export const sameJarLineageCore = (a: BindingExchange, b: BindingExchange): boolean =>
  coreGap(a, b) === null

/** A hop that changed nothing on its jar: no redirect, nothing in flight, no start during it, no counter moved. */
function hopGap(l: AttestedLineage): LineageGap | null {
  if (
    l.redirectHopCount !== 0 ||
    l.incarnationAtSend !== l.incarnationAtSettle ||
    l.principalEpochAtSend !== l.principalEpochAtSettle
  )
    return 'leg_spans_transition'
  return l.inFlightAtSend !== 0 || l.startSeqAtSettle !== l.startSeqAtSend
    ? 'jar_in_flight_overlap'
    : null
}

/**
 * The Branch 1 (`before_probe`) probe leg's send-side gap: no redirect hop, nothing else in flight at send, and no
 * jar request started while it was in flight. Its own post-response incarnation / principal epoch are not compared:
 * a rolling-cookie write probe (2xx + `Set-Cookie`) always moves them after the server authorized it, and the
 * bracket equalities in `sealedLineage` already pin its send state to the refusal's settle state.
 */
export function probeSendGap(lineage: AttestedLineage): LineageGap | null {
  if (lineage.redirectHopCount !== 0) return 'leg_spans_transition'
  if (lineage.inFlightAtSend !== 0) return 'jar_in_flight_overlap'
  return lineage.startSeqAtSettle !== lineage.startSeqAtSend ? 'leg_spans_transition' : null
}

/** Veto polarity: the response may set a cookie (any sealed `Set-Cookie` line, or the header plane unobserved). */
export function mayHaveSetCookie(view: BindingView, ex: BindingExchange): boolean {
  const lines = view.wireHeaders(ex.ref, 'response', 'set-cookie')
  return 'kind' in lines || lines.length > 0
}

/** `x` may lie inside the `a`..`b` window: neither surely before `a` nor surely after `b` (overlap-inclusive). */
export const mayLieInBindingWindow = (
  view: BindingView,
  x: BindingExchange,
  a: BindingExchange,
  b: BindingExchange,
): boolean => x !== a && x !== b && !surelyBefore(view, x, a) && !surelyBefore(view, b, x)

const deniedRead = (view: BindingView, x: BindingExchange): boolean => {
  const o = foldStatus(statusOf(view, x))
  return o.kind === 'forbidden' || (o.kind === 'not_found' && !o.gone)
}

const cleanRefusal = (view: BindingView, x: BindingExchange): boolean => {
  const o = foldStatus(statusOf(view, x))
  return deniedRead(view, x) || (o.kind === 'refused' && o.refusal === 'validation')
}

/** One window hop's gap against the bracket's left lineage `l` (see the module header). */
function windowHopGap(
  view: BindingView,
  left: BindingExchange,
  probe: BindingExchange,
  l: AttestedLineage,
  x: BindingExchange,
  sameOpControlPred: ((x: BindingExchange) => boolean) | undefined,
): LineageGap | null {
  const read = isReplaySafeReadMethod(x.request.method)
  if (x.principal !== probe.principal) {
    if (x.jarLineage?.kind === 'attested' && x.jarLineage.jarId === l.jarId)
      return 'window_transition'
    return read || deniedRead(view, x) ? null : 'window_foreign_mutation'
  }
  const core = coreGap(left, x)
  if (core !== null) return core
  const xl = x.jarLineage as AttestedLineage
  if (
    hopGap(xl) !== null ||
    xl.incarnationAtSend !== l.incarnationAtSettle ||
    xl.principalEpochAtSend !== l.principalEpochAtSettle
  )
    return 'window_transition'
  if (read && deniedRead(view, x)) return null
  return sameOpControlPred !== undefined && sameOpControlPred(x) && cleanRefusal(view, x)
    ? null
    : 'window_foreign_mutation'
}

/** Every jar start in `(lo, hi)` is one sealed ledger hop, and every hop that may lie in the window is clean. */
function windowGap(
  view: BindingView,
  exchanges: readonly BindingExchange[],
  left: BindingExchange,
  right: BindingExchange,
  probe: BindingExchange,
  l: AttestedLineage,
  r: AttestedLineage,
  sameOpControlPred: ((x: BindingExchange) => boolean) | undefined,
): LineageGap | null {
  const lo = l.startSeqAtSend,
    hi = r.startSeqAtSend
  if (hi <= lo) return 'window_start_seq_gap'
  const starts = new Set<number>()
  for (const x of exchanges) {
    if (x === left || x === right) continue
    const xl = x.jarLineage
    const sameJar = xl?.kind === 'attested' && xl.jarId === l.jarId
    const inSeq = sameJar && xl.startSeqAtSend > lo && xl.startSeqAtSend < hi
    if (!inSeq && !mayLieInBindingWindow(view, x, left, right)) continue
    if (sameJar && !inSeq) return 'window_start_seq_gap'
    if (inSeq) {
      if (starts.has(xl.startSeqAtSend)) return 'window_start_seq_gap'
      starts.add(xl.startSeqAtSend)
    }
    const g = windowHopGap(view, left, probe, l, x, sameOpControlPred)
    if (g !== null) return g
  }
  return starts.size === hi - lo - 1 ? null : 'window_start_seq_gap'
}

/**
 * The bracketing seal of `left` < `right` on one rolling jar, one of them the `probe` and the other the credited
 * refusal (see the module header). `sameOpControlPred` names the probe's same-operation unissued-int controls a
 * prober window hop may be.
 */
export function sealedLineage(
  view: BindingView,
  exchanges: readonly BindingExchange[],
  left: BindingExchange,
  right: BindingExchange,
  probe: BindingExchange,
  sameOpControlPred?: (x: BindingExchange) => boolean,
): LineageSeal {
  if (left === right || (probe !== left && probe !== right)) return gapOf('credit_leg_unsealed')
  if (
    left.principal === null ||
    left.principal !== right.principal ||
    left.generation !== 'current' ||
    right.generation !== 'current'
  )
    return gapOf('credit_leg_unsealed')
  const afterProbe = probe === left
  const candidate = afterProbe ? right : left
  if (afterProbe ? !deniedRead(view, candidate) : !cleanRefusal(view, candidate))
    return gapOf('credit_leg_unsealed')
  if (
    afterProbe &&
    (!isReplaySafeReadMethod(probe.request.method) || mayHaveSetCookie(view, probe))
  )
    return gapOf('post_control_probe_effect')
  const core = coreGap(left, right)
  if (core !== null) return gapOf(core)
  const l = left.jarLineage as AttestedLineage,
    r = right.jarLineage as AttestedLineage
  // Branch 1: `r` is the probe, checked send-side only (`probeSendGap`); Branch 2 keeps the full quiet hop on both.
  const hop = hopGap(l) ?? (afterProbe ? hopGap(r) : probeSendGap(r))
  if (hop !== null) return gapOf(hop)
  if (r.incarnationAtSend !== l.incarnationAtSettle) return gapOf('lineage_mismatch:incarnation')
  if (r.principalEpochAtSend !== l.principalEpochAtSettle)
    return gapOf('lineage_mismatch:principal_epoch')
  if (!surelyBefore(view, left, right)) return gapOf('jar_in_flight_overlap')
  const window = windowGap(view, exchanges, left, right, probe, l, r, sameOpControlPred)
  return window === null ? SEALED : gapOf(window)
}

/** Credit polarity: `candidate` rode the probe's credential plane (the exact plane, or the sealed jar bracket). */
export function creditPlane(
  view: BindingView,
  exchanges: readonly BindingExchange[],
  probe: BindingExchange,
  candidate: BindingExchange,
  opts: {
    readonly mode: 'before_probe' | 'after_read_probe'
    readonly sameOpControlPred?: (x: BindingExchange) => boolean
  },
): boolean {
  if (exactCredentialPlane(probe, candidate)) return true
  if (candidate.jarLineage?.kind !== 'attested' || probe.jarLineage?.kind !== 'attested')
    return false
  const pred = opts.sameOpControlPred
  switch (opts.mode) {
    case 'before_probe':
      return sealedLineage(view, exchanges, candidate, probe, probe, pred).ok
    case 'after_read_probe':
      return sealedLineage(view, exchanges, probe, candidate, probe, pred).ok
    default: {
      const unhandled: never = opts.mode
      return unhandled
    }
  }
}
