/**
 * Pure `k2` support for the `protocol-state` race oracles (sync, zero-I/O, fail-closed; no clock, randomness or
 * regexes): host-window race seals and orderings, request-identity folds, and RACE-FRESH-STATE-FP fresh-state setup custody ({@link freshStateTokens}).
 *
 * Generic over the exchange and run shapes: the oracle family's request / target / leaf readings arrive through
 * {@link FreshStateReadings}, so this module imports no `k3` oracle code.
 */
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type {
  EvidenceView,
  ProtocolStateSealExchange,
  TimelineEpoch,
} from '../evidence-view/types.ts'
import { finiteNum } from './hydrated-entry-primitives.ts'
import { asJson } from './json-leaves.ts'
import { foldSealedOutcome } from './typed-outcome.ts'
import { multiplexedEnvelopeHasPartialData } from '../../protocol/wire-outcome-control.ts'

/** Host-minted canary / minted-artifact / forged-artifact entropy floor. */
export const MIN_WITNESS_CHARS = 12

/** A protocol-state race exchange: a host-recorded request plus host-measured monotonic offsets (ms). */
export interface RaceExchange {
  readonly exchangeId: string
  /** Host transcript sequence (strictly increasing in wall order). */
  readonly seq: number
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number | null
  readonly startedAtMs?: number | null
  readonly endedAtMs?: number | null
}

/** RACE-FRESH-STATE-FP: the setup exchange that minted a run's own fresh state and the token naming that state. */
export interface FreshStateSetup<X extends RaceExchange> {
  /** Host-recorded `freshState` setup: host-timed, accepted, completed before any arm of its run. */
  readonly exchange: X
  /** The run's state token: a host-minted canary the setup request carried, or a leaf its response minted. */
  readonly token: string
}

/** The run shape {@link freshStateTokens} reads: the run's own setup, its arms and every exchange it cites. */
export interface FreshStateRunView<X extends RaceExchange, A extends { readonly exchange: X }> {
  readonly run: { readonly freshSetup: FreshStateSetup<X> }
  readonly arms: readonly A[]
  readonly cited: readonly X[]
}

/** The oracle family's request / target / leaf readings (each single-sourced in the oracle family). */
export interface FreshStateReadings<X extends RaceExchange, T extends { readonly origin: string }> {
  readonly cleanStr: (v: unknown) => string
  readonly targetOf: (x: X | null | undefined) => T | null
  readonly isMutating: (t: T) => boolean
  /** Credit side: `x` is an accepted write over the sealed raw wire (a whole `2xx`, or a same-origin PRG bounce). */
  readonly writeCredited: (x: X) => boolean
  /** Credit side: `v` is a leaf of `x`'s attested response JSON (the response minted it). */
  readonly responseMints: (x: X, v: string) => boolean
  /** Veto side: `v` is a response leaf on any reading of `x` (broad by design; a superset of {@link responseMints}). */
  readonly responseLists: (x: X, v: string) => boolean
  readonly requestCarries: (x: X, v: string) => boolean
  /** C60-S6F (n8): `v` rides a request header only. */
  readonly headerCarries: (x: X, v: string) => boolean
  /** Canonical request identity 7-tuple (JSON text). */
  readonly requestText: (x: X) => string
}

/** The two readings the request-identity folds need (target-free, so any {@link FreshStateReadings} supplies them). */
type RequestTextReadings<X extends RaceExchange> = Pick<
  FreshStateReadings<X, { readonly origin: string }>,
  'cleanStr' | 'requestText'
>

export const timed = (x: RaceExchange): boolean =>
  finiteNum(x.startedAtMs) && finiteNum(x.endedAtMs) && x.endedAtMs >= x.startedAtMs
export const t0 = (xs: readonly RaceExchange[]) => Math.min(...xs.map(x => x.startedAtMs as number))
export const t1 = (xs: readonly RaceExchange[]) => Math.max(...xs.map(x => x.endedAtMs as number))

/**
 * C-08: an arm's part in the burst's common-instant gate. Only an arm explicitly denied AND without a witnessed effect
 * is `explicitly_denied_no_effect`; an accepted, throttled, failed, unknown or effect-bearing arm always gates.
 */
export type OverlapArmRole = 'effective_or_ambiguous' | 'explicitly_denied_no_effect'
export const overlapArmRole = (explicitlyDenied: boolean, effect: string | null): OverlapArmRole =>
  explicitlyDenied && effect === null ? 'explicitly_denied_no_effect' : 'effective_or_ambiguous'

/** One burst arm's in-flight span (wall-clock ms or host ticks: one axis per burst) and its role. */
export interface OverlapArm {
  readonly start: number
  readonly end: number
  readonly role: OverlapArmRole
}
function gatesOverlap(role: OverlapArmRole): boolean {
  switch (role) {
    case 'effective_or_ambiguous':
      return true
    case 'explicitly_denied_no_effect':
      return false
    default:
      throw new TypeError(`unhandled overlap role: ${String(role satisfies never)}`)
  }
}
/**
 * The burst's gating arms were all in flight at one instant. An early refusal releases the burst only when two or more
 * gating arms remain; with fewer there is no race to credit, so every arm must share the instant.
 */
export function burstOverlaps(arms: readonly OverlapArm[]): boolean {
  const gating = arms.filter(a => gatesOverlap(a.role))
  const xs = gating.length >= 2 ? gating : arms
  return Math.max(...xs.map(a => a.start)) < Math.min(...xs.map(a => a.end))
}
/** One race transcript epoch: protocol-state arms carry wall-clock spans, never prove-host order stamps. */
const RACE_EPOCH: TimelineEpoch = Object.freeze({ id: 'protocol-state-race' })
/**
 * C60-S6F: cited race exchanges sealed into one legacy host-window `EvidenceView` (S1d `hydratable_entries` adapter;
 * each record is forwarded whole, its custody fields read only by the seal). Unstamped arms keep host-window's seq rule;
 * an exchange the seal leaves out orders nothing. `null` = the seal refused the set (a duplicate id).
 */
export function sealRace(xs: readonly RaceExchange[]): EvidenceView | null {
  try {
    return sealLiveEvidenceView({
      kind: 'hydratable_entries',
      epoch: RACE_EPOCH,
      custody: 'legacy_host_window',
      entries: xs.map(x => ({ ...x, step: { ...x, arm: 'probe', actor: {} } })),
    })
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
}
/** `a` host-precedes `b` (`view.order`); an exchange the view never sealed precedes nothing (fail closed). */
export function hostBefore(view: EvidenceView, a: RaceExchange, b: RaceExchange): boolean {
  const [ra, rb] = [view.ref(a.exchangeId), view.ref(b.exchangeId)]
  return !('kind' in ra) && !('kind' in rb) && view.order(ra, rb) === 'before'
}
/** Strict host order, or `null` when any pair is unordered / concurrent / unsealed (fail closed). */
export function hostSorted<T>(view: EvidenceView, xs: readonly T[], ex: (t: T) => RaceExchange) {
  const before = (a: T, b: T) => hostBefore(view, ex(a), ex(b))
  const out = [...xs].sort((a, b) => (before(a, b) ? -1 : before(b, a) ? 1 : 0))
  return out.every((x, i) => i === 0 || before(out[i - 1]!, x)) ? out : null
}

/** Parsed 7-tuple of `requestText(ex)` plus whether its body slot is observed (never the unobserved sentinel). */
function requestTuple<X extends RaceExchange>(
  ex: X,
  r: RequestTextReadings<X>,
): {
  readonly fields: readonly [string, string, string, string, string, string, string]
  readonly observed: boolean
} {
  const fields = asJson(r.requestText(ex)) as [
    string,
    string,
    string,
    string,
    string,
    string,
    string,
  ]
  return { fields, observed: fields[3] !== `\u0003${r.cleanStr(ex.exchangeId)}` }
}

/** `v` rides `ex`'s path/query or observed request body verbatim (never merely headers, principal or credential). */
function payloadCarriesVerbatim<X extends RaceExchange>(
  ex: X,
  v: string,
  r: RequestTextReadings<X>,
): boolean {
  const { fields, observed } = requestTuple(ex, r)
  if (!observed) return false
  const needle = JSON.stringify(v).slice(1, -1)
  return Boolean(needle) && (fields[2].includes(v) || fields[3].includes(needle))
}

/**
 * Request identity modulo an optional arm canary (`\u0002`) and a run's own attested fresh-state token (`\u0004`),
 * folded ONLY inside `pathAndQuery` and an observed body: `origin`, `method`, `requestHeaders`, `principal` and
 * `credentialFingerprint` stay verbatim so a token can never alias distinct principals, credentials or header tiers.
 */
export function foldRequestKey<X extends RaceExchange>(
  ex: X,
  canary: string | null,
  token: string,
  r: RequestTextReadings<X>,
): string {
  const { fields, observed } = requestTuple(ex, r)
  let [path, body] = [fields[2], fields[3]]
  if (canary) {
    path = path.split(canary).join('\u0002')
    if (observed) {
      const needle = JSON.stringify(canary).slice(1, -1)
      if (needle) body = body.split(needle).join('\u0002')
    }
  }
  if (token && !path.includes('\u0004') && !body.includes('\u0004')) {
    path = path.split(token).join('\u0004')
    if (observed) {
      const needle = JSON.stringify(token).slice(1, -1)
      if (needle) body = body.split(needle).join('\u0004')
    }
  }
  return JSON.stringify([fields[0], fields[1], path, body, fields[4], fields[5], fields[6]])
}

/** The reject codes {@link freshStateTokens} can return (each a key of the race oracle's reject table). */
type FreshStateCode =
  | 'fresh_state_unattested'
  | 'serial_not_fresh_state'
  | 'arm_reuse'
  | 'fresh_state_reused'
  | 'twins_interleaved'
  | 'intervening_mutation'

/**
 * RACE-FRESH-STATE-FP: every run's state is the high-entropy token its own same-origin mutating twin setup attests
 * (a leaf of its accepted response, or a canary carried verbatim in its observed body/target, never a header or
 * arm witness), the setup completes and host-precedes every run arm without interleaving any peer run or admitting
 * uncited mutations before the arms, tokens are distinct, and no exchange of a run (or uncited mutation) carries
 * another run's token. Returns each arm's own run token (folded out of arm target/body identity, beside the canary).
 */
export function freshStateTokens<
  X extends RaceExchange,
  A extends { readonly exchange: X },
  T extends { readonly origin: string },
>(
  views: readonly FreshStateRunView<X, A>[],
  forgedEx: readonly X[],
  transcript: readonly X[],
  witnessValues: readonly string[],
  r: FreshStateReadings<X, T>,
): Map<A, string> | FreshStateCode {
  const H = r // the family's readings, under the oracle's helper-namespace name
  const tokens: string[] = []
  const setups: X[] = []
  for (const v of views) {
    const [x, tok] = [v.run.freshSetup?.exchange, H.cleanStr(v.run.freshSetup?.token)]
    const st = x ? H.targetOf(x) : null
    const armOrigin = H.targetOf(v.arms[0]!.exchange)!.origin
    if (
      !x ||
      !st ||
      !H.isMutating(st) ||
      st.origin !== armOrigin ||
      !timed(x) ||
      !H.writeCredited(x) ||
      tok.length < MIN_WITNESS_CHARS
    )
      return 'fresh_state_unattested'
    const responseMinted = H.responseMints(x, tok)
    const requestAttested = payloadCarriesVerbatim(x, tok, r) && !H.headerCarries(x, tok)
    if (!responseMinted && !requestAttested) return 'fresh_state_unattested'
    if (witnessValues.some(val => H.requestCarries(x, val) || H.responseLists(x, val)))
      return 'fresh_state_unattested'
    const arms = v.arms.map(a => a.exchange)
    const order = sealRace([x, ...arms])
    if (!order || !arms.every(a => hostBefore(order, x, a)) || (x.endedAtMs as number) > t0(arms))
      return 'fresh_state_unattested'
    tokens.push(tok)
    setups.push(x)
  }
  const setupKey0 = foldRequestKey(setups[0]!, null, tokens[0]!, r)
  if (setups.some((s, i) => foldRequestKey(s, null, tokens[i]!, r) !== setupKey0))
    return 'fresh_state_unattested'
  if (new Set(tokens).size !== tokens.length) return 'serial_not_fresh_state'
  const ids = [...views.flatMap(v => v.cited), ...forgedEx, ...setups].map(x =>
    H.cleanStr(x.exchangeId),
  )
  if (new Set(ids).size !== ids.length) return 'arm_reuse'
  for (const [i, v] of views.entries()) {
    const own = [setups[i]!, ...v.cited]
    for (const tok of tokens.filter((_, j) => j !== i)) {
      if (own.some(x => H.requestCarries(x, tok))) return 'fresh_state_reused'
      if (H.responseLists(setups[i]!, tok)) return 'fresh_state_reused'
    }
  }
  for (const [i, a] of views.entries()) {
    const fa = [setups[i]!, ...a.cited]
    for (let j = i + 1; j < views.length; j++) {
      const fb = [setups[j]!, ...views[j]!.cited]
      if (t0(fa) < t1(fb) && t0(fb) < t1(fa)) return 'twins_interleaved'
    }
  }
  const knownIds = new Set(ids)
  for (const ex of transcript) {
    if (knownIds.has(H.cleanStr(ex.exchangeId)) || !H.isMutating(H.targetOf(ex)!)) continue
    if (tokens.some(tok => H.requestCarries(ex, tok))) return 'fresh_state_reused'
    for (const [i, v] of views.entries()) {
      const full = [setups[i]!, ...v.cited]
      if ((ex.endedAtMs as number) > t0(full) && (ex.startedAtMs as number) < t1(full))
        return 'intervening_mutation'
      const wView = sealRace([setups[i]!, ...v.cited, ex])
      if (
        !wView ||
        (!hostBefore(wView, ex, setups[i]!) && !v.cited.every(c => hostBefore(wView, c, ex)))
      )
        return 'intervening_mutation'
    }
  }
  return new Map(views.flatMap((v, i) => v.arms.map(a => [a, tokens[i]!] as const)))
}
