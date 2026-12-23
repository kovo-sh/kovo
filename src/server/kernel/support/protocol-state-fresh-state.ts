/**
 * Pure `k2` support for the `protocol-state` race oracles (sync, zero-I/O, fail-closed; no clock, randomness or
 * regexes): host-window race seals and orderings, the sealed forged-redemption body refusal, request-identity folds,
 * and RACE-FRESH-STATE-FP fresh-state setup custody ({@link freshStateTokens}).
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
import { multiplexedEnvelopeHasPartialData } from './typed-outcome-control.ts'

/** Host-minted canary / minted-artifact / forged-artifact entropy floor. */
export const MIN_WITNESS_CHARS = 12

/** A protocol-state race exchange: a sealable arm plus host-measured monotonic offsets (ms). */
export interface RaceExchange extends ProtocolStateSealExchange {
  readonly origin: string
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
  readonly isAccepted: (x: X) => boolean
  readonly leafPathsEqual: (root: unknown, needle: string) => readonly string[]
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

/** One forged-control epoch: the control is sealed alone, only to fold its own response outcome. */
const FORGED_EPOCH: TimelineEpoch = Object.freeze({ id: 'protocol-state-forged-control' })

/**
 * C84-W2 (R3-05): a `2xx` forged-redemption refusal rests on the response body, so it stands only when the sealed
 * raw-wire fold reads a non-`ok` envelope (error / denial) with no surviving data beside it. A served `ok` (including a
 * partial: GraphQL data beside `errors[]`, a mixed tRPC / JSON-RPC batch), an envelope error or typed denial next to
 * surviving multiplexed data, or an exchange the view cannot fold (cut body, repeated JSON key or outcome header) may
 * have redeemed the never-issued artifact, so it never certifies the redeemer. The exchange is sealed on its own as a
 * protocol-state arm (raw wire bodies win over pre-parsed records); the race view orders arms and carries no bodies.
 */
export function sealedBodyRefusal(ex: ProtocolStateSealExchange): boolean {
  let view: EvidenceView
  try {
    view = sealLiveEvidenceView({
      kind: 'protocol_state_arms',
      epoch: FORGED_EPOCH,
      custody: 'legacy_host_window',
      exchanges: [ex],
    })
  } catch (err) {
    if (err instanceof TypeError) return false
    throw err
  }
  const ref = view.ref(ex.exchangeId)
  if ('kind' in ref) return false
  const sealed = foldSealedOutcome(view, ref)
  switch (sealed.kind) {
    case 'ok':
    case 'unsealed':
      return false
    case 'denied':
    case 'other': {
      const [op, res] = [view.decodedOperation(ref), view.responseJson(ref)]
      if (!op.ok) return false
      const json = 'kind' in res ? undefined : view.read(res)
      return !multiplexedEnvelopeHasPartialData(op.value.transport, json)
    }
    default:
      return assertNeverSealed(sealed)
  }
}

function assertNeverSealed(o: never): never {
  throw new Error(`protocol-state-mixed-race: unhandled sealed outcome ${JSON.stringify(o)}`)
}

export const timed = (x: RaceExchange): boolean =>
  finiteNum(x.startedAtMs) && finiteNum(x.endedAtMs) && x.endedAtMs >= x.startedAtMs
export const t0 = (xs: readonly RaceExchange[]) => Math.min(...xs.map(x => x.startedAtMs as number))
export const t1 = (xs: readonly RaceExchange[]) => Math.max(...xs.map(x => x.endedAtMs as number))
export const minEnd = (xs: readonly RaceExchange[]) =>
  Math.min(...xs.map(x => x.endedAtMs as number))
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
      !H.isAccepted(x) ||
      tok.length < MIN_WITNESS_CHARS
    )
      return 'fresh_state_unattested'
    const responseMinted = H.leafPathsEqual(x.responseJson, tok).length > 0
    const requestAttested = payloadCarriesVerbatim(x, tok, r) && !H.headerCarries(x, tok)
    if (!responseMinted && !requestAttested) return 'fresh_state_unattested'
    if (
      witnessValues.some(
        val => H.requestCarries(x, val) || H.leafPathsEqual(x.responseJson, val).length > 0,
      )
    )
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
      if (H.leafPathsEqual(setups[i]!.responseJson, tok).length > 0) return 'fresh_state_reused'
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
