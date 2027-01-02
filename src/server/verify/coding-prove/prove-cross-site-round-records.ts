/**
 * Cross-site round records (`layer: verify`): the host-recorded facts one `kovo.crossSite(routes?)` round keeps (its
 * pages, each `kovo.diff` cross-site call's raw pages + `observe` exchanges, the host-clock span of each brokered
 * exchange) and their round-scoped stores. `prove-cross-site-record-assembly.ts` assembles the kernel-input records and
 * `prove-cross-site-settlement.ts` settles them. Records are dropped with the round's deferred cleanups.
 */
import type {
  CrossSiteNonceArming,
  CrossSiteOriginPageSession,
  CrossSiteSessionCookie,
} from '../../boundary/browser/cross-site-browser-session.ts'
import type { CrossSiteServedRoute } from '../../boundary/browser/cross-site-origin-server.ts'
import type { CrossSiteHostSpan, CrossSiteWireExchange } from '../../core/ports/browser-witness.ts'
import type { ProofNavigatedTarget } from '../../core/ports/kovo-scan-runtime-proof.ts'
import type { PriorTargetTokens } from '../../kernel/oracles/browser-csrf.ts'
import type { CanaryReadback } from '../../kernel/support/browser-stack-custody.ts'
import type { CrossSiteClickjackingRecord } from './prove-cross-site-clickjacking.ts'
import type { HopDial } from './prove-fork-round-ledger.ts'
import { committedHostHopOf, hostHopOf } from './prove-host-hop.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'

/**
 * Runs one cross-site kernel evaluation as the round's (`judgeKernelWithKis`, bound by the settlement): the KIS port
 * learns a kernel judged the round, so its rejection is never sealed as a host gap. A gap found before any kernel ran
 * calls no judge.
 */
export type CrossSiteKernelJudge = <V>(evaluate: () => V) => V

/** One `observe` exchange as the kernel reads it, scanned for one host-minted canary (the plaintext body stays host-side). */
export interface CrossSiteStateReadback extends CanaryReadback {
  readonly lossless: boolean
  readonly stateDigest: string
  readonly hostSpan: CrossSiteHostSpan
}

export interface CrossSiteCsrfArm {
  readonly browserContextId: string
  readonly authenticated: boolean
  readonly crossSiteRequest: CrossSiteWireExchange
}

/** Both arms' readbacks, scanned for one host-minted canary of the round (`null`: it minted none). */
export interface CrossSiteMutationScan {
  readonly canary: string | null
  readonly twinBefore: CrossSiteStateReadback
  readonly twinAfter: CrossSiteStateReadback
  readonly victimBefore: CrossSiteStateReadback
  readonly victimAfter: CrossSiteStateReadback
}

export interface CrossSiteCsrfRecord {
  readonly targetOrigin: string
  readonly canaryOrigin: string
  readonly sessionCookies: readonly CrossSiteSessionCookie[]
  readonly victim: CrossSiteCsrfArm
  readonly twin: CrossSiteCsrfArm
  /** One scan per host-minted canary of the round, those the probe request carries first; never empty. */
  readonly scans: readonly CrossSiteMutationScan[]
  readonly priorTargetTokens: PriorTargetTokens
}

/** One cross-site page opened in the round via `xs.newPage(...)`. */
export interface CrossSitePageRecord {
  readonly origin: string
  readonly targetOrigin: string
  /** The copy of the target the page reached: every exchange it recorded is scoped to it. */
  readonly dial: HopDial
  readonly session: CrossSiteOriginPageSession
  /** The page's host-recorded canonical action transcript (`ActionSite` path + verb + args, in order). */
  readonly actions: () => readonly string[]
  /** The B4 host replay seam of this page's origin (the `browser_exec` message delivery's clean twin). */
  readonly twinReplay: CrossSiteTwinReplay
}

/**
 * The host's own replay of one page (`browser_exec` message twin): a FRESH virtual cross-site origin of the same target
 * (the script's origin closes with the script phase), serving host-mapped routes to a fresh page of the same persona.
 */
export interface CrossSiteTwinReplay {
  /** The routes the page's origin served when it opened (empty: the default `200 OK` document only). */
  readonly routes: ReadonlyMap<string, CrossSiteServedRoute>
  /** Open the replay origin under the host phase's `signal`; `run` drives it, then the origin closes. */
  replay<T>(signal: AbortSignal, run: (origin: CrossSiteReplayOrigin) => Promise<T>): Promise<T>
}

/** One open replay origin: its canary origin, its route table and the recorded persona's armed page factory. */
export interface CrossSiteReplayOrigin {
  readonly origin: string
  setRoutes(routes: ReadonlyMap<string, CrossSiteServedRoute>): void
  newPage(arming: CrossSiteNonceArming): Promise<CrossSiteOriginPageSession>
}

/** One `kovo.diff` cross-site recording (complete record or an explicit fail-closed gap). */
export type CrossSiteRoundRecord =
  | {
      readonly kind: 'recorded'
      readonly record: CrossSiteCsrfRecord
      /** The operation the verdict is about: the victim page's cross-site request, never a readback. */
      readonly navigatedTarget: ProofNavigatedTarget
      readonly readbackExchangeIds: readonly string[]
    }
  | {
      readonly kind: 'incomplete'
      readonly reasonCode: string
      readonly reason: string
      /** The victim page's cross-site request (`null`: no single one was observed). */
      readonly navigatedTarget: ProofNavigatedTarget | null
      readonly readbackExchangeIds: readonly string[]
    }

/** One `kovo.diff` framed-click recording (complete record or an explicit fail-closed gap). */
export type CrossSiteClickjackingRoundRecord =
  | {
      readonly kind: 'recorded'
      readonly record: CrossSiteClickjackingRecord
      readonly readbackExchangeIds: readonly string[]
    }
  | {
      readonly kind: 'incomplete'
      readonly reasonCode: string
      readonly reason: string
      readonly readbackExchangeIds: readonly string[]
    }

/** One `kovo.diff` cross-site call's pages and `observe` exchanges (`prove-diff.ts` `CrossSiteDiffInput`). */
export interface CrossSiteDiffWindowInput {
  readonly twinBefore: RecordedProveExchange | null
  readonly twinPages: readonly CrossSitePageRecord[]
  readonly twinAfter: RecordedProveExchange | null
  readonly victimBefore: RecordedProveExchange | null
  readonly preClickStabilityReadback: RecordedProveExchange | null
  readonly ownerPages: readonly CrossSitePageRecord[]
  readonly victimAfter: RecordedProveExchange | null
}

const roundRecords = new WeakMap<RoundState, CrossSiteRoundRecord[]>()
const roundPages = new WeakMap<RoundState, CrossSitePageRecord[]>()
const roundDiffInputs = new WeakMap<RoundState, CrossSiteDiffWindowInput[]>()

/** Stamp a brokered round exchange with its call's host-clock span (`crossSiteHostNow()`; first stamp wins). */
export function recordExchangeHostSpan(
  exchange: RecordedProveExchange,
  span: CrossSiteHostSpan,
): void {
  committedHostHopOf(exchange).stampCallSpan(span)
}

/** Read a brokered round exchange's host-clock span (`null` if unstamped). */
export function exchangeHostSpanOf(exchange: RecordedProveExchange): CrossSiteHostSpan | null {
  return hostHopOf(exchange)?.callSpan ?? null
}

/** Record one `xs.newPage(...)` page opened in the round (dropped on round teardown). */
export function recordCrossSitePage(state: RoundState, page: CrossSitePageRecord): void {
  const known = roundPages.get(state)
  if (known !== undefined) return void known.push(page)
  roundPages.set(state, [page])
  state.deferred.push(() => roundPages.delete(state))
}

/** The round's `xs.newPage(...)` pages recorded so far (`[]` before the first). */
export function roundCrossSitePagesOf(state: RoundState): readonly CrossSitePageRecord[] {
  return roundPages.get(state) ?? []
}

/** Keep one `kovo.diff` cross-site recording for round settlement (dropped on round teardown). */
export function recordCrossSiteRound(state: RoundState, entry: CrossSiteRoundRecord): void {
  const known = roundRecords.get(state)
  if (known !== undefined) return void known.push(entry)
  roundRecords.set(state, [entry])
  state.deferred.push(() => roundRecords.delete(state))
}

/** The round's assembled `kovo.diff` cross-site recordings (`[]` before the first). */
export function roundCrossSiteRecordsOf(state: RoundState): readonly CrossSiteRoundRecord[] {
  return roundRecords.get(state) ?? []
}

/**
 * Keep one `kovo.diff` cross-site call's raw pages + `observe` exchanges for round settlement (dropped on teardown), and
 * its window as a probe phase of the round.
 */
export function recordCrossSiteDiffInput(state: RoundState, input: CrossSiteDiffWindowInput): void {
  const known = roundDiffInputs.get(state)
  state.phases.records.push({
    phase: 'probe',
    anchor: {
      kind: 'cross_site_window',
      windowId: `${state.session}:window:${known?.length ?? 0}`,
    },
    beforeRead: input.victimBefore?.exchangeId ?? null,
    afterRead: input.victimAfter?.exchangeId ?? null,
  })
  if (known !== undefined) return void known.push(input)
  roundDiffInputs.set(state, [input])
  state.deferred.push(() => roundDiffInputs.delete(state))
}

/** The round's raw `kovo.diff` cross-site calls (`[]` before the first). */
export function roundCrossSiteDiffInputsOf(state: RoundState): readonly CrossSiteDiffWindowInput[] {
  return roundDiffInputs.get(state) ?? []
}
