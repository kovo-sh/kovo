/**
 * Prove-host port seams (`layer: verify`): the injected run-scoped port ADTs (source repo, browser,
 * cross-site, WebSocket, kernel snapshot tap, origin quiesce) `CodingProveHostOptions` carries. Re-exported by
 * `prove-host-core.ts`.
 */
import type { RuntimeRoundCaller } from '../../core/ports/kovo-scan-runtime.ts'
import type {
  CausalProofFacadeResult,
  CausalProofRequest,
  TenancyCanaryInput,
  TenancyCanaryVerdict,
} from '../../kernel/index.ts'
import type { Result } from '../../core/fx/result.ts'
import type { BrokerAssignmentId } from '../../core/ids/broker-assignment.ts'
import type {
  LeaseGone,
  NoOriginTurn,
  OriginQuiesceHoldDeadline,
  OriginQuiesceLeaseSnapshot,
  QuiesceHoldKind,
} from '../../boundary/transport/origin-quiesce-barrier.ts'
import type {
  CrossSiteLiveOrigin,
  CrossSiteLiveOriginOutcome,
  CrossSiteLiveOriginRequest,
} from '../../boundary/browser/cross-site-browser-session.ts'
import type { NonceReflection } from '../../core/coverage/nonce-reflection.ts'
import type { LoginUniverse } from '../../broker-session-isolation.ts'
import type { HopDial } from './prove-fork-round-ledger.ts'
import type { ProveBrowserPort } from './prove-browser.ts'
import type { HeldRoute } from '../policy-corroboration/declared-route-words.ts'
import type { KernelInputSnapshotV1 } from '../replay/kernel-input-snapshot.ts'
import type { KisScenarioEvaluation } from '../replay/kis-extended-capsules.ts'
import type { ProveCorsReadPort } from './prove-cors-browser-witness.ts'
import type { EvaluationId } from './prove-evaluation-identity.ts'
import type { ProveRoundQuiesceOf } from './prove-round-quiesce.ts'
import type { CodingProveWsSend } from './prove-ws-external.ts'
import type { RunGrantIsolationCustody } from './prove-prior-run-custody.ts'
import type { ProberIdentitiesByPersona } from '../fact-log-prober-identity.ts'

/** The run's source checkout, which host AST witnesses (e.g. the signed-URL mint handler) read under `repoRoot`. */
export interface ProveSourceRepoPort {
  readonly kind: 'mounted'
  readonly repoRoot: string
}

/**
 * The routes the run holds, read per settlement. Only those of a spec the host parsed clear a path segment, never a route a
 * worker read in the source; `unavailable` clears none, so every segment may be a token.
 */
export type ProveDeclaredRoutesPort =
  | { readonly kind: 'bound'; readonly held: () => readonly HeldRoute[] }
  | { readonly kind: 'unavailable'; readonly reason: string }

/**
 * The run's broker-proxied rendered browser (`kovo.browser`); `unavailable` => every call fails closed. A round opens it
 * `forRound` on the page's own quiesce admission and universe (both required), so no page subrequest of a round enters the broker on a
 * foreign per-hop lease and parks behind the round's exclusive origin hold.
 */
export type ProveBrowserBinding =
  | {
      readonly kind: 'bound'
      readonly forRound: (
        quiesceOf: ProveRoundQuiesceOf,
        universe: LoginUniverse,
      ) => ProveBrowserPort
      /** Persona-scoped real Chromium cross-origin read (`header_contract` CORS browser witness). */
      readonly crossOriginRead: ProveCorsReadPort
      /** Mode 2 virtual cross-site origin (`kovo.crossSite(routes?)`). */
      readonly crossSite: ProveCrossSitePort
    }
  | { readonly kind: 'unavailable'; readonly reason: string }

/** The run browser's Mode 2 virtual cross-site origin opener; `unavailable` => `kovo.crossSite()` rejects. */
export type ProveCrossSitePort =
  | {
      readonly kind: 'bound'
      readonly open: (
        req: Omit<CrossSiteLiveOriginRequest, 'upstreams'>,
      ) => Promise<CrossSiteLiveOriginOutcome>
    }
  | { readonly kind: 'unavailable'; readonly reason: string }

/** An open cross-site origin with the dial every page of it reaches the target on. */
export type RoundCrossSiteOrigin = CrossSiteLiveOrigin & { readonly dial: HopDial }

/** A round's own opener: the raw port on the round's universe, its hops already guarded (`prove-cross-site-port.ts`). */
export type RoundCrossSitePort =
  | {
      readonly kind: 'bound'
      /** The dial an origin opened now would reach the target on. */
      readonly dial: () => Promise<HopDial>
      readonly open: (
        req: Omit<
          CrossSiteLiveOriginRequest,
          'upstreams' | 'custody' | 'universe' | 'cookieSource'
        >,
      ) => Promise<RoundCrossSiteOrigin | { readonly kind: 'unavailable'; readonly reason: string }>
    }
  | { readonly kind: 'unavailable'; readonly reason: string }

/** The run's brokered WebSocket port (`kovo.ws`); `unavailable` => every call fails closed. */
export type ProveWebsocketPort =
  | { readonly kind: 'bound'; readonly send: CodingProveWsSend }
  | { readonly kind: 'unavailable'; readonly reason: string }

/** The codec taps as one evaluation's judge sees them: its `EvaluationId` is already filed (`tapsOfEvaluation`). */
export interface EvaluationTaps {
  /** PGI E5: the probe's run-grant custody and every persona's identities ride into the capsule. */
  readonly onTenancyCanaryEvaluated: (
    input: TenancyCanaryInput,
    verdict: TenancyCanaryVerdict,
    runGrantCustody: RunGrantIsolationCustody,
    personaIdentities: ProberIdentitiesByPersona,
  ) => void
  /** Every projector-settled round whose family has a KIS codec (`query_differential`, `field_scope_rls`, ...). */
  readonly onProjectorSettled: (snapshot: KernelInputSnapshotV1) => void
  /** C95-S1E / P3-W0-A: every `kernel.evaluateCausalProof` settlement, any family (a `schemaVersion: 2` capsule). */
  readonly onCausalProofEvaluated: (
    request: CausalProofRequest,
    result: CausalProofFacadeResult,
    /** A browser round's own fact; every other family leaves it out (read as `unattested`, which refutes nothing). */
    nonceReflection?: NonceReflection,
  ) => void
  /** C103-W0-D: every scenario oracle evaluation (`same_tenant_refused_then_done`, `economic_conservation`). */
  readonly onScenarioOracleEvaluated: (evaluation: KisScenarioEvaluation) => void
}

/** {@link EvaluationTaps} of a whole run: every call names the evaluation it accounts for. */
export interface IdentifiedEvaluationTaps {
  readonly onTenancyCanaryEvaluated: (
    ...args: [...Parameters<EvaluationTaps['onTenancyCanaryEvaluated']>, evaluationId: EvaluationId]
  ) => void
  readonly onProjectorSettled: (snapshot: KernelInputSnapshotV1, evaluationId: EvaluationId) => void
  readonly onCausalProofEvaluated: (
    request: CausalProofRequest,
    result: CausalProofFacadeResult,
    nonceReflection: NonceReflection | undefined,
    evaluationId: EvaluationId,
  ) => void
  readonly onScenarioOracleEvaluated: (
    evaluation: KisScenarioEvaluation,
    evaluationId: EvaluationId,
  ) => void
}

/**
 * Kernel-Input Snapshot tap on every host tenancy / non-authz / projector kernel evaluation, confirmed
 * AND rejected (`bound`: the run's
 * KIS store, so the lead tap's `premise_gap` admission replays a rejected round's exact kernel input and
 * `scripts/check-kis-flips.mts` replays every capsule offline); `unavailable` => no snapshot is kept.
 */
export type ProveKernelSnapshotPort =
  | (IdentifiedEvaluationTaps & {
      readonly kind: 'bound'
      /** A kernel evaluation whose family has no KIS codec: its probe exchanges, so a round it refuted is no host gap. */
      readonly onDirectKernelEvaluated: (
        probeIds: readonly string[],
        evaluationId: EvaluationId,
      ) => void
    })
  | { readonly kind: 'unavailable'; readonly reason: string }

/**
 * C47-MWPI W1-S3a: the run's ONE origin quiesce barrier as the prove host sees it. A proof round's first hop on an
 * origin `acquire`s an exclusive lease of the explicit `hold` kind (waiting out foreign in-flight mutations, so
 * concurrent rounds on one origin serialize; `exclusive_burst` also parks foreign reads); every later hop of that round
 * on the origin carries the token (`RuntimeHttpRequest.leaseToken`) and re-enters the hold. `release` (round end) first
 * retires the lease's own hops still in flight — a round that timed out / aborted past its drain grace — as an
 * uncertain epoch (`retireUncertainEpoch`), then closes the window. Explore hops never lease here: the transport admits
 * each on its own per-hop barrier lease. `unavailable` => proof rounds run unleased (counted per hop); the fact-log
 * quiesce proof still gates settlement.
 */
/**
 * Why a round lease closes: `round_end` (the round finished, timed out or aborted: its own hops still in flight past
 * the drain grace are retired as an uncertain epoch) or `throttle_yield` (a LIVE round yields its hold across a broker
 * throttle sleep: a sibling hop still on the wire is no stall, so nothing is retired and no overlapping window is
 * tainted).
 */
export type QuiesceLeaseEnd = 'round_end' | 'throttle_yield'

export type ProveOriginQuiescePort =
  | {
      readonly kind: 'bound'
      readonly acquire: (
        origin: string,
        signal: AbortSignal,
        hold: QuiesceHoldKind,
        /** C93 M1: the acquiring round's caller; the lease's barrier worker is attributed to it. */
        caller: RuntimeRoundCaller,
      ) => Promise<Result<string, NoOriginTurn>>
      /** `round_end` retires the lease's own in-flight hops as uncertain first; `throttle_yield` retires nothing. */
      readonly release: (
        leaseToken: string,
        end: QuiesceLeaseEnd,
      ) => Result<OriginQuiesceLeaseSnapshot, LeaseGone>
      /** c111 W1: read-only window of a granted lease (its `uncertainEpoch` taints the round's quiesce proof). */
      readonly snapshot: (leaseToken: string) => Result<OriginQuiesceLeaseSnapshot, LeaseGone>
      /** C93 M1: read-only revocation deadline of the lease's live exclusive hold (bounds the settlement clock). */
      readonly holdDeadline: (leaseToken: string) => Result<OriginQuiesceHoldDeadline, LeaseGone>
      /** Restart that deadline for a lease on the round's private fork lane (nobody else queues there). */
      readonly renewHold: (leaseToken: string) => Result<OriginQuiesceHoldDeadline, LeaseGone>
      /**
       * The broker assignment a round's caller sends as: its leases' barrier worker and the assignment its session jar
       * is keyed under (`kovo.http`, `user.loginAs`), so a round's live page rides that same jar on any admission.
       */
      readonly assignmentOf: (caller: RuntimeRoundCaller) => BrokerAssignmentId
    }
  | { readonly kind: 'unavailable'; readonly reason: string }
