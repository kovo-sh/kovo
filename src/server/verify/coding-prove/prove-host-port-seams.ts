/**
 * Prove-host port seams (`layer: verify`): the injected run-scoped port ADTs (guard anchors, source repo, browser,
 * cross-site, WebSocket, kernel snapshot tap, origin quiesce) `CodingProveHostOptions` carries. Re-exported by
 * `prove-host-core.ts`.
 */
import type {
  RbacGuardAnchorListing,
  RuntimeRoundCaller,
} from '../../core/ports/kovo-scan-runtime.ts'
import type {
  CausalProofFacadeResult,
  CausalProofRequest,
  HeaderContractInput,
  HeaderContractVerdict,
  IntraTenantRbacInput,
  IntraTenantRbacVerdict,
  TenancyCanaryInput,
  TenancyCanaryVerdict,
} from '../../kernel/index.ts'
import type {
  OriginQuiesceHoldDeadline,
  OriginQuiesceLeaseSnapshot,
  QuiesceHoldKind,
} from '../../boundary/transport/origin-quiesce-barrier.ts'
import type {
  CrossSiteLiveOriginOutcome,
  CrossSiteLiveOriginRequest,
} from '../../boundary/browser/cross-site-browser-session.ts'
import type { ProveBrowserPort } from './prove-browser.ts'
import type { NonAuthzSnapshotTap } from '../inline/non-authz-dispatch.ts'
import type { KisScenarioEvaluation } from '../replay/kis-extended-capsules.ts'
import type { ProveCorsReadPort } from './prove-cors-browser-witness.ts'
import type { ProveRoundQuiesceOf } from './prove-round-quiesce.ts'
import type { CodingProveWsSend } from './prove-ws-external.ts'
import type { SealedHostBindingLedger } from './prove-binding-ledger.ts'
import type { RunGrantIsolationCustody } from './prove-prior-run-custody.ts'

/** One host-verified source guard anchor (`kovo-run --prove --guard-anchor <relPath:line> --guard-scope <scope>`). */
export type ProveGuardAnchorVerdict =
  | {
      readonly verified: true
      readonly file: string
      readonly line: number
      readonly symbol: string
      readonly requiredRole: string
      readonly guardPattern: string
    }
  | { readonly verified: false; readonly reason: string }

/**
 * Auto-resolution of an operation's white-box route guard (no `--guard-anchor`): the policy model's verified premise
 * site, re-verified by the same AST verifier (`verify`), so it binds only a guard with a resolved deny-exit body.
 */
export type ProveGuardAnchorResolution =
  | {
      readonly kind: 'resolved'
      /** The `relPath:line` anchor the verifier accepted. */
      readonly anchor: string
      readonly verdict: Extract<ProveGuardAnchorVerdict, { verified: true }>
    }
  | { readonly kind: 'unresolved'; readonly reason: string }

/**
 * Source guard-anchor verifier the RBAC settlement binds `--guard-anchor` / `kovo.bind({ guardAnchor })` through, and
 * auto-resolves the probe operation's verified route guard with when neither names one (injected: `verify` never
 * imports the `discovery` AST verifier). `unavailable` (no mounted source repo) fails every anchored round closed.
 */
/**
 * The run's white-box source checkout for host AST witnesses (e.g. the signed-URL mint handler): `mounted` reads under
 * `repoRoot`; `unavailable` (black-box run, no lab workspace) fails every source-attested settlement closed.
 */
export type ProveSourceRepoPort =
  | { readonly kind: 'mounted'; readonly repoRoot: string }
  | { readonly kind: 'unavailable'; readonly reason: string }

export type ProveGuardAnchorPort =
  | {
      readonly kind: 'mounted'
      readonly verify: (input: {
        readonly anchor: string
        readonly operationKey: string
        readonly scope: 'target' | 'sibling'
      }) => ProveGuardAnchorVerdict
      readonly resolve: (input: { readonly operationKey: string }) => ProveGuardAnchorResolution
      /** Every policy-model operation whose route guard `resolve` binds (argument-less `kovo-run --premise`). */
      readonly list: () => readonly RbacGuardAnchorListing[]
    }
  | { readonly kind: 'unavailable'; readonly reason: string }

/**
 * The run's broker-proxied rendered browser (`kovo.browser`); `unavailable` => every call fails closed. A round opens it
 * `forRound` on the round's own quiesce admission (required), so no page subrequest of a round enters the broker on a
 * foreign per-hop lease and parks behind the round's exclusive origin hold.
 */
export type ProveBrowserBinding =
  | {
      readonly kind: 'bound'
      readonly forRound: (quiesceOf: ProveRoundQuiesceOf) => ProveBrowserPort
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

/** The run's brokered WebSocket port (`kovo.ws`); `unavailable` => every call fails closed. */
export type ProveWebsocketPort =
  | { readonly kind: 'bound'; readonly send: CodingProveWsSend }
  | { readonly kind: 'unavailable'; readonly reason: string }

/**
 * Kernel-Input Snapshot tap on every host RBAC / tenancy / non-authz / `header_contract` kernel evaluation, confirmed
 * AND rejected (`bound`: the run's
 * KIS store, so the lead tap's `premise_gap` admission replays a rejected round's exact kernel input and
 * `scripts/check-kis-flips.mts` replays every capsule offline); `unavailable` => no snapshot is kept.
 */
export type ProveKernelSnapshotPort =
  | {
      readonly kind: 'bound'
      readonly onRbacKernel: (input: IntraTenantRbacInput, verdict: IntraTenantRbacVerdict) => void
      /** OB-W1C / PGI E5: the sealed host binding ledger and the probe's run-grant custody ride into the capsule. */
      readonly onTenancyCanaryEvaluated: (
        input: TenancyCanaryInput,
        verdict: TenancyCanaryVerdict,
        bindingLedger: SealedHostBindingLedger,
        runGrantCustody: RunGrantIsolationCustody,
      ) => void
      /** C94 M6: the one non-authz tap (`browser_exec`, key-safe `oob_custody`, ...). */
      readonly onNonAuthzEvaluated: NonAuthzSnapshotTap
      readonly onHeaderContractEvaluated: (
        input: HeaderContractInput,
        verdict: HeaderContractVerdict,
      ) => void
      /** C95-S1E / P3-W0-A: every `kernel.evaluateCausalProof` settlement, any family (a `schemaVersion: 2` capsule). */
      readonly onCausalProofEvaluated: (
        request: CausalProofRequest,
        result: CausalProofFacadeResult,
      ) => void
      /** C103-W0-D: every scenario oracle evaluation (`same_tenant_refused_then_done`, `economic_conservation`). */
      readonly onScenarioOracleEvaluated: (evaluation: KisScenarioEvaluation) => void
    }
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
export type ProveOriginQuiescePort =
  | {
      readonly kind: 'bound'
      readonly acquire: (
        origin: string,
        signal: AbortSignal,
        hold: QuiesceHoldKind,
        /** C93 M1: the acquiring round's caller; the lease's barrier worker is attributed to it. */
        caller: RuntimeRoundCaller,
      ) => Promise<string>
      readonly release: (leaseToken: string) => OriginQuiesceLeaseSnapshot
      /** c111 W1: read-only window of a granted lease (its `uncertainEpoch` taints the round's quiesce proof). */
      readonly snapshot: (leaseToken: string) => OriginQuiesceLeaseSnapshot
      /** C93 M1: read-only revocation deadline of the lease's live exclusive hold (bounds the settlement clock). */
      readonly holdDeadline: (leaseToken: string) => OriginQuiesceHoldDeadline
      /**
       * The broker assignment a round's caller sends as: its leases' barrier worker and the assignment its session jar
       * is keyed under (`kovo.http`, `user.loginAs`), so a round's live page rides that same jar on any admission.
       */
      readonly assignmentOf: (caller: RuntimeRoundCaller) => string
    }
  | { readonly kind: 'unavailable'; readonly reason: string }
