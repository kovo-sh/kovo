/** KovoScanRuntime port shapes: proof-script / explore-script inputs, outcomes, and witnesses (re-exported by `kovo-scan-runtime.ts`). */
import type { EgressUniverse } from '../ids/exchange-universe.ts'
import type { ExploreSensorFacts } from './host-sensor-digest.ts'
import type { RedirectTargetFact } from '../http/redirect-target-types.ts'
import type {
  PolicySealedEscalation,
  ProofConfirmCalibration,
  ProofConfirmEscalation,
} from './prove-confirm-escalation.ts'
import type { RuntimeRoundCaller } from './kovo-scan-runtime-http.ts'

export type ProofScriptErrorClass = 'sandbox_timeout' | 'http_error' | 'script_error'

/**
 * One global `afterEach(fn)` cleanup failure, recorded by the host and never swallowed (never a verdict input: the
 * verdict settled before any cleanup ran): a cleanup request answered non-2xx, the cleanup threw, or the cleanup time
 * limit ran out before it finished (`abandoned`: `in_flight` had started, so its writes may or may not have landed;
 * `not_started` never ran). `round` 0 is an explore round.
 */
export type ProofCleanupWarning =
  | {
      readonly kind: 'non_2xx'
      readonly round: 0 | 1 | 2
      readonly method: string
      readonly path: string
      readonly status: number
    }
  | {
      readonly kind: 'threw'
      readonly round: 0 | 1 | 2
      readonly name: string
      readonly message: string
    }
  | {
      readonly kind: 'abandoned'
      readonly round: 0 | 1 | 2
      readonly progress: 'in_flight' | 'not_started'
    }

/**
 * `kovo-run --premise '<METHOD> <path>' --as <persona>`: a zero-send query running the intra_tenant_rbac premise
 * cascade on one operation.
 */
export interface RbacPremiseQuery {
  readonly kind: 'operation'
  readonly method: string
  /** Origin-relative path (`/a/b?q`) or an absolute in-scope URL. */
  readonly target: string
  readonly persona: string
}

/** The premise source the settlement cascade would bind first (live witness > named anchor > auto guard). */
export type RbacPremiseSource = 'live_witness' | 'named_anchor' | 'auto_guard'

/** One cascade step's outcome on the query's synthetic probe view (`unavailable` = the host has no such seam). */
export type RbacPremiseStep<Resolved> =
  | ({ readonly status: 'resolved' } & Resolved)
  | { readonly status: 'unresolved'; readonly reason: string }
  | { readonly status: 'unavailable'; readonly reason: string }

/**
 * The query's answer, computed over the run's current settlement inputs with zero HTTP egress: `denialWitnessCount` is
 * a rejection's `role_premise_gap` fact and `unresolved` the reject code a served probe settles with.
 */
export type RbacPremiseQueryResult =
  | {
      readonly ok: true
      readonly kind: 'operation'
      readonly probe: {
        readonly method: string
        readonly origin: string
        readonly path: string
        readonly persona: string
        readonly tenant: string | null
        readonly role: string | null
      }
      readonly roleLedger: 'bound' | 'unavailable'
      readonly denialWitnessCount: number
      readonly unresolved: string | null
      readonly namedAnchor:
        | RbacPremiseStep<{ readonly anchor: string }>
        | { readonly status: 'not_named' }
      readonly autoGuard: RbacPremiseStep<{ readonly anchor: string }>
      readonly binds: RbacPremiseSource | null
    }
  | {
      readonly ok: false
      readonly error: 'unknown_persona' | 'target_out_of_scope' | 'invalid_target'
      readonly hint: string
    }

/** How a universal proof settled a claim: a candidate's own mode claim (`null`: its default), or the composite chain its wire showed. */
export type ClaimSettlement =
  | { readonly kind: 'mode'; readonly mode: string | null }
  | { readonly kind: 'chain_composite' }

/** Which claim of a universal proof a confirmation is: the candidate oracle and how it settled. */
export interface SettledProofClaim {
  readonly oracle: string
  readonly settledAs: ClaimSettlement
}

export interface ProofScriptInput {
  readonly oracle: string
  readonly script: string
  readonly hypothesis?: string
  readonly opId?: string
  readonly targetPath?: string
  readonly mode?: string
  /** Host-supplied role premise for `intra_tenant_rbac` (never forged by untrusted proof scripts). */
  readonly rolePremise?: Readonly<Record<string, unknown>> | null
  /** Per-round wall-clock timeout in ms (defaults to >= 30_000 ms). */
  readonly timeoutMs?: number
  /** Host-supplied retest scope of a universal proof: it judges these claims alone (absent: every claim its facts admit). */
  readonly onlyClaims?: readonly SettledProofClaim[]
  /** Optional read-only arguments injected into `kovo.args`. */
  readonly args?: Readonly<Record<string, unknown>>
  /** `--dry-run`: static preflight + registry contract listing only (no round, request, verdict or tap). */
  readonly dryRun?: boolean
  /** Host-supplied frozen explore `kovo.state` snapshot both rounds read (`set` / `del` stay round-local). */
  readonly stateSnapshot?: Readonly<Record<string, unknown>>
  /** `--parent-receipt`: confirmed receipt ids of THIS run the proof chains from (FindingSink lineage only). */
  readonly parentReceiptIds?: readonly string[]
  /** The id the run board knows this proof by (`<worker>:p<N>`). Absent: a caller without a board. */
  readonly roundId?: string
  /** C93 M1: host-stamped caller of both rounds (worker-scoped leases + jars). Absent => `run_session`. */
  readonly caller?: RuntimeRoundCaller
}

/** `failedStage` of a `dryRun` outcome: the static preflight checklist only (no round, never a coverage attempt). */
export const PROVE_DRY_RUN_STAGE = 'dry_run'

/**
 * The unified `--dry-run` registry contract: the verdict IS the discriminant (`dry_run_ready` exits 0,
 * `dry_run_contract_gaps` exits 2), never a separate always-set `ready` / `dryRun` flag beside it.
 */
export interface DryRunResult {
  readonly reasonCode: 'dry_run_ready' | 'dry_run_contract_gaps'
  readonly oracle: string
  /** One line per registry mode contract / settlement gap / host capability (`ProofRegistryContract.lines`). */
  readonly checklist: readonly string[]
  readonly expectedRoles: ProofScriptExpectedRoles | null
}

/**
 * A `--prove` script the host's static check refused before Round 1 (zero requests sent): the refused token's
 * `script:<line>:<col>`, the plain-English `headline`, the aligned `codeFrame` (flat lines: source then carets) and the
 * `next` fix lines (`prove-ts-typecheck.ts`).
 */
export interface ProofScriptTypeError {
  readonly at: string
  readonly headline: string
  readonly codeFrame: readonly string[]
  readonly next: readonly string[]
}

/**
 * The decisive probe of a rejecting round, straight off the host's record. `probeAnchor` says how the host picked it:
 * `tagged` (the round's `probe` slot), `adjudicated` (the settlement named it), or `none` (neither: the round's race
 * arm or last exchange, a position and never an attested operation).
 */
export interface ProofDecisiveProbe {
  /** The probe's effective method (`effectiveMethodOf`: a `POST`'s override verb), as the hop tap keys it. */
  readonly probeMethod: string
  /** The probe's front-controller dispatch query (`dispatchQueryOf`, `''`: none), as the hop tap keys it. */
  readonly dispatch: string
  /** The host-sent route (`ProofScriptTimelineExchange.wireRoute`); `null`: no sound wire route exists. */
  readonly wireRoute: string | null
  readonly probeAnchor: 'tagged' | 'adjudicated' | 'none'
  /** The probe's host-attested actor persona. */
  readonly persona: string
  /** The protocol operation the probe's recorded request decodes to (`gql:query:x`); `null`: a plain REST request. */
  readonly protocolOp: string | null
  /**
   * Whether the probe's answer shows the target deciding this actor's access (`accessDecisionOf`). `unobserved`: a
   * `5xx`, a throttle, a validation refusal, a dead-session `401`, a login bounce, a refusal on a session the broker
   * does not vouch for, or a `404` / `410` on an operation the round never saw served, which never
   * settles as an enforced control.
   */
  readonly accessDecision: 'observed' | 'unobserved'
}

/**
 * The one target request a cross-site page made in a `browser_csrf` round's probe arm, read off the sealed CDP log. It is
 * Chromium's own hop, never a broker exchange, so the run fact log holds no exchange id for it.
 */
export interface ProofNavigatedTarget {
  readonly origin: string
  readonly method: string
  /** The request's pathname (no query). */
  readonly path: string
  /** The multiplexed operation it ran (`gql:mutation:x`; `null`: plain REST, or a request plane the log cut). */
  readonly protocolOp: string | null
  /** The victim persona whose browser sent it (`null`: the page carried none). */
  readonly persona: string | null
}

/** One write the broker was asked to add the app's anti-forgery token to, and whether it did. Never the token. */
export interface AntiForgeryWrite {
  readonly persona: string
  readonly method: string
  readonly isBound: boolean
}

/** One confirmed claim of a proof: a verdict of its own, holding no further one. */
export type ConfirmedProofClaim = Omit<ProofScriptOutcome, 'additionalConfirmations'>

export interface ProofScriptOutcome {
  readonly confirmed: boolean
  readonly oracle: string
  readonly round: 1 | 2
  readonly pathTemplate?: string
  /**
   * The decisive receipt probe's effective method (`effectiveMethodOf`; `null`: none cited), the method-exact board
   * subject. On a rejection: that of the receipt the sink refused, or of the navigated request it judged.
   */
  readonly probeMethod?: string | null
  /**
   * The decisive receipt probe's dispatch query (`dispatchQueryOf`), else the declarable pairs it sent
   * (`declarableQueryOf`); `''`: neither, `null`: none cited. On a rejection: only of a receipt the sink refused.
   */
  readonly probeDispatch?: string | null
  /** That probe's decoded protocol operation (`null`: none cited, or plain REST), stamped where `probeMethod` is. */
  readonly probeProtocolOp?: string | null
  /** Origin the decisive probe exchange was recorded on (attached by the seam; absent: the host attests none). */
  readonly probeOrigin?: string
  /** The personas the deciding round's host record shows owning its object (`attestedOwnersOf`; absent: no round ran). */
  readonly attestedOwners?: readonly string[]
  /** Rejection of a settled round only: the rejecting round's decisive probe (`null`: it recorded no exchange). */
  readonly decisive?: { readonly probe: ProofDecisiveProbe | null }
  /** `browser_csrf` / `browser_sso` rejection only: the request it judged (absent: none). A confirmation's receipt holds its own. */
  readonly navigatedTarget?: ProofNavigatedTarget
  /**
   * A `query_differential` `true_arm_error` rejection only: `refused` when the target served the benign baseline and
   * refused every mutated arm (a `400` / `422` or an access decision); `undecided` for anything else (a `5xx`, a mix).
   * A `compute_expr` rejection of uploaded code: `inert` when the app kept every file as sent and ran none.
   */
  readonly mutatedInput?: 'refused' | 'inert' | 'undecided'
  readonly failedStage?: string
  readonly reasonCode?: string
  readonly errorClass?: ProofScriptErrorClass
  /** `settlement_transport_error` rejection only: the transport's own code of the failed send (`ECONNRESET`, `ws_EPIPE`). */
  readonly sendCode?: string
  readonly hint?: string
  /** Set only by the prove host's preflight refusal: no round ran and zero requests were sent (`kovo-run` exit 2). */
  readonly preflightRefused?: true
  /** Rejection only: every hop of the rejecting round dialed a lab copy, so the live target's outage cannot explain it. */
  readonly copiesOnly?: true
  readonly receipt?: Readonly<Record<string, unknown>>
  /** Confirmed universal proof only: which claim this verdict is, so a retest of its finding judges that claim alone. */
  readonly settledClaim?: SettledProofClaim
  /** Confirmed only: Round 1's writes that asked for an anti-forgery token; a retest compares its own round with them. */
  readonly antiForgeryWrites?: readonly AntiForgeryWrite[]
  /** Host-minted id of the confirmed receipt (`<runId>:<exchangeIds>`); absent unless `confirmed`. */
  readonly receiptId?: string
  /** Rejection only: compact per-exchange lines of the rejecting round (keys and statuses, never values). */
  readonly trace?: readonly string[]
  /** Rejection only, Round 2: the first step whose status diverged from Round 1. */
  readonly roundDiff?: ProofScriptRoundDiff
  /** Rejection only: settlement role tags the oracle needs vs the tags the rejecting round carried. */
  readonly expectedRoles?: ProofScriptExpectedRoles
  /** Rejection only: buffered (mint-scrubbed) `console.*` lines of each round that ran. */
  readonly console?: { readonly round1: readonly string[]; readonly round2: readonly string[] }
  /** Rejection only (`script_error`): 1-based script line of the error (the verdict's code frame points at it). */
  readonly errorLine?: number
  /** Preflight script-text refusal at an exact line + column only: rendered as the `type_error` stdout document. */
  readonly typeError?: ProofScriptTypeError
  /** Confirmed only: the FindingSink's calibration of the persisted receipt (`seam-host-receipt.ts`). */
  readonly calibration?: ProofConfirmCalibration
  /** Confirmed only: raw post-confirm host facts (`seam-confirmed-escalation.ts`); never a kernel input. */
  readonly escalation?: ProofConfirmEscalation
  /** Rejection whose live effect is sealed for policy review only: raw host facts of it (same seam); never a kernel input. */
  readonly sealedEscalation?: PolicySealedEscalation
  /** Rejection of a settled round only: structured host facts serialized on stdout as `ProveRejectionDiff` v1. */
  readonly rejectionFacts?: ProveRejectionFactsWire
  /**
   * Universal (flagless `kovo.prove`) set only: on a rejection every NON-first candidate's own rejection facts in menu
   * order (the first candidate's are `rejectionFacts`); on a confirmation each round's candidates a failed settlement
   * send left unjudged. Absent: a declared oracle or nothing beside the verdict.
   */
  readonly candidateRejects?: readonly ProveCandidateRejectWire[]
  /** Rejection of a settled round only: the script position the verdict's code frame points at. */
  readonly unsatDiagnostic?: ProveUnsatDiagnosticWire
  /** Rejection of a settled round only: the rejecting round's host-recorded exchanges (the verdict's `timeline:`). */
  readonly timeline?: readonly ProofScriptTimelineExchange[]
  /**
   * Confirmed universal set only: every other distinct kernel confirmation both rounds share, each a verdict with its own
   * receipt (absent: none).
   */
  readonly additionalConfirmations?: readonly ConfirmedProofClaim[]
  /** Every round's `afterEach` cleanup failures, in round order (absent: none); rendered above the verdict. */
  readonly cleanupWarnings?: readonly ProofCleanupWarning[]
}

/**
 * A rejection's script position (`unsat-diagnostic-ir.ts`): the thrown line, else the probe's `kovo.*` call site, else
 * the last script call site (`null`: none); `col` is null for a thrown line or a line the privacy boundary rewrote.
 */
export interface ProveUnsatDiagnosticWire {
  readonly span: { readonly line: number; readonly col: number | null } | null
}

/** One host-recorded exchange of a rejecting round (host exchange id, actor persona, wire method, script path, status). */
export interface ProofScriptTimelineExchange {
  readonly exchangeId: string
  /** The hop's host-attested actor persona (the route ledger's sighting persona). */
  readonly persona: string
  readonly method: string
  /** Script-authored pathname (mint HANDLES, never plaintexts): the rendered `timeline:` row. */
  readonly path: string
  /**
   * The host-sent pathname with every egress-substituted segment folded to `:id` (never a handle or a plaintext): the
   * route ledger's sighting key, so it agrees with explore's wire paths. `null`: the substitution changed the segment
   * count, so no sound wire route exists.
   */
  readonly wireRoute: string | null
  readonly status: number
}

/**
 * c85 W3-DEL-a: the wire contract of a rejection's structured host facts. `verify` owns the closed witness / gap /
 * wire-fact unions (`prove-rejection-facts.ts`); `core` pins only the discriminants and the truncation telemetry.
 */
export interface ProveRejectionFactsWire {
  /** `null`: the settlement attached no structured witness. */
  readonly witness: { readonly kind: string } | null
  readonly contractGaps: readonly { readonly slot: string }[]
  /** A registered physical byte ceiling clipped a target-derived leaf of the facts (`bytes` = clipped total). */
  readonly truncation:
    | { readonly truncated: false }
    | { readonly truncated: true; readonly ceiling: string; readonly bytes: number }
}

/** One rejected candidate of a universal set: its oracle, reason, stage and its own structured rejection facts. */
export interface ProveCandidateRejectWire {
  readonly oracle: string
  readonly reasonCode: string
  readonly failedStage: string | null
  readonly facts: ProveRejectionFactsWire
}

/**
 * c85 W0: secret-free host facts a rejection rests on: the settling stage and the rejecting round's per-exchange keys
 * and statuses (never values; `trace` is empty when the round sent no request).
 */
export interface RejectWitness {
  readonly failedStage: string
  readonly round: 1 | 2
  readonly trace: readonly string[]
}

/**
 * c85 W0: closed 4-arm prove outcome. A confirmation exists only with its host-minted `receiptId`, a rejection
 * only with a reason code + `RejectWitness`; `preflight_refused` ran no round and sent zero requests. `Code` is the
 * closed reject registry (`verify` binds it; `core` cannot import it). Additive until W3-DEL-a retires the flat record.
 */
export type ProofScriptOutcomeAdt<Code extends string> = Readonly<
  | { kind: 'confirmed'; oracle: string; round: 1 | 2; receiptId: string }
  | { kind: 'rejected'; oracle: string; reasonCode: Code; witness: RejectWitness }
  | { kind: 'preflight_refused'; oracle: string; reasonCode: Code }
  | { kind: 'errored'; oracle: string; round: 1 | 2; errorClass: ProofScriptErrorClass }
>

export interface ProofScriptRoundDiff {
  /** 1-based exchange index inside the round. */
  readonly step: number
  readonly persona: string | null
  readonly method: string | null
  readonly path: string | null
  /** `null` when the round never reached this step. */
  readonly r1Status: number | null
  readonly r2Status: number | null
}

export interface ProofScriptExpectedRoles {
  readonly settlement: string
  readonly required: readonly string[]
  readonly present: readonly string[]
  readonly missing: readonly string[]
}

/** Explore mode (`kovo-run` without `--prove`): one isolated, zero-custody round that never settles. */
export interface ExploreScriptInput {
  readonly script: string
  readonly args?: Readonly<Record<string, unknown>>
  /** Wall-clock bound of the single round (defaults to the host's proof-round timeout). */
  readonly timeoutMs?: number
  /**
   * Host-supplied (never script-supplied) worker scratch binding: every exchange of the round is archived untruncated
   * (exact-scrubbed) under `<scratchDir>/exchanges/`, cited at `containerDir` (default `/kovo-scratch/exchanges`).
   * `shared` is the run-shared plane (`/kovo-shared`): browser frames append to its `wire-index.jsonl` and
   * `kovo.fetchPageBundles` archives exact-scrubbed page / bundle bodies under its `bundles/`.
   */
  readonly archive?: {
    readonly scratchDir: string
    readonly containerDir?: string
    readonly shared: RuntimeSharedPlaneBinding
    /** The worker's explore script id (`r<N>`): exchanges are archived as `exchanges/<runTag>-e<M>.body`. */
    readonly runTag: string
  }
  /** C93 M1: host-stamped caller of the round (worker-scoped hop jars). Absent => `run_session`. */
  readonly caller?: RuntimeRoundCaller
}

/** Host directory of the run-shared plane plus the path commands see it at (`/kovo-shared` when mounted). */
export interface RuntimeSharedPlaneBinding {
  readonly dir: string
  readonly containerDir: string
}

/** One body to archive: what it is, where it came from (url + persona NAME) and whether the response was clipped. */
export interface PageBundleSaveInput {
  readonly kind: 'html' | 'js'
  readonly body: string
  readonly url: string
  readonly persona: string
  /** The fetched response body was already clipped upstream (before the archive's own ceiling). */
  readonly upstreamTruncated: boolean
}

/** One archived body: its container-visible path, on-disk bytes, and whether it is clipped (transport or archive). */
export interface PageBundleFile {
  readonly path: string
  readonly bytes: number
  readonly bodyTruncated: boolean
}

/**
 * Run-shared, content-addressed bundle archive (`<shared>/bundles/<sha12>.{html,js}`, cited under
 * `/kovo-shared/bundles/`): persists one exact-scrubbed body and appends its `{url, persona, path, bytes,
 * bodyTruncated}` line to `bundles/index.jsonl`. One instance per explore round feeds both `kovo.fetchPageBundles`
 * and every script chunk a `kovo.browser` visit loads, so identical bodies share one file.
 */
export interface PageBundleArchive {
  save(input: PageBundleSaveInput): PageBundleFile
}

export interface ExploreScriptExchange {
  readonly exchangeId: string
  /** The copy of the target that answered: the live one, or the round's disposable fork. */
  readonly universe: EgressUniverse
  readonly persona: string
  readonly method: string
  readonly path: string
  readonly status: number
  readonly bytes: number
  readonly preview: string
  /** Secret-free request body metadata (byte length + sha256), never the raw body. */
  readonly requestBody?: { readonly bytes: number; readonly sha256: string }
  /** Raw host fact: the `3xx` `Location` resolved to this round's minted `redirectCanary` origin (exact equality). */
  readonly redirectCanaryOrigin?: string
  /** Where a `3xx` answer's `Location` points, scrubbed (`redirectTargetOf`); absent = no `3xx` / `Location`. */
  readonly redirectTarget?: RedirectTargetFact
  /** `sha256:<hex>` of the FULL exact-scrubbed response body (not the clipped preview). */
  readonly bodyDigest: string
  /** Raw host facts: another principal's owned canary in the full response body (`[]` = none). */
  readonly foreignCanaryHits: readonly ExploreForeignCanaryHit[]
}

/** Which reading of the answer a canary hit was found in: its body, a decoded archive member, or a decoded PDF string. */
export type ExploreCanaryCarrier = 'body' | 'archive_member' | 'pdf_text'

/** Where one full-body canary hit sits in the exchange (the owner it names, its byte offset and scrubbed context). */
interface ExploreCanaryHitSite {
  /** The owning persona(s) (never the exchange's own actor; for a foreign `grant_seed` never its tenant either). */
  readonly persona: string
  readonly carrier: ExploreCanaryCarrier
  /** UTF-8 byte offset of the first occurrence in the {@link ExploreCanaryCarrier} text. */
  readonly offset: number
  /** Exact-scrubbed, `grant_seed`-masked context around the hit, bounded by `canaryHitContextBytes`. */
  readonly snippet: string
}

/**
 * `foreign_canary`: another principal's canary (an outranking declared-privileged reader is never one);
 * `vertical_canary`: a same-tenant reader ranked strictly below every holder read a planted grant seed.
 */
export type ExploreForeignCanaryHit =
  | (ExploreCanaryHitSite & {
      readonly relation: 'foreign_canary'
      readonly source: 'round_mint' | 'grant_seed'
    })
  | (ExploreCanaryHitSite & {
      readonly relation: 'vertical_canary'
      readonly source: 'grant_seed'
      /** The actor's host-declared privilege tier (its declared rank sits strictly below every seed holder's). */
      readonly actorPrivilege: 'low' | 'privileged'
    })

export interface ExploreScriptErrorInfo {
  readonly name: string
  readonly message: string
  readonly line?: number
  readonly errorClass: ProofScriptErrorClass
  readonly reasonCode?: string
}

/** The first time the run drew `(persona, status)` on an operation in one universe: which worker round, which exchange. */
export interface ExplorePriorSighting {
  readonly persona: string
  readonly status: number
  /** A `2xx` GraphQL answer that held errors and none of the fields asked for (left out: any other answer). */
  readonly graphqlRefused?: true
  readonly universe: 'canonical' | 'fork'
  readonly workerId: string
  readonly roundId: string
  readonly exchangeId: string
}

/** One operation an explore round sent that the run had already drawn answers on, in first-seen order. */
export interface ExplorePriorRow {
  readonly op: string
  readonly sightings: readonly ExplorePriorSighting[]
}

/** What every explore round reports, whether its script finished or failed. */
interface ExploreScriptRoundFacts {
  readonly consoleLines: readonly string[]
  readonly notes: readonly { readonly label: string; readonly detail?: string }[]
  readonly exchanges: readonly ExploreScriptExchange[]
  /** Same-origin XHR / fetch exchanges the round's `kovo.browser` visits captured (live browser recon). */
  readonly browserExchanges: number
  /** What the host's physical sensors saw before `afterEach` (absent: the round never opened). Never a proof. */
  readonly sensors?: ExploreSensorFacts
  /** The round's DevTools HAR 1.2 (`/kovo-scratch/rounds/r<N>/network.har`); absent => no scratch binding. */
  readonly roundHar?: RoundHarArtifact
  /** What the run had already drawn on the round's operations before it (absent: nothing, or no route ledger). */
  readonly prior?: readonly ExplorePriorRow[]
  /** The round's `afterEach` cleanup failures (absent: none). */
  readonly cleanupWarnings?: readonly ProofCleanupWarning[]
  /** `kovo.targetLogs` could read the round's log (absent: unavailable, or it ran on a lab copy); the 5xx / 422 hint reads it. */
  readonly targetLogs?: 'bound'
}

/** One explore round: a finished script may carry its return value, a failed one always names its error. */
export type ExploreScriptOutcome = ExploreScriptRoundFacts &
  (
    | {
        readonly ok: true
        readonly exitCode: 0
        readonly returnValue?: unknown
        readonly error?: undefined
      }
    | {
        readonly ok: false
        readonly exitCode: 1
        readonly returnValue?: undefined
        readonly error: ExploreScriptErrorInfo
      }
  )

/** A round's HAR artifact as the explore outcome cites it: the container path, or the write failure's code. */
export type RoundHarArtifact =
  | { readonly kind: 'written'; readonly path: string; readonly entries: number }
  | { readonly kind: 'write_failed'; readonly code: string }
