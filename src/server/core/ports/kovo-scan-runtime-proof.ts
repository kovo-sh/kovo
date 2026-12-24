/** KovoScanRuntime port shapes: proof-script / explore-script inputs, outcomes, and witnesses (re-exported by `kovo-scan-runtime.ts`). */
import type { ProofConfirmCalibration, ProofConfirmEscalation } from './prove-confirm-escalation.ts'
import type {
  AutoMatrixLeakCell,
  ExploreAutoMatrixAdmission,
  ExploreAutoMatrixRow,
} from './explore-auto-matrix.ts'
import type { ExploreAutoSettle } from './explore-auto-settle.ts'
import type { RuntimeRoundCaller } from './kovo-scan-runtime-http.ts'

export type ProofScriptErrorClass = 'sandbox_timeout' | 'http_error' | 'script_error'

/**
 * One global `afterEach(fn)` cleanup failure, recorded by the host and never swallowed (never a verdict input: the
 * verdict settled before any cleanup ran): a cleanup request answered non-2xx, or the cleanup threw. `round` 0 is an
 * explore round.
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

/** `kovo.bind({ guardAnchor, guardScope })`: a named source role guard (never binds: the static verifier is retired). */
export interface ProofScriptGuardAnchor {
  readonly anchor: string
  readonly scope: 'target' | 'sibling'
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
 * The query's answer, computed over the run's current settlement inputs with zero HTTP egress: `denialWitnessCount` /
 * `unresolved` carry the exact semantics of a `missing_role_restriction_premise` rejection's `role_premise_gap` facts.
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

export interface ProofScriptInput {
  readonly oracle: string
  readonly script: string
  readonly hypothesis?: string
  readonly opId?: string
  readonly targetPath?: string
  readonly mode?: string
  /** Host-supplied role premise for `intra_tenant_rbac` (never forged by untrusted proof scripts). */
  readonly rolePremise?: Readonly<Record<string, unknown>> | null
  /** `intra_tenant_rbac` source guard anchor; host-verified per round (never trusted as a premise as-is). */
  readonly guardAnchor?: ProofScriptGuardAnchor
  /** Per-round wall-clock timeout in ms (defaults to >= 30_000 ms). */
  readonly timeoutMs?: number
  /** Optional read-only arguments injected into `kovo.args`. */
  readonly args?: Readonly<Record<string, unknown>>
  /** `--dry-run`: static preflight + registry contract listing only (no round, request, verdict or tap). */
  readonly dryRun?: boolean
  /** Host-supplied frozen explore `kovo.state` snapshot both rounds read (`set` / `del` stay round-local). */
  readonly stateSnapshot?: Readonly<Record<string, unknown>>
  /** `--parent-receipt`: confirmed receipt ids of THIS run the proof chains from (FindingSink lineage only). */
  readonly parentReceiptIds?: readonly string[]
  /** C93 M1: host-stamped caller of both rounds (worker-scoped leases + jars). Absent => `run_session`. */
  readonly caller?: RuntimeRoundCaller
  /**
   * Host-stamped provenance of a host-authored proof (`prove-explore-auto-matrix.ts`): `explore_auto_matrix` = an
   * explore row's owner readback the host authored itself. Absent: a caller-authored script (`--prove`, floor).
   */
  readonly settlementSource?: ProofSettlementSource
  /**
   * Host-nominated third-tenant control peer of a host-authored write proof's DB row bracket, the same in both rounds
   * (`ExploreWriteReplay.controlPeer`). Absent: the bracket picks its own. An inadmissible nominee is never seated.
   */
  readonly bracketPeer?: string
}

/** A host-authored proof's provenance: today only the explore auto-matrix row proof (`ProofScriptInput`). */
export type ProofSettlementSource = 'explore_auto_matrix'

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
 * A host planted-row auto-matrix sweep's typed reading (`prove-auto-matrix.ts`): `wire_leak` when a root-cause group
 * leaked, `no_wire_leak` when a complete sweep of probed cells leaked none, else `inconclusive`; `summary` is the
 * rendered per-group line (clipped to the registered console line ceiling); `leakCells` every probe cell the wire
 * served a planted row to (`leaked` / `leaked_same_tenant_peer`) with its group's kernel token, so no reader parses
 * `summary`.
 */
export interface ProveAutoMatrixReading {
  readonly wire: 'wire_leak' | 'no_wire_leak' | 'inconclusive'
  readonly summary: string
  readonly leakCells: readonly AutoMatrixLeakCell[]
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
}

/**
 * The wire wall a rejected round was sealed at (`wire-wall-offramp.ts`): the capsule is an admissible lead as sealed and
 * re-running the unchanged proof adds no wire fact. A host fact only, never a confirmation.
 */
export interface ProofWireWall {
  readonly wall: 'readbackless_204' | 'markup_readback' | 'silent_role_voter'
  /** The capsule's own reject code. */
  readonly reasonCode: string
  /** The recorded anonymous refusal (`401` / `403`) of the probed object. */
  readonly anonStatus: number
  readonly kisId: string
}

export interface ProofScriptOutcome {
  readonly confirmed: boolean
  readonly oracle: string
  readonly round: 1 | 2
  readonly pathTemplate?: string
  /**
   * Confirmed only: the decisive receipt probe's effective method (`effectiveMethodOf`; `null`: none cited), the
   * method-exact board subject.
   */
  readonly probeMethod?: string | null
  /** Confirmed only: the decisive receipt probe's dispatch query (`dispatchQueryOf`; `''`: none, `null`: none cited). */
  readonly probeDispatch?: string | null
  /** Confirmed only: the decisive receipt probe's decoded protocol operation (`null`: none cited, or plain REST). */
  readonly probeProtocolOp?: string | null
  /** Rejection of a settled round only: the rejecting round's decisive probe (`null`: it recorded no exchange). */
  readonly decisive?: { readonly probe: ProofDecisiveProbe | null }
  readonly failedStage?: string
  readonly reasonCode?: string
  readonly errorClass?: ProofScriptErrorClass
  readonly hint?: string
  /** Set only by the prove host's preflight refusal: no round ran and zero requests were sent (`kovo-run` exit 2). */
  readonly preflightRefused?: true
  readonly receipt?: Readonly<Record<string, unknown>>
  /** Host-minted id of the confirmed 2-round receipt (`<runId>:<exchangeIds>`); absent unless `confirmed`. */
  readonly receiptId?: string
  /** Rejection only: compact per-exchange lines of the rejecting round (keys and statuses, never values). */
  readonly trace?: readonly string[]
  /** Rejection only, Round 2: the first step whose status diverged from Round 1. */
  readonly roundDiff?: ProofScriptRoundDiff
  /** Rejection only: settlement role tags the oracle needs vs the tags the rejecting round carried. */
  readonly expectedRoles?: ProofScriptExpectedRoles
  /** Rejection only: hard-coded id-like path segments never seen in an earlier response of the same round. */
  readonly literalIdLint?: readonly ProofScriptLiteralIdLint[]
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
  /** Rejection of a settled round only: structured host facts serialized on stdout as `ProveRejectionDiff` v1. */
  readonly rejectionFacts?: ProveRejectionFactsWire
  /**
   * Rejection of an unconfirmed universal (flagless `kovo.prove`) set only: every NON-first candidate's own rejection
   * facts in menu order (the first candidate's are `rejectionFacts`); absent: a declared oracle or a single candidate.
   */
  readonly candidateRejects?: readonly ProveCandidateRejectWire[]
  /** Rejection sealed at a wire wall only (absent: none): the verdict renders `CEILING [tier15_queued]`. */
  readonly wireWall?: ProofWireWall
  /** Rejection of a settled round only: the script position the verdict's code frame points at. */
  readonly unsatDiagnostic?: ProveUnsatDiagnosticWire
  /** Rejection of a settled round only: the rejecting round's host-recorded exchanges (the verdict's `timeline:`). */
  readonly timeline?: readonly ProofScriptTimelineExchange[]
  /** The host's auto refused-then-done settlements of the proof's rounds (`prove-auto-refused-then-done.ts`). */
  readonly autoRefusedThenDone?: readonly AutoRefusedThenDoneRow[]
  /** Rejection of a settled round only: the host auto-matrix sweep's typed reading (absent: no sweep ran). */
  readonly autoMatrixSweep?: ProveAutoMatrixReading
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
 * c85 W0: closed 4-arm prove outcome. A confirmation exists only with its host-minted 2-round `receiptId`, a rejection
 * only with a reason code + `RejectWitness`; `preflight_refused` ran no round and sent zero requests. `Code` is the
 * closed reject registry (`verify` binds it; `core` cannot import it). Additive until W3-DEL-a retires the flat record.
 */
export type ProofScriptOutcomeAdt<Code extends string> = Readonly<
  | { kind: 'confirmed'; oracle: string; round: 2; receiptId: string }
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

export interface ProofScriptLiteralIdLint {
  readonly step: number
  readonly segment: string
  readonly path: string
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

/** A run kernel's explore round: the round plus the admission of its auto-matrix proofs (the seam settles them). */
export interface KernelExploreInput extends ExploreScriptInput {
  readonly autoMatrix: ExploreAutoMatrixAdmission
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
  /** Scrubbed route a `3xx` answer's `Location` names (`redirectLocationTemplateOf`); absent = no `3xx` / `Location`. */
  readonly redirectLocationTemplate?: string
  /** `sha256:<hex>` of the FULL exact-scrubbed response body (not the clipped preview). */
  readonly bodyDigest: string
  /** Raw host facts: another principal's owned canary in the full response body (`[]` = none). */
  readonly foreignCanaryHits: readonly ExploreForeignCanaryHit[]
}

/** Where one full-body canary hit sits in the exchange (the owner it names, its byte offset and scrubbed context). */
interface ExploreCanaryHitSite {
  /** The owning persona(s) (never the exchange's own actor; for a foreign `grant_seed` never its tenant either). */
  readonly persona: string
  /** UTF-8 byte offset of the first occurrence in the raw response body. */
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

/** What a round's received HTML pages offer (distinct in the round): counts, and the run file that lists them. */
export interface ExploreHtmlAffordances {
  readonly forms: number
  readonly links: number
  /** HTML pages whose captured body was clipped: never read. */
  readonly clippedPages: number
  readonly path: string
}

export interface ExploreScriptOutcome {
  readonly ok: boolean
  readonly exitCode: 0 | 1
  readonly returnValue?: unknown
  readonly consoleLines: readonly string[]
  readonly notes: readonly { readonly label: string; readonly detail?: string }[]
  readonly exchanges: readonly ExploreScriptExchange[]
  /** Same-origin XHR / fetch exchanges the round's `kovo.browser` visits captured (live browser recon). */
  readonly browserExchanges: number
  readonly error?: ExploreScriptErrorInfo
  /** The host's auto-matrix of the round's admitted planted owner readbacks (`prove-explore-auto-matrix.ts`). */
  readonly autoMatrix?: readonly ExploreAutoMatrixRow[]
  /** The host's auto refused-then-done settlements of the round (`prove-auto-refused-then-done.ts`). */
  readonly autoRefusedThenDone?: readonly AutoRefusedThenDoneRow[]
  /** The host's `kovo.diff` auto-settlement reading (`explore-auto-settle.ts`); `none` when no round opened. */
  readonly autoSettle: ExploreAutoSettle
  /** The round's DevTools HAR 1.2 (`/kovo-scratch/rounds/r<N>/network.har`); absent => no scratch binding. */
  readonly roundHar?: RoundHarArtifact
  /** What the run had already drawn on the round's operations before it (absent: nothing, or no route ledger). */
  readonly prior?: readonly ExplorePriorRow[]
  /** The forms and links of the round's received HTML (absent: no HTML, or no route ledger). */
  readonly htmlAffordances?: ExploreHtmlAffordances
  /** The round's `afterEach` cleanup failures (absent: none). */
  readonly cleanupWarnings?: readonly ProofCleanupWarning[]
}

/** A round's HAR artifact as the explore outcome cites it: the container path, or the write failure's code. */
export type RoundHarArtifact =
  | { readonly kind: 'written'; readonly path: string; readonly entries: number }
  | { readonly kind: 'write_failed'; readonly code: string }

/**
 * One kernel-filed SAME-TENANT-R2 "refused, then done anyway" candidate of a finished round: `actor`'s refused write
 * `endpoint` (`<METHOD> <origin><path template>`) read back by `readbackPersona`; an alternate-route candidate's
 * `endpoint` is the circumventing alternate route (its receipt target; the hypothesis names the refused primary route). The
 * host files it (`kernel_confirmed` or `rejected`); the run seam persists a confirmation through its FindingSink (`persisted` / `sink_refused`).
 */
export interface AutoRefusedThenDoneRow {
  readonly endpoint: string
  readonly actor: string
  readonly readbackPersona: string
  readonly verdict:
    | { readonly kind: 'kernel_confirmed'; readonly receipt: AutoRefusedThenDoneReceipt }
    | { readonly kind: 'persisted'; readonly findingId: string; readonly oracle: string }
    | { readonly kind: 'sink_refused'; readonly reasonCode: string }
    | {
        readonly kind: 'rejected'
        readonly rejectedBy: string
        readonly witness: AutoRefusedThenDoneWitness
      }
}

/**
 * The host exchanges a rejected candidate was judged over: `kernel_verdict` = the untouched kernel rejected it,
 * `origin_quiesce` = the run fact log could not attest the window complete (never filed with the kernel).
 */
export interface AutoRefusedThenDoneWitness {
  readonly kind: 'kernel_verdict' | 'origin_quiesce'
  readonly deniedId: string
  readonly replayId: string
  readonly readbackId: string
}

/** The `single_hop` host receipt of a kernel-confirmed auto refused-then-done (the seam FindingSink's input). */
export interface AutoRefusedThenDoneReceipt {
  readonly oracle: string
  readonly vulnClass: string
  readonly confirmed: true
  readonly reasonCode: string
  readonly exchangeIds: readonly string[]
  readonly oobEventIds: readonly string[]
  readonly target: { readonly kind: 'probe_exchange'; readonly exchangeId: string }
  readonly hypothesis: string
  readonly settlement: 'single_hop'
}
