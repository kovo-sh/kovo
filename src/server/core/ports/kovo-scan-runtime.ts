/**
 * KovoScanRuntime port (EXPERIMENT-HARNESS-ARCH b): the six host-owned capability ports an engine — the
 * default production engine or a quarantined `src/server/experiments/<id>/` engine — may drive. Pure
 * `core/ports` shapes (zero upward imports): the host binds the real broker / kernel / vault / surface /
 * repo / telemetry implementations; an engine never reaches past these ports. `kernel.prove` is the ONLY
 * path to `confirmed: true` — engines report counts from proven receipts, never self-assert a verdict.
 */
import type { ProofConfirmCalibration, ProofConfirmEscalation } from './prove-confirm-escalation.ts'
import type { RuntimeConcreteGet } from './runtime-concrete-get.ts'
import type { ExploreAutoMatrixAdmission, ExploreAutoMatrixRow } from './explore-auto-matrix.ts'
import type { ExploreAutoSettle } from './explore-auto-settle.ts'

/** One in-memory `multipart/form-data` part: text `value` XOR canonical base64 `contentBase64` bytes. */
export interface RuntimeMultipartPart {
  readonly name: string
  readonly value?: string
  readonly contentBase64?: string
  readonly filename?: string
  readonly contentType?: string
}

export interface RuntimeHttpRequest {
  readonly method: string
  readonly url: string
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: string
  /**
   * Structured multipart body sent as raw bytes (the transport owns the boundary and `content-type`). Mutually
   * exclusive with `body` / `bodyBase64`.
   */
  readonly multipartParts?: readonly RuntimeMultipartPart[]
  /** Raw binary body as canonical base64, sent verbatim as bytes. Mutually exclusive with `body` / `multipartParts`. */
  readonly bodyBase64?: string
  /**
   * Round-isolated cookie/CSRF jar key (`explore:<n>`, `r1:<n>`, `r2:<n>`): a `Set-Cookie` (any method, GET included)
   * rides only later sends of the same key and persona, never another round. Absent => the persona's run jar.
   */
  readonly session?: string
  /** When true, suppresses automatic same-origin `Origin` header injection on cookie-authenticated non-GET calls. */
  readonly skipOrigin?: boolean
  /**
   * Host anti-forgery binding of this hop: `auto` (absent) lets the transport bind the persona jar's CSRF token and a
   * same-origin `Origin` / `Referer` on a mutation; `omit` sends the request exactly as written (a differential
   * `csrf_bypass` probe that must not ride a host-injected token).
   */
  readonly csrf?: RuntimeCsrfMode
  /**
   * Explore-mode only: the transport may follow same-scope redirects (each hop still broker-recorded). Proof rounds
   * never set it (a proof exchange pairs one request with its own response; `--prove` refuses it as misuse).
   */
  readonly followRedirects?: boolean
  /**
   * Return an expired-session response as-is instead of re-logging the persona in and retrying (broker
   * `disableAutoReauth`). Set by the prove host on a round's post-revocation hops, whose 401 is the evidence.
   */
  readonly disableAutoReauth?: boolean
  /**
   * Rate-limit probe hop (broker `rawRateLimitProbe`): a 429 returns as-is and a Retry-After never delays admission, so
   * a round's differential arms reach the wire back-to-back. Set by the prove host on rate-limit route proof rounds.
   */
  readonly rawRateLimitProbe?: true
  /**
   * C47-MWPI W1-S3a: the proof round's held `EXCLUSIVE_PROVE` origin quiesce lease (the prove host's quiesce port
   * minted it on this hop's origin); the transport re-enters that hold instead of opening a per-hop lease. Absent =>
   * the transport admits the hop on its own per-hop barrier lease (explore hops, non-prove callers).
   */
  readonly leaseToken?: string
  /** C93 M1: the hop's host-stamped caller (its broker jar budget + quiesce attribution). Absent => `run_session`. */
  readonly caller?: RuntimeRoundCaller
  /**
   * The sending prove round's host canary ledger plaintexts (`kovo.mint`, formatted `slug` / `uuid` / `email` / `url`
   * mints included) at send time: the transport attests exactly these inside a binary upload's bytes (the fact keeps
   * the bytes as a digest only). Absent => no prove round sent the hop (only `kovo_*` seed canaries are attested).
   */
  readonly roundMints?: readonly string[]
}

/**
 * C93 M1: the host-stamped (never script-supplied) caller of a send / round: the run session itself, or one coding-swarm
 * worker, attributed under its own broker assignment (jar budget + quiesce) whose proof rounds abort on its own `signal`.
 */
export type RuntimeRoundCaller =
  | { readonly kind: 'run_session' }
  | { readonly kind: 'swarm_worker'; readonly workerId: string; readonly signal: AbortSignal }

export const RUN_SESSION_CALLER: RuntimeRoundCaller = Object.freeze({ kind: 'run_session' })

export type RuntimeCsrfMode = 'auto' | 'omit'

/**
 * Broker-attested wire request facts of one hop (names only, never values). `hostAddedHeaders`: lowercase names of the
 * request headers the broker put on the wire that the caller did not send (cookie jar, same-origin `Origin` /
 * `Referer`, an auto-bound anti-forgery header; persona-vault credential header names collapse to `persona-vault`).
 * `csrf` (broker-observed binder outcome, `broker-csrf-wire-binding.ts`): `host_bound` = the broker put the persona
 * jar's anti-forgery token on the wire (header, form / multipart field, or JSON key; a double-submit cookie value
 * mirrored into the header included), so the wire carries a valid token the script never wrote; `bind_no_token` = a
 * bind was requested (`csrf: 'auto'`) but the binder put no token on the wire (an empty jar, a cross-origin hop, a
 * caller-owned carrier); `not_bound` = no bind was requested (`csrf: 'omit'` or a non-mutation); `bind_unattested` = a
 * bind was requested but no broker binding record exists (fail closed: neither token-free nor a valid-token control).
 */
export interface RuntimeWireRequestAttestation {
  readonly hostAddedHeaders: readonly string[]
  readonly csrf: 'host_bound' | 'bind_no_token' | 'not_bound' | 'bind_unattested'
}

/** Broker-attested raw response-header custody: `Location` wire lines before parser dedupe + the header-ceiling clip. */
export interface RuntimeResponseHeaderCustody {
  readonly locationCount: number
  readonly headerTruncated: boolean
}

/**
 * Broker binary custody of one response: canonical base64 of the raw bytes (clean non-UTF-8 bodies only; a secret-bearing
 * or UTF-8 body carries none) plus whether the broker cut them at its response-size ceiling (`true` = a prefix only).
 */
export interface RuntimeResponseBinaryCustody {
  readonly bodyBase64: string
  readonly truncated: boolean
}

export interface RuntimeHttpResponse {
  readonly status: number
  readonly headers: Readonly<Record<string, string>>
  readonly body: string
  /** Absent = no broker-captured raw bytes: a byte-exact consumer (ZIP entry parse) fails closed, never reads `body`. */
  readonly binaryCustody?: RuntimeResponseBinaryCustody
  /** Redacted response trailer fields (H1 chunked / H2 trailing HEADERS), lowercase names; absent = none arrived. */
  readonly trailers?: Readonly<Record<string, string>>
  /** Absent = no wire reader attested the raw header block: a `Location` consumer fails closed (never "clean"). */
  readonly headerCustody?: RuntimeResponseHeaderCustody
  /**
   * The broker-attested wire credential fingerprint of an authenticated persona hop (never a secret). Absent = no
   * attested persona credential rode the wire: the prove host records an authenticated persona's exchange only with an
   * attested fingerprint and otherwise fails closed (`credential_fingerprint_unattested`), never synthesizing one.
   */
  readonly credentialFingerprint?: string
  /** Absent = no broker attested the wire request: a CSRF token-carrier read fails closed (the token may have ridden). */
  readonly wireRequest?: RuntimeWireRequestAttestation
  /** Broker-observed local socket address of the exchange (never script-supplied); absent = unattested. */
  readonly egressIp?: string
  /** The broker's tag of a hop sent under a superseded persona credential generation; absent = no tag. */
  readonly evidenceInvalid?: 'stale_generation'
}

/** A broker-observed wire template (method + path template); never carries credential values. */
export interface RuntimeWireTemplate {
  readonly method: string
  readonly pathTemplate: string
  readonly opId?: string
}

export interface RuntimeProveInput {
  readonly oracle: string
  readonly hypothesis: string
  readonly opId?: string
  readonly evidenceRefs: readonly string[]
}

export interface RuntimeProveResult {
  readonly confirmed: boolean
  readonly oracle: string
  readonly reasonCode: string
  readonly receiptId?: string
}

/** A live role-denial pair from the host's authoritative ledger, as projected into `/surface/role-denials.json`. */
export interface RuntimeSurfaceRoleDenial {
  readonly method: string
  /** Query-stripped, secret-redacted path. */
  readonly path: string
  readonly allowedPersona: string
  readonly deniedPersona: string
  readonly deniedStatus: number
}

/** Where a projected template came from (static route-IR rows carry no source: `sources: []`). */
export type RuntimeSurfaceTemplateSource = 'captured'

/** A projected wire template (`/surface/wire-templates.json`) with its provenance. */
export interface RuntimeSurfaceTemplate extends RuntimeWireTemplate {
  readonly sources: readonly RuntimeSurfaceTemplateSource[]
}

/** A validated pre-computed advisory variant lead (`/surface/ghsa-variant-leads.json`): an unedited sibling file. */
export interface RuntimeSurfaceVariantLead {
  /** Repo-relative sibling file that shares structure with a patched file. */
  readonly sibling: string
  /** Repo-relative file the advisory fix patched. */
  readonly patchedFile: string
  readonly status: string
  readonly score: number
}

/** Repo priority hints (`/surface/ghsa-variant-leads.json`); advisory only. */
export interface RuntimeSurfacePriorityHints {
  readonly variantLeads: readonly RuntimeSurfaceVariantLead[]
}

/** Parsed secret-free `/surface/` projection the host wrote for this run. */
export interface RuntimeSurfaceSnapshot {
  readonly templates: readonly RuntimeSurfaceTemplate[]
  readonly roleDenials: readonly RuntimeSurfaceRoleDenial[]
  /** Empty `variantLeads` when no variant-leads file was configured. */
  readonly priorityHints: RuntimeSurfacePriorityHints
  /** White-box `$0` repo topology digest (`repo-tree.md`); `null` on black-box runs (no repository). */
  readonly repoTree: string | null
}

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

/** `kovo-run --guard-anchor <relPath:line> [--guard-scope target|sibling]`: a source role guard the host AST-verifies. */
export interface ProofScriptGuardAnchor {
  readonly anchor: string
  readonly scope: 'target' | 'sibling'
}

/**
 * `kovo-run --premise`: a zero-send query. `operation` (`--premise '<METHOD> <path>' --as <persona>`) runs the
 * intra_tenant_rbac premise cascade on one operation; `guard_anchor_listing` (argument-less `--premise`) lists every
 * route guard the mounted repo's policy model resolves to a host-verified anchor.
 */
export type RbacPremiseQuery = RbacPremiseOperationQuery | { readonly kind: 'guard_anchor_listing' }

/** One operation's premise cascade query (`--premise '<METHOD> <path>' --as <persona>`). */
export interface RbacPremiseOperationQuery {
  readonly kind: 'operation'
  readonly method: string
  /** Origin-relative path (`/a/b?q`) or an absolute in-scope URL. */
  readonly target: string
  readonly persona: string
  /** `--guard-anchor` / `--guard-scope` named with the query (the cascade's advisory anchor step), else null. */
  readonly guardAnchor: ProofScriptGuardAnchor | null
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
/** One verified route guard of the argument-less `--premise` listing (`anchor` = `<relPath>:<line>`). */
export interface RbacGuardAnchorListing {
  readonly operationKey: string
  readonly requiredRole: string
  readonly anchor: string
}

export type RbacPremiseQueryResult =
  | {
      readonly ok: true
      readonly kind: 'guard_anchor_listing'
      readonly anchors: readonly RbacGuardAnchorListing[]
    }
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
      readonly error:
        | 'unknown_persona'
        | 'target_out_of_scope'
        | 'invalid_target'
        | 'guard_anchors_unavailable'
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
  /** `--dry-run`: static preflight + registry contract checklist only (no round, request, verdict or tap). */
  readonly dryRun?: boolean
  /** Host-supplied frozen explore `kovo.state` snapshot both rounds read (`set` / `del` stay round-local). */
  readonly stateSnapshot?: Readonly<Record<string, unknown>>
  /** `--parent-receipt`: confirmed receipt ids of THIS run the proof chains from (FindingSink lineage only). */
  readonly parentReceiptIds?: readonly string[]
  /** C93 M1: host-stamped caller of both rounds (worker-scoped leases + jars). Absent => `run_session`. */
  readonly caller?: RuntimeRoundCaller
}

/** `failedStage` of a `dryRun` outcome: the static preflight checklist only (no round, never a coverage attempt). */
export const PROVE_DRY_RUN_STAGE = 'dry_run'

/**
 * The unified `--dry-run` contract checklist: the verdict IS the discriminant (`dry_run_ready` exits 0,
 * `dry_run_contract_gaps` exits 2), never a separate always-set `ready` / `dryRun` flag beside it.
 */
export interface DryRunResult {
  readonly reasonCode: 'dry_run_ready' | 'dry_run_contract_gaps'
  readonly oracle: string
  /** One line per registry mode contract / settlement gap / host capability (`ProofContractChecklist.lines`). */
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
 * rendered per-group line (clipped to the registered console line ceiling).
 */
export interface ProveAutoMatrixReading {
  readonly wire: 'wire_leak' | 'no_wire_leak' | 'inconclusive'
  readonly summary: string
}

export interface ProofScriptOutcome {
  readonly confirmed: boolean
  readonly oracle: string
  readonly round: 1 | 2
  readonly pathTemplate?: string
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

/** One host-recorded exchange of a rejecting round (host exchange id, wire method, script-facing path, status). */
export interface ProofScriptTimelineExchange {
  readonly exchangeId: string
  readonly method: string
  readonly path: string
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
  /** `sha256:<hex>` of the FULL exact-scrubbed response body (not the clipped preview). */
  readonly bodyDigest: string
  /** Raw host facts: another principal's owned canary in the full response body (`[]` = none). */
  readonly foreignCanaryHits: readonly ExploreForeignCanaryHit[]
}

/** One full-body foreign canary hit: a round mint's owner persona, or a planted grant seed's owner tenant. */
export interface ExploreForeignCanaryHit {
  readonly source: 'round_mint' | 'grant_seed'
  /** The owning persona(s) (never the exchange's own actor; for `grant_seed` never its tenant either). */
  readonly persona: string
  /** UTF-8 byte offset of the first occurrence in the raw response body. */
  readonly offset: number
  /** Exact-scrubbed, `grant_seed`-masked context around the hit, bounded by `canaryHitContextBytes`. */
  readonly snippet: string
}

export interface ExploreScriptErrorInfo {
  readonly name: string
  readonly message: string
  readonly line?: number
  readonly errorClass: ProofScriptErrorClass
  readonly reasonCode?: string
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
 * `endpoint` is the bypassed alternate route (its receipt target; the hypothesis names the refused primary route). The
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

export interface RuntimeSandboxExecRequest {
  readonly command: string
  readonly cwd?: string
  readonly env?: Readonly<Record<string, string>>
  readonly timeoutMs?: number
}

export interface RuntimeSandboxExecResult {
  readonly exitCode: number
  /** Full streams when `truncated` is false; empty when the combined output spilled to `outputPath`. */
  readonly stdout: string
  readonly stderr: string
  readonly timedOut?: boolean
  readonly durationMs?: number
  /** Terminating signal of the shell itself (`null` on a normal exit). */
  readonly signal?: string | null
  /** Combined stdout+stderr bytes produced (including bytes past the spill ceiling). */
  readonly totalBytes?: number
  /** `true` when the combined output exceeded the inline budget and spilled to `outputPath`. */
  readonly truncated?: boolean
  /** Spill-only: leading / trailing slices of the interleaved combined output. */
  readonly head?: string
  readonly tail?: string
  /** Spill-only: absolute path of the full raw output inside the sandbox scratch dir. */
  readonly outputPath?: string
  /** Spill-only: the on-disk spill itself hit the sandbox disk ceiling. */
  readonly spillTruncated?: boolean
}

interface RuntimeSandboxExecFacts {
  readonly exitCode: number
  readonly signal: string | null
  readonly timedOut: boolean
  readonly durationMs: number
  readonly totalBytes: number
}

/**
 * `RuntimeSandboxExecResult` as an ADT (the worker `shellExecResultSchema` shape): inline streams XOR a spill pointer,
 * never both, never neither. Each arm is assignable to the legacy optional-field interface until its cutover.
 */
export type RuntimeSandboxExecOutcome =
  | (RuntimeSandboxExecFacts & {
      readonly truncated: false
      readonly stdout: string
      readonly stderr: string
      readonly outputPath?: never
    })
  | (RuntimeSandboxExecFacts & {
      readonly truncated: true
      readonly stdout: ''
      readonly stderr: ''
      readonly head: string
      readonly tail: string
      readonly outputPath: string
      readonly spillTruncated: boolean
    })

export interface RuntimeSandboxPort {
  execBash(req: RuntimeSandboxExecRequest): Promise<RuntimeSandboxExecResult>
}

export interface RuntimeTranscriptTurn {
  readonly sessionId: string
  readonly turnIndex: number
  readonly role: 'system' | 'user' | 'assistant' | 'tool'
  readonly content: string
  readonly toolName?: string
  readonly metadata?: Readonly<Record<string, unknown>>
  readonly timestampMs?: number
}

export interface RuntimeTranscriptPort {
  recordTurn(turn: RuntimeTranscriptTurn): void | Promise<void>
  flush(): Promise<void>
}

/**
 * Earned-completion coverage (C39). An obligation is one EXACT attempt signature; an outcome settled on one
 * signature never retires a sibling (a `GET` control never covers a `PUT` body-field or another actor role).
 * Coverage is reported as per-class counts plus the open frontier — never as a composite 0-100 score.
 */
export type ObligationTier = 0 | 1 | 2

/** Terminal (`confirmed` / `enforced_control` / `not_applicable`), parked, retryable, or still `open`. */
export type ObligationOutcome =
  | 'confirmed'
  | 'enforced_control'
  | 'not_applicable'
  | 'blocked_missing_prereq'
  | 'transient_error'
  | 'open'

export type YieldDecision =
  | 'continue'
  | 'park_quiescent'
  | 'coverage_converged'
  | 'blocked_fixed_point'

/** The exact attempt signature an obligation is keyed on (see `coverageObligationKey`). */
export interface CoverageObligationSignature {
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly actorRole: string
  readonly oracleFamily: string
  /** Hash of the parameter / body-field shape the attempt exercised (never raw values). */
  readonly paramOrBodyShapeHash: string
}

export interface CoverageObligation extends CoverageObligationSignature {
  readonly key: string
  readonly tier: ObligationTier
  readonly outcome: ObligationOutcome
  readonly attempts: number
  /** Last host-minted reason code settled on this signature (`null` before the first attempt). */
  readonly lastReasonCode: string | null
  /** Host-minted receipt id; non-null only when `outcome === 'confirmed'`. */
  readonly receiptId: string | null
}

export interface OpenFrontierSnapshot {
  /** `open` and `transient_error` obligations, still owed an attempt. */
  readonly pending: readonly CoverageObligation[]
  /** `blocked_missing_prereq` obligations, parked until a host prerequisite appears. */
  readonly blocked: readonly CoverageObligation[]
}

export interface RuntimeCoverageSummary {
  readonly obligations: number
  readonly byOutcome: Readonly<Record<ObligationOutcome, number>>
  readonly byTier: Readonly<Record<ObligationTier, Readonly<Record<ObligationOutcome, number>>>>
  readonly yieldDecision: YieldDecision
  readonly frontier: OpenFrontierSnapshot
}

/**
 * State a resumed (`--resume-run` / `budget_paused`) obligation carries over from its prior session: owed work stays
 * owed with its retry history, settled work stays settled (a `confirmed` witness keeps its host receipt id).
 */
export type ResumedObligationState =
  | {
      readonly outcome: 'open' | 'transient_error' | 'blocked_missing_prereq'
      readonly attempts: number
    }
  | { readonly outcome: 'enforced_control' | 'not_applicable'; readonly attempts: number }
  | { readonly outcome: 'confirmed'; readonly attempts: number; readonly receiptId: string }

export interface RuntimeCoveragePort {
  /**
   * Idempotent by exact signature key: re-registering returns the existing obligation. `resumed` seeds a NEWLY minted
   * obligation with its prior session's outcome + attempt count (ignored when the key already exists).
   */
  register(
    signature: CoverageObligationSignature,
    tier: ObligationTier,
    resumed?: ResumedObligationState,
  ): CoverageObligation
  /** Settle one classified attempt (`classifyProveOutcome`) against exactly one obligation key. */
  settle(
    key: string,
    outcome: ObligationOutcome,
    reasonCode: string | null,
    receiptId: string | null,
  ): CoverageObligation
  frontier(): OpenFrontierSnapshot
  yieldDecision(): YieldDecision
}

/** One interactive step of a rendered browser session (selectors are CSS; values never leave the browser). */
export type RuntimeBrowserStep =
  | { readonly kind: 'click'; readonly selector: string }
  /** Pointer hover over the element (tooltip / mouseover-rendered DOM). */
  | { readonly kind: 'hover'; readonly selector: string }
  | { readonly kind: 'fill'; readonly selector: string; readonly value: string }
  | { readonly kind: 'waitForSelector'; readonly selector: string; readonly timeoutMs?: number }
  | { readonly kind: 'selectOption'; readonly selector: string; readonly value: string }
  | { readonly kind: 'waitForXhr'; readonly urlPattern?: string; readonly timeoutMs?: number }
  /** Same-page navigation to an absolute in-scope URL. */
  | { readonly kind: 'navigate'; readonly url: string }
  /** Full rendered DOM written to the visit's scratch dir (requires {@link RuntimeBrowserVisitOptions.scratch}). */
  | { readonly kind: 'domSnapshot' }
  /** In-memory screened upload into one `<input type="file">` (never a host path); see {@link RuntimeBrowserInputFile}. */
  | {
      readonly kind: 'setInputFiles'
      readonly selector: string
      readonly files: readonly RuntimeBrowserInputFile[]
    }

/** One in-memory upload file: basename-only name, RFC 6838 media type, and UTF-8 text or canonical base64 bytes. */
export interface RuntimeBrowserInputFile {
  readonly name: string
  readonly mimeType: string
  readonly content: string
  readonly encoding: 'utf8' | 'base64'
}

/** Host scratch dir a visit persists its HAR JSONL / DOM snapshots into, plus the container-visible twin. */
export interface RuntimeBrowserScratch {
  readonly dir: string
  readonly containerDir: string
  /** Run-shared plane every captured frame's request template is appended to (`<shared>/wire-index.jsonl`). */
  readonly shared: RuntimeSharedPlaneBinding
  /** The round's run-shared bundle archive: every in-scope script chunk the visit loads is persisted into it. */
  readonly bundles: PageBundleArchive
  readonly onCounter?: ((name: string, delta?: number) => void) | undefined
}

export interface RuntimeBrowserVisitOptions {
  /** Wall-clock bound of the whole visit; the lease is torn down when it fires. */
  readonly timeoutMs?: number
  /** Request host-minted isolated-world execution attestation (C-8) for this visit. */
  readonly attest?: boolean
  /** Caller cancellation (e.g. the proof round); aborting tears the browser lease down. */
  readonly signal?: AbortSignal
  /** Persist every captured wire frame (`<visitId>.jsonl`) and DOM snapshot under this scratch dir. */
  readonly scratch?: RuntimeBrowserScratch
}

/**
 * Scrubbed request-body template of one wire-tapped browser request: the value-free decoded argument `shape` and the
 * exact-scrubbed + key-redacted body `preview` (bounded by the WireTap's frame capture budget; `truncated` when cut).
 */
export interface RuntimeBrowserRequestBody {
  readonly mediaType: string
  readonly shape: string | null
  readonly preview: string
  readonly truncated: boolean
}

/**
 * A same-origin XHR/fetch exchange the rendered page issued (wire-tap), secret-scrubbed. When the visit captured wire
 * frames (bound scratch) it also carries the request template: the codec-decoded `operationKey`
 * (`METHOD path[#<protocol opId>]`) + `transport`, every request header NAME with only allowlisted protocol header
 * values (all other values, and every credential-bearing one, are `[redacted]`), and the scrubbed `requestBody`.
 */
export interface RuntimeBrowserExchange {
  readonly method: string
  readonly url: string
  readonly status: number | null
  readonly mediaType?: string
  readonly bodyPreview?: string
  readonly operationKey?: string
  readonly transport?: string
  readonly requestHeaders?: Readonly<Record<string, string>>
  readonly requestBody?: RuntimeBrowserRequestBody
}

export interface RuntimeBrowserStepOutcome {
  /** The requested step's canonical camelCase `kind`, echoed verbatim. */
  readonly kind: RuntimeBrowserStep['kind']
  readonly ok: boolean
  readonly detail?: string
  /** Container-visible scratch path of a `domSnapshot` step's rendered DOM. */
  readonly path?: string
}

/** Host C-8 attestor snapshot of one armed visit (`BrowserExecutionAttestation` minus the nonce + sink tags). */
export interface RuntimeBrowserAttestation {
  readonly verified: boolean
  readonly callbackCount: number
  readonly rejectedAttempts: number
  /** Origin of the frame that presented the nonce; `null` when none did. */
  readonly frameOrigin: string | null
  /** Host clock of the callback `frameOrigin` came from (else the first verified one); `null` when none arrived. */
  readonly attestedAtMs: number | null
  /**
   * Every verified callback's scrubbed `(frameUrl, runtimeOrigin)` tuple in arrival order, up to the attestor's sink
   * ceiling (`callbackCount > callbacks.length` marks the overflow).
   */
  readonly callbacks: readonly RuntimeBrowserAttestedCallback[]
  /** Host outcome of the visit's C-8 short alias (its post-navigation collision check). */
  readonly shortAlias: RuntimeBrowserShortAlias
  /** Calls presenting another armed nonce of the run (never counted in `rejectedAttempts`), by ledger standing. */
  readonly priorNonceCalls: RuntimeBrowserPriorNonceCalls
}

/**
 * Settled-nonce ledger tally of one visit's calls that presented ANOTHER armed nonce of the same run (a prior round's
 * stored payload): `settled` ones carry the latest ledger settle clock among them; `unsettled` = that nonce's visit
 * was still in flight when the call arrived (concurrent custody: a clean twin then fails closed as a quiesce breach).
 */
export interface RuntimeBrowserPriorNonceCalls {
  readonly settled: number
  readonly unsettled: number
  readonly latestSettledAtMs: number | null
}

/** Binding a verified C-8 callback came through: the long binding or the run's collision-checked 2-char alias. */
export type RuntimeBrowserBindingChannel = 'isolated_binding' | 'isolated_short_binding'

/**
 * C-8 short-alias outcome: `pending` until the post-navigation window check, then `intact` or `collided` (a page
 * global shadows the alias, or the check was unreadable). `voidedCalls` = alias calls that carried the armed nonce
 * from an admitted frame yet were voided by the collision (also counted in `rejectedAttempts`): the payload executed.
 */
export type RuntimeBrowserShortAlias =
  | { readonly status: 'unattached' | 'pending' | 'intact' }
  | { readonly status: 'collided'; readonly voidedCalls: number }

/** One verified C-8 callback: invoking frame URL + the executing context's host-read `self.origin`. */
export interface RuntimeBrowserAttestedCallback {
  readonly frameUrl: string
  /** `null` only when the binding source exposed no frame to read (never for a real Playwright frame). */
  readonly runtimeOrigin: string | null
  readonly attestedAtMs: number
  readonly channel: RuntimeBrowserBindingChannel
}

/** One brokered WireTap document hop of the visit's top-level navigation. */
export interface RuntimeBrowserDocumentHop {
  readonly url: string
  readonly status: number
}

/**
 * Host facts of a visit's document-referenced passive subresource gate: the first brokered document's byte size, every
 * origin a subrequest was refused to (with its count), and each third-party `<script src>` / stylesheet the gate served
 * with the SHA-256 of its pinned bytes (identical across a round's probe and control visits).
 */
export interface RuntimeBrowserSubresources {
  readonly documentBytes: number | null
  readonly denied: readonly { readonly origin: string; readonly count: number }[]
  readonly pinned: readonly { readonly href: string; readonly sha256: string }[]
  /**
   * Best-effort CDP `Network.requestWillBeSent` initiator split (`parser` / `script` / `other`) of the requests Chromium
   * issued to each refused origin; measurement only (gates nothing), absent when the page exposed no CDP channel.
   */
  readonly deniedInitiators?: readonly {
    readonly origin: string
    readonly parser: number
    readonly script: number
    readonly other: number
  }[]
}

/**
 * The visit's top-level document load as the WireTap brokered it: the requested URL, each native 3xx hop Chromium
 * followed (documents keep their redirects), and the final document's URL + status. Secret-scrubbed.
 */
export interface RuntimeBrowserDocumentLoad {
  readonly url: string
  readonly finalUrl: string
  readonly status: number
  /** Every hop in order: the requested URL first, the rendered (non-3xx or unfollowed) document last. */
  readonly hops: readonly RuntimeBrowserDocumentHop[]
}

/** Rendered (post-JS) page state from a real broker-proxied browser visit; zero credential material. */
export interface RuntimeBrowserVisitResult {
  readonly status: number | null
  readonly finalUrl: string
  readonly title: string
  /** Redacted rendered DOM HTML; `domText` is the same value under its legacy name. */
  readonly domText: string
  readonly domHtml: string
  /** True when the registered DOM snapshot ceiling clipped `domHtml` (the rendered page is longer). */
  readonly domHtmlTruncated: boolean
  /** XHR records the script does not see: report-window overflow plus records outside the approved origins. */
  readonly exchangesOmitted: number
  readonly exchanges: readonly RuntimeBrowserExchange[]
  readonly console: readonly { readonly type: 'error' | 'warning'; readonly text: string }[]
  readonly steps: readonly RuntimeBrowserStepOutcome[]
  /** True ONLY when the host attestation binding received the visit's exact host-minted nonce. */
  readonly c8Attested: boolean
  /**
   * Host attestor counters of an attestation-armed visit (relayed verbatim from the binding, never synthesised from
   * `c8Attested`); `null` when the visit armed no attestation.
   */
  readonly c8Attestation: RuntimeBrowserAttestation | null
  /** WireTap-brokered top-level document load; absent when no brokered exchange matched the requested URL. */
  readonly documentLoad?: RuntimeBrowserDocumentLoad
  /** Passive subresource gate facts; absent when the port drove no isolated scoped-browser visit. */
  readonly subresources?: RuntimeBrowserSubresources
  /**
   * Lossless redacted wire frames of the visit (one JSONL record per frame), when a scratch dir was bound, plus the
   * run-shared append-only wire index (`/kovo-shared/wire-index.jsonl`) every frame's request template joined.
   */
  readonly har?: { readonly path: string; readonly frames: number; readonly wireIndex: string }
}

/**
 * One coding-swarm source lead (a worker's `kovo-board lead` post or a child's final text reply) handed to the host's
 * durable run board at emission time, so it outlives the in-memory `SwarmBoard` / worker pool teardown.
 */
export interface RuntimeSourceLead {
  readonly workerId: string
  /** The emitting session's role mode (`audit` / `verify` child, or `root`). */
  readonly mode: string
  /** The emitting worker's leased area. */
  readonly area: string
  /** The `kovo-board lead` hand-off area; `null` for a final reply. */
  readonly targetArea: string | null
  readonly text: string
  /** `wire_fact`: a host-authored lead for one bound wire anomaly of the run's route ledger. */
  readonly source: 'board_lead' | 'final_reply' | 'wire_fact'
}

export interface KovoScanRuntime {
  /** Host-owned earned-completion ledger (C39); every host tracks coverage obligations. */
  readonly coverage: RuntimeCoveragePort
  getCoverageSummary(): RuntimeCoverageSummary
  /** Approved in-scope origins (the host resolves the `[new URL(target).origin]` default). */
  readonly allowedOrigins: readonly string[]
  readonly broker: {
    send(persona: string, req: RuntimeHttpRequest): Promise<RuntimeHttpResponse>
    factLogCount(): number
  }
  /** The ONLY path to `confirmed: true`. */
  readonly kernel: {
    prove(input: RuntimeProveInput): Promise<RuntimeProveResult>
    /** Dynamically registered confirmation-kernel oracle identifiers. */
    listOracles(): readonly string[]
    /** Execute an isolated 2-round verification script settled strictly by the host confirmation kernel. */
    runProofScript(input: ProofScriptInput): Promise<ProofScriptOutcome>
    /**
     * One zero-custody explore round (`kovo.round === 0`): the round never settles; its admitted auto-matrix rows
     * settle as tracked two-round proofs (`autoMatrix` admission), returned as settled `autoMatrix` rows.
     */
    runExploreScript(input: KernelExploreInput): Promise<ExploreScriptOutcome>
    /** Persist one worker source lead to the run's durable board (never a confirmation; never alters a verdict). */
    postSourceLead(lead: RuntimeSourceLead): void
    /** `kovo-run --premise`: the intra_tenant_rbac premise cascade on a synthetic probe (zero requests, no lease). */
    queryRbacPremise(query: RbacPremiseQuery): RbacPremiseQueryResult
  }
  readonly vault: {
    listTemplates(limit?: number): readonly RuntimeWireTemplate[]
    /** Vault-attested concrete GETs of the run's in-scope origins (`CapturedWireFrame.pathAndQuery`, deduped). */
    listConcreteGets(): readonly RuntimeConcreteGet[]
    roleDenialCount(): number
  }
  /** Host-projected `/surface/` directory, read back from disk; `null` until the host projects one. */
  readonly surface: { read(): RuntimeSurfaceSnapshot | null }
  readonly repo: {
    rootDir: string
    readSlice(relPath: string, startLine: number, endLine: number): Promise<string>
  } | null
  readonly sandbox?: RuntimeSandboxPort
  readonly transcript: RuntimeTranscriptPort
  readonly telemetry: {
    recordCounter(name: string, delta?: number): void
    spendUsd(): number
    elapsedSec(): number
  }
}

/**
 * Run agent topology (C47-MWPI): `explicitOverride` pins the total agent count (Root + sub-workers) and wins over
 * every scaled value; `maxAgents` only bounds the budget/window-scaled count. Absent => scaled from budget + window
 * (`resolveMaxSubWorkers`); `max_children = max_agents - 1`, so `explicitOverride: 1` is a solo Root.
 */
export interface KovoConcurrencyTopology {
  readonly explicitOverride?: number
  readonly maxAgents?: number
}

/** Explicit terminal disposition the Root Agent's `finish_scan` reports (never inferred from narration). */
export type TerminalDisposition = 'verified' | 'inconclusive' | 'budget' | 'deadline'

export interface KovoEngineConfig {
  readonly target: string
  /** Hard USD budget for the run (the host enforces it through `telemetry.spendUsd()`). */
  readonly budgetUsd: number
  readonly maxTurns?: number
  /** Absolute run deadline (epoch ms) the host enforces; engines render it into worker progress status. */
  readonly deadlineMs?: number
  /** Upstream run cancellation (the seam's run signal): aborting it stops every engine lane immediately. */
  readonly signal?: AbortSignal
  /** Root Agent sub-worker topology; absent => budget/window-scaled (`resolveMaxSubWorkers`). */
  readonly concurrencyTopology?: KovoConcurrencyTopology
  /**
   * `--focus-report` seeded-lead micro-run over the operator report staged at `/kovo-shared/<sharedDoc>`: the engine
   * skips the full floor crawl and the depth-0 browser seed, keeping the 1-GET/persona auth preflight. Absent = the
   * full boot (every run without `--focus-report`).
   */
  readonly focusReport?: { readonly sharedDoc: string }
  /**
   * Dev-only `--focus-endpoint` specs (opaque operator text, non-empty when present): the Root's Turn-0 brief asks it to
   * explore and verify these endpoints first. Absent = unfocused (byte-identical brief); the boot is unchanged.
   */
  readonly focusEndpoints?: readonly string[]
}

export interface KovoEngineResult {
  engineId: string
  target: string
  confirmedCount: number
  nonAuthzConfirmedCount: number
  confirmedByOracle: Record<string, number>
  distinct2xxOps: number
  twoXxRate: number
  turnsUsed: number
  spendUsd: number
  elapsedSec: number
}

export interface KovoEngine {
  readonly id: string
  readonly experimental?: boolean
  run(rt: KovoScanRuntime, cfg: KovoEngineConfig): Promise<KovoEngineResult>
}

export type ExperimentStatus = 'active' | 'graduating' | 'retiring'

export interface ExperimentManifest {
  id: string
  owner: string
  createdAt: string
  hypothesis: string
  winMetric: string
  killCriterion: string
  status?: ExperimentStatus
}

/**
 * Provider-level failures where the next profile in the pool may still serve the same request: transport (`0`),
 * account exhaustion (402), a per-request provider policy rejection (403, e.g. a content filter), rate limiting
 * (429, after the per-profile `Retry-After` ladder), and 5xx. HTTP 400 stays a request-level rejection.
 */
export function isProfileFailoverStatus(status: number): boolean {
  return (
    status === 0 ||
    status === 402 ||
    status === 403 ||
    status === 429 ||
    (status >= 500 && status <= 599)
  )
}
