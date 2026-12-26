/**
 * Zero-runtime nominal brand leaf (Council #31 Wave 0, `layer: shared`, rank 0).
 *
 * Every brand is a structural intersection with an UNEXPORTED `unique symbol` tag, so no other module can
 * forge one structurally (`{ [tag]: true }` is unwritable without the tag) and there is deliberately NO generic
 * `Brand<T, K>` escape hatch. A value of a brand type can only come from its single authoritative minting module
 * registered in `scripts/brand-registry.json`; `scripts/check-brand-casts.ts` fails closed on every cast escape
 * (`as`, angle-bracket, type predicates, explicit call type args, bare-cast minters, re-declarations, ts-ignore).
 *
 * Brand minters require live production callers. The c63 IR declarations reserve tags for the custody cutover.
 * This module emits ZERO runtime code and imports nothing.
 */

declare const runIdTag: unique symbol
declare const sessionIdTag: unique symbol
declare const artifactIdTag: unique symbol
declare const blobRefTag: unique symbol
declare const scopedPathTag: unique symbol
declare const scopedRepoPathTag: unique symbol
declare const scopedScratchPathTag: unique symbol
declare const scopedArtifactPathTag: unique symbol
declare const exchangeIdTag: unique symbol
declare const kernelConfirmedVerdictTag: unique symbol
declare const redactedWireBodyTag: unique symbol
declare const evidenceViewSealTag: unique symbol
declare const attestedExchangeRefTag: unique symbol
declare const boundEvidenceTag: unique symbol
declare const attestedTag: unique symbol
declare const claimedTag: unique symbol
declare const exhaustiveWalkProofTag: unique symbol
declare const registeredWireCheckTag: unique symbol
declare const observedDeltaWitnessTag: unique symbol
declare const observedUnchangedWitnessTag: unique symbol
declare const exhaustiveHeaderProofTag: unique symbol
declare const obligationProofTag: unique symbol
declare const rawCallerHeadersTag: unique symbol
declare const scrubbedOutboundHeadersTag: unique symbol
declare const losslessHeaderListTag: unique symbol
declare const attestedTenantIdTag: unique symbol
declare const attestedObjectIdTag: unique symbol
declare const confirmedPremiseTag: unique symbol
declare const roleOrderProofTag: unique symbol
declare const hostVerifiedPremiseTag: unique symbol
declare const nonEmptyStringTag: unique symbol
declare const wireHitUnboundCandidateTag: unique symbol
declare const policyCorroboratedVerdictTag: unique symbol
declare const sourceEvidencedVerdictTag: unique symbol
declare const statePlaneIdTag: unique symbol
declare const identityLaneIdTag: unique symbol
declare const forkIdTag: unique symbol
declare const s0EpochIdTag: unique symbol

/** Custody identifiers that become filesystem segments: pairwise non-assignable string brands. */
export type RunId = string & { readonly [runIdTag]: true }
export type SessionId = string & { readonly [sessionIdTag]: true }
export type ArtifactId = string & { readonly [artifactIdTag]: true }
/** Content-addressed artifact blob id (`blob-<64 lowercase hex>`). */
export type BlobRef = string & { readonly [blobRefTag]: true }

/**
 * Host-isolation M2: id of one target state plane (the backing store a run's exchanges mutate). Reserved tag: owner
 * `src/server/core/ids/state-plane.ts`; no plane is attested yet, so every log binds `unattested_shared_plane`.
 */
export type StatePlaneId = string & { readonly [statePlaneIdTag]: true }
/** Host-isolation M2: id of one worker identity lane (the personas one worker drives). Owner as `StatePlaneId`. */
export type IdentityLaneId = string & { readonly [identityLaneIdTag]: true }
/** AuthZ kernel: id of the one disposable lab fork a proof round ran on. Reserved tag, owner as `StatePlaneId`. */
export type ForkId = string & { readonly [forkIdTag]: true }
/** AuthZ kernel: id of the frozen pre-run `S_0` snapshot a fork was cloned from. Reserved tag, owner as `StatePlaneId`. */
export type S0EpochId = string & { readonly [s0EpochIdTag]: true }

/** Host exchange id: the single custody key of `HostFactLog` exchanges / signed entries (never a route tuple). */
export type ExchangeId = string & { readonly [exchangeIdTag]: true }

/**
 * Frozen witness that the R3-05 confirmation kernel synchronously evaluated a verdict to `confirmed: true`.
 * Minted only by `mintKernelConfirmedVerdict` (`src/server/kernel/spi.ts`), callable only from kernel files.
 */
export type KernelConfirmedVerdict<T extends { readonly confirmed: boolean }> = Readonly<T> & {
  readonly confirmed: true
  readonly [kernelConfirmedVerdictTag]: true
}

/** Filesystem paths proven to resolve inside a verified jail root (no NUL, `..`, or symlink escape). */
type ScopedPath = string & { readonly [scopedPathTag]: true }
export type ScopedRepoPath = ScopedPath & { readonly [scopedRepoPathTag]: true }
export type ScopedScratchPath = ScopedPath & { readonly [scopedScratchPathTag]: true }
export type ScopedArtifactPath = ScopedPath & { readonly [scopedArtifactPathTag]: true }

/**
 * Plane-2 text: a body/value that already passed heuristic credential redaction (`redactWithMatcher` and the
 * `EgressSanitizer` wire channels), so it may cross into LLM context, logs, UI, or exports. Plane-1 raw bytes stay
 * plain `string`; only `src/server/core/redact/redact-heuristic.ts` mints this brand.
 */
export type RedactedWireBody = string & { readonly [redactedWireBodyTag]: true }

/*
 * C60 typed-kernel EvidenceView brands (value-less). The single owner and minter is
 * `src/server/kernel/evidence-view/seal.ts`. None of these types has a readable property: each is a bare unique-symbol
 * tag, so the only way to reach the wire value behind one is through the view that sealed it.
 */

/** Seal of an `EvidenceView`: no structural object literal can pose as a sealed view. */
export type EvidenceViewSeal = { readonly [evidenceViewSealTag]: true }
/** Opaque handle to one sealed host exchange. It has no `seq`, stamps or raw request; only its view can order it. */
export type AttestedExchangeRef = { readonly [attestedExchangeRefTag]: true }
/** Invariant in `D`: evidence bound for one descriptor never widens or narrows into another. */
export type BoundEvidenceBrand<D> = { readonly [boundEvidenceTag]: (descriptor: D) => D }
/** A wire value attested by its sealing view. It has no `.value`; read it with `view.read(att)` only. */
export type Attested<T> = { readonly [attestedTag]: T }
/** A caller- or LLM-asserted value (taint box). It can veto or be corroborated against the wire, never read. */
export type Claimed<T> = { readonly [claimedTag]: T }
/** Proof that a payload walk visited every node under the registered ceiling, so an absence is credited. */
export type ExhaustiveWalkProof = { readonly [exhaustiveWalkProofTag]: true }
/** A seal-registered claim-versus-wire comparator. Only `seal.ts` mints the registered set. */
export type RegisteredWireCheck<T> = { readonly [registeredWireCheckTag]: (claimed: T) => T }

/** Seal-owned proof that comparable baseline and readback states differed. */
export type ObservedDeltaWitness = { readonly [observedDeltaWitnessTag]: true }
/** Seal-owned proof that comparable baseline and readback states matched. */
export type ObservedUnchangedWitness = { readonly [observedUnchangedWitnessTag]: true }
/** Seal-owned proof that a complete raw field plane was searched for a missing field. */
export type ExhaustiveHeaderProof = { readonly [exhaustiveHeaderProofTag]: true }

/**
 * C78-W0 proof-obligation token (value-less). Only `src/server/kernel/primitives/obligation-core.ts` mints it, after the
 * evaluator discharged statement `S` on one sealed `EvidenceView`. Invariant in `S`: a proof never widens or narrows.
 */
export type ObligationProof<S> = { readonly [obligationProofTag]: (statement: S) => S }

/*
 * HTTP header planes. The single owner and minter is `src/server/core/http/header-planes.ts`; the brands make a raw
 * caller bag unassignable where the scrubbed outbound plane is required.
 */

/** The caller's (script / engine) request headers exactly as requested: may carry credentials, never fact evidence. */
export type RawCallerHeaders = Readonly<Record<string, string>> & {
  readonly [rawCallerHeadersTag]: true
}

/** Every header line in wire order, names case-preserved and never folded (duplicates stay visible). */
export type LosslessHeaderList = readonly (readonly [string, string])[] & {
  readonly [losslessHeaderListTag]: true
}

/**
 * The broker's scrubbed outbound request plane. `headers` are the redacted wire headers; `routingHeaders` the actor's
 * declared non-secret routing attestation; `credentialFingerprint` the SHA-256 hex digest of the principal credential
 * material hashed BEFORE redaction (`null` = no unambiguous principal on the wire). Never raw credential bytes.
 */
export type ScrubbedOutboundHeaders<R = unknown> = {
  readonly [scrubbedOutboundHeadersTag]: true
  readonly headers: Readonly<Record<string, string>>
  readonly routingHeaders: Readonly<Record<string, R>>
  readonly credentialFingerprint: string | null
}

/*
 * C79-W1-K4 entity-handle ids. The single owner and minter is `src/server/kernel/support/entity-handle.ts`: only its
 * bindable `TenantHandle` / `ObjectHandle` arms carry them, so a raw (worker-claimed or public) string never binds.
 */

/** A tenant the host attested from persona / login custody (trimmed, case-folded, never blank). */
export type AttestedTenantId = string & { readonly [attestedTenantIdTag]: true }
/** An object id the victim's setup response minted on the wire (trimmed, case-folded, never blank). */
export type AttestedObjectId = string & { readonly [attestedObjectIdTag]: true }

/**
 * C95 K2-W0-E (M4) cross-round premise token (value-less). Only `src/server/kernel/causal/premise-chain.ts` mints it,
 * after round B's premise was discharged from round A on one sealed view: a same-epoch union-view composition or an
 * `ObservedUnchanged` re-observation inside B's epoch (never a cross-epoch `Quiet`). Invariant in the handoff kind `K`.
 */
export type ConfirmedPremise<K extends string> = { readonly [confirmedPremiseTag]: (kind: K) => K }

/**
 * C108-W0-K2 wire role-order token (value-less). Only `src/server/kernel/causal/role-order-witness.ts` mints it, after a
 * `RoleOrderWitness` (global / scoped capability dominance, or an evidence-carrying equal-tier peer) was discharged on
 * one sealed view. A role name never mints it. Invariant in the witness kind `K`: a scoped order never widens to global.
 */
export type RoleOrderProof<K extends string> = { readonly [roleOrderProofTag]: (kind: K) => K }

/*
 * C111 W1-E verdict lattice (Tier 1 Proven / Tier 2 Judged / Tier 3 Source-Evidenced, plus the kernel's Suspected wire
 * candidate). Each tier is a distinct nominal brand, so no lower tier is assignable to `KernelConfirmedVerdict` (Tier 1,
 * CI exit 2) and `FindingSink.confirm` never accepts one. The CI exit policy of every lower tier is a compile-time `0`.
 */

/** A string proven non-blank by its minting module. Only `src/server/kernel/causal/wire-effect-witness.ts` mints it. */
export type NonEmptyString = string & { readonly [nonEmptyStringTag]: true }

/**
 * Tier 3 Suspected: a genuine host-recorded wire hit the kernel could not bind to a confirming oracle (an HTML read,
 * a persisted write effect without a confirming premise). Advisory lead telemetry only: CI exit `0`, never confirmed.
 * Only `src/server/kernel/causal/wire-effect-witness.ts` mints it.
 */
export type WireHitUnboundCandidate = {
  readonly [wireHitUnboundCandidateTag]: true
  readonly tier: 'suspected'
  readonly ciExitPolicy: 0
  readonly probeExchangeId: NonEmptyString
  readonly witnessExchangeId: NonEmptyString
}

/**
 * Tier 2 Judged: a verdict corroborated by declared policy rather than discharged on the wire. CI exit is locked to `0`
 * at compile time and `FindingSink.confirm` never accepts it. Minted only by the Tier 2 host gate
 * (`src/server/verify/policy-corroboration/verdict.ts#settleTier2Assessment`); the judged store requires it.
 */
export type PolicyCorroboratedVerdict<T extends object> = Readonly<T> & {
  readonly [policyCorroboratedVerdictTag]: true
  readonly tier: 'judged'
  readonly ciExitPolicy: 0
}

/**
 * Where a Tier 3 Source-Evidenced review started: an agent's `kovo-board lead` (no wire context at all), a
 * kernel-rejected, KIS-bound lead Tier 2 never LLM-reviewed (its host-witnessed wire context `W` is always carried), or a
 * raw served exchange no prove round sealed (it names its recorded exchanges, never a kernel snapshot).
 */
export type SourceEvidenceIntake<W extends object> =
  | { readonly intakeSource: 'board_lead'; readonly wireWitness: null }
  | { readonly intakeSource: 'kernel_reject_unreviewed'; readonly wireWitness: Readonly<W> }
  | {
      readonly intakeSource: 'explore_wire'
      readonly wireWitness: null
      readonly probeExchangeId: string
      readonly exchangeIds: readonly string[]
    }

/**
 * Tier 3 Source-Evidenced: a blind Defense-Attorney argued a defect over source spans the host re-read at the pinned
 * intake commit. Explicitly NOT wire proof (`wireProven: false`), never runtime-confirmed, never counted as confirmed,
 * CI exit locked to `0`, and it carries no `confirmed` verdict at all, so it is unassignable to `KernelConfirmedVerdict`
 * (Tier 1) and `PolicyCorroboratedVerdict` (Tier 2). Minted only by
 * `src/server/verify/policy-corroboration/tier3-verdict-mint.ts#settleSourceEvidencedVerdict`.
 */
export type SourceEvidencedVerdict<T extends object, W extends object> = Readonly<T> &
  SourceEvidenceIntake<W> & {
    readonly [sourceEvidencedVerdictTag]: true
    readonly tier: 'source_evidenced'
    readonly wireProven: false
    readonly runtimeConfirmed: false
    readonly countsTowardConfirmed: false
    readonly ciExitPolicy: 0
    readonly confirmed?: never
  }

/**
 * A role / tenancy premise the host verified on the wire (value-less, invariant in the premise kind `K`). Reserved tag:
 * its minter allowlist is `scripts/check-adt-boundary-bans.mts` (`HOST_VERIFIED_PREMISE_MINTERS`); a counterfactual
 * replay (`kernel.replayCounterfactualPremise`) never mints it.
 */
export type HostVerifiedPremise<K extends string> = {
  readonly [hostVerifiedPremiseTag]: (kind: K) => K
}
