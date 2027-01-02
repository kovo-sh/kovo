/**
 * Micro-Kernel v2 Cut C3a — Immutable `EvidenceFactGraph` Data Model & Predicate Types.
 *
 * Strictly pure leaf module: type-only imports from `protocol/operation-ir.ts`, zero runtime I/O,
 * zero wall-clock or random calls, zero module-level mutable state, lines <= 160 chars.
 */
import type { ArgSlot, ProtocolTransport, SemanticOutcome } from '../../protocol/operation-ir.ts'
import type { WireAuthCustodyPlane } from '../../core/ports/kernel-host-ports.ts'
import type { HostArmIdentity } from '../../core/ports/arm-identity-port.ts'
import type { AttestedActorState } from '../support/attested-actor.ts'
import type { SealedWireAuthCustody } from '../support/evidence-binding-types.ts'

declare const FACT_ID_BRAND: unique symbol
/**
 * One id space of the fact graph. The brand is optional: a plain host string still enters any space (this is no proof
 * of custody), but an id already read from one space is a compile error in another. Type-only, erased from the emit.
 */
type FactId<Space extends string> = string & { readonly [FACT_ID_BRAND]?: Space }
type FactExchangeId = FactId<'exchange'>
type FactOperationKey = FactId<'operation'>
type FactActorId = FactId<'actor'>
type FactObjectId = FactId<'object'>

export type FactExchangeArm = 'setup' | 'probe' | 'control' | 'readback' | 'other'

/** Pure runtime guard for valid `FactExchangeArm` values (fail-closed to `'other'` in builder). */
export function isFactExchangeArm(value: unknown): value is FactExchangeArm {
  return (
    value === 'setup' ||
    value === 'probe' ||
    value === 'control' ||
    value === 'readback' ||
    value === 'other'
  )
}

export type FactPredicateOutcome =
  | { readonly ok: true; readonly reasonCode?: string }
  | { readonly ok: false; readonly rejectedBy: string; readonly failedStage: string }

/** Runtime-frozen `ReadonlyMap` view (no mutators) & structured predicate verdict type. */
export type FrozenReadonlyMap<K, V> = ReadonlyMap<K, V>
export type FactPredicateVerdict = FactPredicateOutcome

/** Host binary custody of a response's raw bytes: canonical base64, `truncated` = the bytes are only a prefix. */
export interface FactBinaryCustody {
  readonly bodyBase64: string
  readonly truncated: boolean
}

/**
 * The broker's tags of a hop whose session proves nothing about access: `evidenceInvalid` (sent under a superseded
 * credential generation) and `sessionDoubt` (a fork refused a persona nothing shows was signed in there). A refusal
 * carrying either is session loss, never an access-control denial. Absent = no tag; a tag only ever vetoes credit.
 */
export interface SessionEvidenceTags {
  readonly evidenceInvalid?: 'stale_generation'
  readonly sessionDoubt?: true
}
/** The tags as any record may carry them (untyped JSON: every value but an absent one is a tag). */
type RecordedSessionTags = { readonly [K in keyof SessionEvidenceTags]?: unknown }
const isTagged = (v: unknown): boolean => v !== undefined && v !== null && v !== false

/** The one projection of the session tags onto the next record of a hop (an absent tag adds no key). */
export const sessionEvidenceTagsOf = (ex: RecordedSessionTags): SessionEvidenceTags => ({
  ...(isTagged(ex.evidenceInvalid) ? { evidenceInvalid: 'stale_generation' } : {}),
  ...(isTagged(ex.sessionDoubt) ? { sessionDoubt: true } : {}),
})
/** Whether the hop's session is unproven, so its refusal denies nobody. */
export const isSessionUnattested = (ex: RecordedSessionTags): boolean =>
  isTagged(ex.evidenceInvalid) || isTagged(ex.sessionDoubt)

/**
 * How a WebSocket conversation ended, as the host's own RFC 6455 client saw it. A `101` only opens the socket, so it never
 * says the app took what the frames carried: `settled` alone does (every planned frame sent, no error, the whole
 * conversation recorded, and the app itself ended it with a close frame).
 */
export type WsCommitCustody =
  | { readonly kind: 'settled' }
  | {
      readonly kind: 'unsettled'
      readonly reason: 'transport_error' | 'frames_unsent' | 'cut'
    }
  | { readonly kind: 'refused'; readonly status: number }

/** The sealed conversation end of a `WS` exchange; any other method, an absent record or a malformed one is `null`. */
export function sealWsCommitCustody(method: string, raw: unknown): WsCommitCustody | null {
  if (method !== 'WS' || typeof raw !== 'object' || raw === null) return null
  const { kind, reason, status } = raw as { readonly [K in 'kind' | 'reason' | 'status']?: unknown }
  switch (kind) {
    case 'settled':
      return Object.freeze({ kind })
    case 'refused':
      return typeof status === 'number' && Number.isSafeInteger(status)
        ? Object.freeze({ kind, status })
        : null
    case 'unsettled':
      switch (reason) {
        case 'transport_error':
        case 'frames_unsent':
        case 'cut':
          return Object.freeze({ kind, reason })
        default:
          return null
      }
    default:
      return null
  }
}

export interface RawFactExchangeInput extends SessionEvidenceTags {
  readonly exchangeId: FactExchangeId
  readonly seq: number
  readonly timestampMs?: number | null
  /** Prove-host event-order stamps; validated into `FactExchange.hostOrder` (absent / malformed = unstamped). */
  readonly sentOrder?: number | null
  readonly doneOrder?: number | null
  /** Host wall-clock ms window (`startedAtMs <= endedAtMs`); validated into `FactExchange.hostMs` (else unstamped). */
  readonly startedAtMs?: number | null
  readonly endedAtMs?: number | null
  readonly origin?: string | null
  readonly method: string
  readonly pathAndQuery?: string | null
  readonly route?: string | null
  readonly arm?: FactExchangeArm | null
  readonly actorPersona?: string | null
  readonly tenant?: string | null
  readonly role?: string | null
  readonly cleanSession?: boolean | null
  readonly status?: number | null
  readonly entityId?: string | null
  /** Absent / `null` = custody recorded no request header plane (`FactExchange.hasRecordedRequestPlane`). */
  readonly requestHeaders?: Readonly<Record<string, string>> | null
  /** Broker / vault-attested custody auth header names for this exchange (names only; shaping names drop fail-closed). */
  readonly attestedAuthHeaders?: readonly string[] | null
  /**
   * C104a W0-A1: the host's broker wire-auth custody plane (absent or `unprojected` = unattested; a malformed
   * `projected` record seals as unattested, never as a partial attestation).
   */
  readonly wireAuthCustody?: WireAuthCustodyPlane | null
  /**
   * COUNCIL-ARM-IDENTITY W0: the broker's sealed per-arm identity (`null` = unrecorded, never binds; an absent field
   * is this raw record format's pre-W1 record, `armIdentityOfRecord`).
   */
  readonly armIdentity?: Readonly<HostArmIdentity> | null
  /**
   * The host's {@link WsCommitCustody} of a `WS` exchange as recorded, not yet validated: `sealWsCommitCustody` alone reads
   * it, and an absent or malformed record seals as `null`, which commits nothing.
   */
  readonly wsCommitCustody?: unknown
  readonly requestBody?: string | null
  readonly requestJson?: unknown
  readonly responseHeaders?: Readonly<Record<string, string>> | null
  readonly responseBody?: string | null
  readonly responseJson?: unknown
  /** Host binary custody of the raw response bytes (absent: `responseBody` is the exact wire text). */
  readonly responseBinary?: FactBinaryCustody | null
  readonly emittedCapabilities?: readonly string[] | null
  readonly consumedCapabilities?: readonly string[] | null
  readonly isJobStub?: boolean
  readonly isMasked?: boolean
}

export interface MintedCanaryInput {
  readonly value: string
  readonly tenant?: string | null
  readonly persona?: string | null
  readonly mintExchangeId?: FactExchangeId | null
  readonly mintSeq?: number | null
  readonly objectId?: FactObjectId | null
}

/**
 * An anonymous soft error (`targetAnonExchangeId`, asking for `targetId`) and the host's two anonymous controls: the same
 * request for two ids never issued. Host-recorded, never model-claimed; the kernel re-verifies every wire fact of it.
 */
export interface AbsentAnonRefusalPair {
  readonly targetAnonExchangeId: FactExchangeId
  readonly targetId: string
  readonly control1ExchangeId: FactExchangeId
  readonly absentId1: string
  readonly control2ExchangeId: FactExchangeId
  readonly absentId2: string
}

/**
 * Why no control decided what an anonymous sighting shows (missing evidence, never a refutation): the absent-object
 * differential's four gaps, or the exact anonymous replay's two ({@link AnonTwinScope}).
 */
export type AbsentRefusalUndecidableReason =
  | 'missing_absent_controls'
  | 'absent_control_custody_invalid'
  | 'anon_refusal_varying_member_unscoped'
  | 'anon_refusal_differs_from_absent'
  | 'anon_operation_undetermined'
  | 'intervening_mutation'

/** Verdict of `rest-veto-scope.ts` `absentObjectRefusalScopedOut`; only `scoped_out` lifts a public-access veto. */
export type SoftErrorVetoDecision =
  | { readonly kind: 'scoped_out' }
  | { readonly kind: 'undecidable'; readonly reason: AbsentRefusalUndecidableReason }
  | {
      readonly kind: 'keep_veto'
      readonly reason: 'not_soft_error' | 'canary_present' | 'unreadable_or_truncated'
    }

/**
 * Verdict of `anon-twin-scope.ts` `scopeByExactAnonRefusal`; only `scoped_out` lifts a public-access veto, and it never
 * credits a denial. `anon_operation_undetermined`: the replay was refused, but not at a time that speaks for the probe.
 */
export type AnonTwinScope =
  | { readonly kind: 'scoped_out'; readonly anonRefusalExchangeId: FactExchangeId }
  | {
      readonly kind: 'undecidable'
      readonly reason: 'anon_operation_undetermined' | 'intervening_mutation'
    }
  | {
      readonly kind: 'keep_veto'
      readonly reason:
        | 'sighting_unreadable'
        | 'object_id_sighted'
        | 'same_request_body'
        | 'no_exact_anon_twin'
        | 'anon_twin_not_refused'
        | 'canary_present'
    }

/** The wire evidence that an anonymous sighting is none of the probe's operation or object. */
export type PublicVetoWitness =
  | {
      readonly kind:
        | 'distinct_operation'
        | 'dynamic_sibling'
        | 'batch_member_refused'
        | 'absent_object_refused'
    }
  | { readonly kind: 'anon_twin_refused'; readonly anonRefusalExchangeId: FactExchangeId }

/** What `public-veto-scope.ts` `evaluatePublicVetoScope` rules on one anonymous sighting. */
export type PublicVetoScopeDecision =
  | {
      readonly kind: 'keep_veto'
      readonly reason: 'cross_transport_same_path' | 'same_operation' | 'object_id_sighted'
    }
  | { readonly kind: 'scoped_out'; readonly witness: PublicVetoWitness }
  | { readonly kind: 'undecidable'; readonly reason: AbsentRefusalUndecidableReason }

export interface BuildEvidenceFactGraphInput {
  readonly exchanges: readonly RawFactExchangeInput[]
  readonly mintedCanaries?: readonly MintedCanaryInput[]
  /** Absent: the host sent no absent-object controls, so every anonymous soft error stays undecidable. */
  readonly absentAnonRefusalPairs?: readonly AbsentAnonRefusalPair[]
}

/** Raw prove-host stamp custody of one exchange (`FactExchange.hostOrderStamp`). */
export type HostOrderStamp = 'stamped' | 'unstamped' | 'malformed'

export interface FactExchange extends SessionEvidenceTags {
  readonly exchangeId: FactExchangeId
  readonly seq: number
  readonly timestampMs: number | null
  /**
   * Host event order; `seq` is completion-ordered, so windows and chronology compare this (`null` = unstamped). Validated
   * stamps (`sent < done`, non-negative safe integers) as data only: the EvidenceView seal alone compares them.
   */
  readonly hostOrder: { readonly sent: number; readonly done: number } | null
  /**
   * 2B-Pre-4k4 (C60): the raw stamp custody behind `hostOrder`. `malformed`: a one-sided, non-integer or `sent >= done`
   * stamp, which `hostOrder` cannot tell from `unstamped`; a malformed arm is unordered against every arm, never `seq`.
   */
  readonly hostOrderStamp: HostOrderStamp
  /**
   * Host wall-clock ms window (latency, listener receipts; `startedAtMs <= endedAtMs`, so a 0 ms loopback exchange
   * stays stamped). Never causal order: `hostOrder` alone orders exchanges (`null` = unstamped).
   */
  readonly hostMs: { readonly startedAtMs: number; readonly endedAtMs: number } | null
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly pathTemplate: string
  readonly transport: ProtocolTransport
  readonly opId: string
  readonly operationKey: FactOperationKey
  readonly isReadOperation: boolean
  /** The decoder's batch flag: one request carrying several procedures / operations (never a single operation). */
  readonly isBatch: boolean
  /** The one procedure an exact, non-batch tRPC / JSON-RPC request calls, as sent; `null` for every other request. */
  readonly procedure: string | null
  readonly arm: FactExchangeArm
  readonly actorPersona: string | null
  /**
   * Attested actor identity (`null` = anonymous). A broker `persona` `HostPersonaBinding` decides it (its handle);
   * `unbound` or unattested custody reads the host's one unauthenticated-persona id table
   * (`core/ports/kernel-host-ports.ts`), so a configured `guest` stays a persona.
   */
  readonly canonicalActor: FactActorId | null
  /** Who host custody attests as the sender: keeps an attested anonymous hop apart from an unattributed one. */
  readonly attestedActorState: AttestedActorState
  readonly tenant: string | null
  readonly role: string | null
  readonly isAnonymous: boolean
  readonly cleanSession: boolean
  /** C104a W0-A1: sealed, frozen broker wire-auth custody (`null` when no well-formed projection reached the kernel). */
  readonly wireAuthCustody: SealedWireAuthCustody
  /** Arm-identity W1 R3 Part B: the raw input's recorded egress identity (`armIdentityOfRecord`; `null` never binds). */
  readonly armIdentity: Readonly<HostArmIdentity> | null
  /** Sealed end of a WebSocket conversation (`null`: not a `WS` exchange, or no well-formed record reached the kernel). */
  readonly wsCommitCustody: WsCommitCustody | null
  readonly semanticOutcome: SemanticOutcome
  /** C70-W1A: what a non-wire `denied` / `not_found` rests on; `text` (English message phrasing) never credits a denial. */
  readonly semanticOutcomeBasis: SemanticOutcomeBasis
  readonly status: number | null
  readonly hasTypedDenialError: boolean
  readonly isSubstantive: boolean
  readonly isJobStub: boolean
  readonly isMasked: boolean
  readonly entityId: string | null
  readonly objectIds: readonly FactObjectId[]
  readonly requestHeaders: Readonly<Record<string, string>>
  /**
   * L9-01: whether custody recorded the request header plane at all. `false`: `requestHeaders` is an empty stand-in, not
   * an observed empty plane, so the seal reads the plane as unrecorded and no credit may rest on a header's absence.
   */
  readonly hasRecordedRequestPlane: boolean
  /** Canonical attested auth header names (lowercase, sorted, shaping/volatile headers filtered out). */
  readonly attestedAuthHeaders: readonly string[]
  readonly requestBody: string | null
  readonly requestJson: unknown
  readonly args: Readonly<Record<string, unknown>>
  readonly argSlots: readonly ArgSlot[]
  readonly decodeSucceeded: boolean
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly responseBody: string | null
  readonly responseJson: unknown
  /**
   * W0-A host binary custody of the raw response bytes (`null`: none). The seal frames `responseBody` through the one
   * custody reader: a text that is not those bytes' exact decode (or a cut prefix) never reads as the whole wire body.
   */
  readonly responseBinary: FactBinaryCustody | null
  readonly emittedCapabilities: readonly string[]
  readonly consumedCapabilities: readonly string[]
  readonly hasAuthHeaders: boolean
}

/**
 * `code`: the outcome is attested by the wire status, a matching structured error code / status slot, or a typed structural denial;
 * `text`: a non-wire refusal read off English message phrasing, or one whose structured source does not match the outcome.
 */
export type SemanticOutcomeBasis = 'code' | 'text'

export interface MintedCanaryFact {
  readonly value: string
  readonly tenant: string | null
  readonly persona: string | null
  readonly mintExchangeId: FactExchangeId | null
  readonly mintSeq: number | null
  readonly objectId: FactObjectId | null
}

export interface ControlFact {
  readonly exchangeId: FactExchangeId
  readonly seq: number
  readonly origin: string
  readonly operationKey: FactOperationKey
  readonly actorPersona: string | null
  readonly canonicalActor: FactActorId | null
  readonly tenant: string | null
  readonly isAnonymous: boolean
  readonly cleanSession: boolean
  readonly status: number | null
  readonly semanticOutcome: SemanticOutcome
  readonly objectIds: readonly FactObjectId[]
}

export interface ReadbackFact {
  readonly exchangeId: FactExchangeId
  readonly seq: number
  readonly origin: string
  readonly operationKey: FactOperationKey
  readonly actorPersona: string | null
  readonly canonicalActor: FactActorId | null
  readonly tenant: string | null
  readonly objectIds: readonly FactObjectId[]
  readonly isSubstantive: boolean
  readonly isNotFound: boolean
}

export interface PublicVetoFact {
  readonly exchangeId: FactExchangeId
  readonly seq: number
  readonly origin: string
  readonly transport: ProtocolTransport
  readonly operationKey: FactOperationKey
  /**
   * Veto-polarity links (C69 M5): the exchange's `objectIds` plus every JSON scalar and every token of each JSON key /
   * string leaf (including decoded request args), raw `requestBody` and JSON-family / codec-decoded / oversized-JSON
   * `responseBody` (preserving duplicate-key, XSSI-prefixed, NDJSON, Flight, and oversized JSON entries),
   * resource-link/disposition response headers (`link`, `content-location`, `location`, `content-disposition`), path
   * and query entry, raw and canonicalized (percent / JSON escape / entity), so a public sighting naming the target
   * under any key, map, duplicate key, JSON-family stream, encoded query value, raw request body, or link `href`/header
   * links. Never positive evidence.
   */
  readonly objectIds: readonly FactObjectId[]
  /** A ceiling (raw body over `MAX_WIRE_BODY_CHARS`, JSON walk budget) hid a link source: counts as linked (fail closed). */
  readonly linksTruncated: boolean
  readonly isSubstantive: boolean
}

export interface InterveningMutationFact {
  readonly exchangeId: FactExchangeId
  readonly seq: number
  readonly origin: string
  readonly operationKey: FactOperationKey
  readonly actorPersona: string | null
  readonly canonicalActor: FactActorId | null
  readonly tenant: string | null
  readonly isShareOrGrant: boolean
  readonly grantSignals: readonly string[]
  readonly targetObjectIds: readonly FactObjectId[]
}

export interface FactGraphIntegrity {
  readonly ok: boolean
  readonly duplicateExchangeIds: readonly FactExchangeId[]
  readonly nonMonotonicSeqIds: readonly FactExchangeId[]
  readonly missingSeqIds: readonly FactExchangeId[]
  /**
   * QA-6BADE8AAD: exchanges whose request or response header record names one header more than once once names are
   * trimmed and lowercased (`Authorization` + `authorization`). The folded record cannot say which copy the server
   * acted on, so any such exchange fails graph integrity closed.
   */
  readonly repeatedHeaderExchangeIds: readonly FactExchangeId[]
}

export interface EvidenceFactGraph {
  readonly exchanges: readonly FactExchange[]
  readonly exchangesById: FrozenReadonlyMap<FactExchangeId, FactExchange>
  readonly mintedCanaries: readonly MintedCanaryFact[]
  readonly absentAnonRefusalPairs: readonly AbsentAnonRefusalPair[]
  readonly objectIds: FrozenReadonlyMap<FactObjectId, readonly FactExchangeId[]>
  readonly controls: readonly ControlFact[]
  readonly readbacks: readonly ReadbackFact[]
  readonly publicVetoes: readonly PublicVetoFact[]
  readonly interveningMutations: readonly InterveningMutationFact[]
  readonly reflectedCanaries: FrozenReadonlyMap<FactExchangeId, readonly string[]>
  readonly integrity: FactGraphIntegrity
}

export interface PublicAccessVetoQuery {
  readonly probeExchangeId: FactExchangeId
  readonly anchorExchangeId?: FactExchangeId | null
  readonly targetObjectId?: FactObjectId | null
  readonly afterAnchorOnly?: boolean
}
