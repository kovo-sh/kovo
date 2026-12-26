import type {
  HostWireAuthCustody,
  JarLineage,
  WireCredentialProvenance,
  WireCsrfBinding,
} from '../../core/ports/kernel-host-ports.ts'
import type { HostArmIdentity } from '../../core/ports/arm-identity-port.ts'
import type { SessionCustody, WireFraming } from '../../core/ports/session-custody-port.ts'

type TranscriptPrivilege = 'viewer' | 'member' | 'admin' | 'owner'

/** Recorded exchange input shared by transcript hydration and evidence sealing. */
export interface HydratableEntry {
  exchangeId: string
  op?: string
  seq?: number
  timestampMs?: number
  origin?: string
  actorPersona?: string | null
  actorRoleLabel?: string | null
  actorTenant?: string | null
  actorPrivilege?: TranscriptPrivilege | null
  emittedCapabilities?: readonly string[]
  observedResponseDigests?: readonly string[]
  consumedCapabilities?: readonly string[]
  injectedRequestDigests?: readonly string[]
  cryptoAttestations?: readonly {
    derivedFromCapabilityId: string
    derivedCapabilityId?: string
    artifactDigest?: string
  }[]
  entityId?: string
  correlationIds?: readonly string[]
  carrierText?: string
  hostSignature?: string
  evidenceRole?: string
  raceBatchId?: string | null
  sessionId?: string | null
  consumedCapabilityId?: string | null
  wireCredentialProvenance?: Readonly<WireCredentialProvenance> | null
  /** C104a W0-A2: broker wire-auth custody (run-scoped HMAC atoms, never values). */
  wireAuthCustody?: Readonly<HostWireAuthCustody>
  /** COUNCIL-ARM-IDENTITY W0: the broker's sealed per-arm identity (absent = a legacy snapshot, never attested). */
  armIdentity?: Readonly<HostArmIdentity>
  /** ABN R6: the broker CSRF binder's pre-redaction, names-only wire binding. */
  csrfWireBinding?: Readonly<WireCsrfBinding>
  /** L9-05 K1: the hop's session-jar lineage and framing lines (raw fields are claims; the fact log verifies them). */
  jarLineage?: Readonly<JarLineage>
  wireFraming?: Readonly<WireFraming>
  step: {
    arm: string
    method: string
    route?: string
    pathAndQuery?: string
    status: number | null
    actor: { handle?: string | null; role?: string | null; tenant?: string | null; auth?: string }
    body?: string
    json?: unknown
    requestJson?: unknown
    requestHeaders?: Record<string, string> | null
    responseHeaders?: Record<string, string> | null
    evidenceRole?: string
  }
}

/** One durable OOB delivery a transcript index hydrates. */
export interface HydratableOobEvent {
  id: string
  delivered: boolean
  receivedAtMs?: number
  token?: string
  emittedCapabilities?: readonly string[]
  observedValueDigests?: readonly string[]
  hostSignature?: string
}
/** One host-recorded browser trace a transcript index hydrates. */
export interface HydratableBrowserTrace {
  id: string
  timestampMs?: number
  actorPersona?: string | null
  emittedCapabilities?: readonly string[]
  observedValueDigests?: readonly string[]
  hostSignature?: string
}
/** The recorded transcript, OOB deliveries and browser traces an oracle hydrates by id. */
export interface HydratableTranscriptIndex {
  entriesById: ReadonlyMap<string, HydratableEntry>
  oobById?: ReadonlyMap<string, HydratableOobEvent>
  tracesById?: ReadonlyMap<string, HydratableBrowserTrace>
  personaRoleLabels?: Readonly<Record<string, string>>
}

/** Host-recorded request fields under the fact-graph / oracle exchange naming (absent headers or body = none sent). */
export interface RecordedRequest {
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly requestHeaders?: Readonly<Record<string, string>> | null | undefined
  readonly requestBody?: unknown
}

/** The request headers of a host transcript entry (the minimal structural view a header-agreement check reads). */
export interface HostTranscriptEntryLike {
  readonly step: { readonly requestHeaders?: Readonly<Record<string, string>> | null }
}

/** Signed host exchange fields added to the receipt entry. */
export type HostTranscriptEntry<ReceiptEntry, CryptoAttestation> = ReceiptEntry &
  Pick<
    HydratableEntry,
    | 'timestampMs'
    | 'actorPersona'
    | 'actorRoleLabel'
    | 'actorTenant'
    | 'actorPrivilege'
    | 'emittedCapabilities'
    | 'observedResponseDigests'
    | 'consumedCapabilities'
    | 'injectedRequestDigests'
    | 'entityId'
    | 'correlationIds'
    | 'hostSignature'
  > & {
    cryptoAttestations?: readonly CryptoAttestation[]
    cleanSession?: boolean
    /** L9-05 K1: host-derived session custody. The raw field is a claim: credit it only through the verified fact log. */
    sessionCustody?: Readonly<SessionCustody>
    replayAttempt?: 'mode_a' | 'ablation_control' | 'primary'
    raceTransport?: 'h2-single-packet' | 'http1-fallback'
  }
