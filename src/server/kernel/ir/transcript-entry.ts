import type {
  HostWireAuthCustody,
  WireCredentialProvenance,
  WireCsrfBinding,
} from '../../core/ports/kernel-host-ports.ts'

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
  /** ABN R6: the broker CSRF binder's pre-redaction, names-only wire binding. */
  csrfWireBinding?: Readonly<WireCsrfBinding>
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
    replayAttempt?: 'mode_a' | 'ablation_control' | 'primary'
    raceTransport?: 'h2-single-packet' | 'http1-fallback'
  }
