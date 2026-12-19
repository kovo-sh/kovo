/**
 * Intra-tenant RBAC wire types (rank-2) shared by the RBAC oracle, its dynamic premises and the `rbac-wire-*` support
 * helpers: the recorded exchange view, the transcript index entry and the dynamic-premise evaluation context.
 */
import type { WireAuthCustodyPlane } from '../../core/ports/kernel-host-ports.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'

export interface IntraTenantRbacExchange {
  readonly exchangeId: string
  readonly seq?: number
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly query?: Readonly<Record<string, string>>
  readonly requestHeaders?: Readonly<Record<string, string>>
  readonly requestBody?: unknown
  readonly status: number
  readonly responseHeaders?: Readonly<Record<string, string>>
  readonly responseBody?: string
  readonly responseJson?: unknown
  readonly actorPersona: string | null
  readonly actorTenant: string | null
  readonly actorRole: string | null
  readonly credentialFingerprint?: string | null
  /** Host broker wire-auth custody plane (`OracleExchangeLike.wireAuthCustody`; absent = unattested). */
  readonly wireAuthCustody?: WireAuthCustodyPlane | null
  /** BH83: prove-host event-order stamps; readback windows compare them (`seq` is completion-ordered). */
  readonly sentOrder?: number | null
  readonly doneOrder?: number | null
}
type Ex = IntraTenantRbacExchange
export interface TxEntry {
  readonly ex: Ex
  readonly fact: FactExchange
}
export interface DynamicPremiseContext {
  readonly graph: EvidenceFactGraph
  readonly transcript: readonly Ex[]
  readonly probe: Ex
  readonly pf: FactExchange
  readonly tenant: string
  readonly atLeast: (role: string | null) => boolean
  readonly privControlKey: string | null
  /** Host readback marker (validated host shape) or `null`; the privileged-control window exemption binds to it. */
  readonly readbackMarker: string | null
}
