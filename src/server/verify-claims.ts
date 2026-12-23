// Layer-3 verification exchange shapes (leaf module): the host-recorded request / response planes race custody reads
// (`RaceTranscript`), plus the shared `asRecord` narrowing helper.
import type { RoleName } from './kernel/ir/oracle-invariants-types.ts'

type StrMap = Record<string, string>

export interface VerifyTranscriptRequest {
  origin: string
  method: string
  pathAndQuery: string
  headers: StrMap
  bodyBytes: number
  bodySha256: string
  personaHandle?: string | null
  sessionRole?: string | null
  actorRoleLabel?: string | null
  actorTenant?: string | null
  actorPrivilege?: RoleName | null
  consumedCapabilityId?: string | null
  derivedFromCapabilityId?: string | null
  nonce: string
}

export interface VerifyTranscriptResponse {
  status: number
  headers: StrMap
  bodyBytes: number
  bodySha256: string
  mediaType: string
  redirectOrigins?: string[]
  finalPathAndQuery?: string
}

export function asRecord(v: unknown): Record<string, unknown> | null {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null
}

