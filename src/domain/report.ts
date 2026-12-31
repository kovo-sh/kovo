/** Scope candidates, evidence, findings, assessment checks, and the run report body. */
import type { AccessPolicySnapshot } from '../access-policy.ts'
import type { RunCoverageSummary } from '../shared/coverage-summary.ts'
import type { CvssV31Components } from '../shared/cvss-v31.ts'
import type { CapabilityTier } from './approval.ts'
import type { PreparedObservation } from './project-inputs.ts'
import type {
  CallerCompatibility,
  CodeLocation,
  CoverageClosureStatus,
  DynamicRetestVerdict,
  FindingStatus,
  PatchProposalStatus,
  VerificationTier,
} from './verification.ts'
export type { RunCoverageOpenObligation, RunCoverageSummary } from '../shared/coverage-summary.ts'

export interface Candidate {
  id: string
  origin: string
  source: string
  thirdParty: boolean
  includeSubdomains?: boolean
  sourceEvidenceId?: string
  prepared?: PreparedObservation | null
  dnsSource?: DnsSource | null
  accessPolicy?: AccessPolicySnapshot | null
}

export interface DnsSource {
  zone: string
  recordTypes: ('A' | 'AAAA' | 'CNAME')[]
  externalAliases: string[]
}

export interface EvidenceSummary {
  id: string
  assignmentId: string
  scopeRevision: number
  title: string
  kind:
    | 'inventory'
    | 'observation'
    | 'access-policy'
    | 'analysis'
    | 'verification'
    | 'handoff'
    | 'exchange'
    | 'replay'
    | 'dns'
    | 'tls'
    | 'browser'
    | 'threat-model'
    | 'digest'
    | 'sast'
    | 'surface'
    | 'patch'
    | 'ws'
  createdAt: number
}

export const findingSeverities = ['critical', 'high', 'medium', 'low', 'informational'] as const

export interface PatchProposalSummary {
  id: string
  findingId: string
  repo: string
  status: PatchProposalStatus
  callerCompatibility: CallerCompatibility
  diff: string
  codeLocations: CodeLocation[]
  reviewNotes: string
  dynamicRetestVerdict: DynamicRetestVerdict
  createdAt: number
  updatedAt: number
}

/**
 * A host-attested endpoint a finding also involves beyond its primary attribution. `planting_write`: the stored
 * `browser_exec` write that planted the payload the executing page (the primary `GET` attribution) rendered; always
 * a host fact-log exchange (`exchangeId`), never a model-claimed URL.
 */
export interface SecondaryEndpointAnchor {
  readonly origin: string
  readonly method: string
  readonly endpoint: string
  readonly role: 'planting_write'
  readonly exchangeId: string
}

/**
 * Text the repository committed about a boundary it does not defend, pinned to the scan's intake commit. Advisory for a
 * human reader: it never changes a finding's status, severity, triage, counts, exit code or SARIF suppressions.
 */
export interface SecurityPolicyDisclaimer {
  readonly path: string
  readonly startLine: number
  readonly endLine: number
  readonly commitSha: string
  readonly fileSha256: string
  readonly spanSha256: string
  readonly verbatimExcerpt: string
  readonly disclaimedBoundaryQuote: string
  readonly rationale: string
}

export interface Finding {
  id: string
  origin: string
  title: string
  status: FindingStatus
  severity: (typeof findingSeverities)[number]
  reason: string
  remediation: string
  evidenceIds: string[]
  scopeRevision: number
  impact?: string
  recheck?: string
  category?: string
  cwe?: string
  confidence?: 'high' | 'medium' | 'low'
  verification?: string
  verificationTier?: VerificationTier
  findingKind?: 'baseline_check' | 'multi_step_chain'
  replaySpecId?: string
  chainFactIds?: string[]
  exchangeIds?: string[]
  fingerprintHash?: string | null
  supersededByFindingId?: string | null
  counterevidence?: string | null
  confidenceRationale?: string | null
  severityChangeConditions?: string | null
  codeLocations?: CodeLocation[]
  /** Deterministic CVSS v3.1 base score / vector / metrics (`deriveVerifiedCvss31`, set by `FindingSink.confirm`). */
  cvssScore?: number
  cvssVector?: string
  cvssComponents?: CvssV31Components
  runtimeProofGap?: string | null
  check?: Pick<CheckCoverage, 'id' | 'caseId' | 'expected' | 'observed'>
  /** Host-attested secondary endpoints (stored `browser_exec`: the planting write); primary attribution is unchanged. */
  secondaryEndpoints?: readonly SecondaryEndpointAnchor[]
  readonly securityPolicyDisclaimer?: SecurityPolicyDisclaimer | null
}

export const publicResponseCheckIds = [
  'hsts',
  'nosniff',
  'referrer-policy',
  'content-security-policy',
  'frame-protection',
  'server-disclosure',
] as const
export const preparedOnlyCheckIds = ['cors-policy', 'error-exposure', 'session-cookie'] as const
export const responseCheckIds = [...publicResponseCheckIds, ...preparedOnlyCheckIds] as const
export type ResponseCheckId = (typeof responseCheckIds)[number]
export const assessmentCheckIds = [...responseCheckIds, 'access-policy'] as const
export type AssessmentCheckId = (typeof assessmentCheckIds)[number]
export const assessmentCheckTitles: Record<AssessmentCheckId, string> = {
  hsts: 'HSTS policy',
  nosniff: 'MIME sniffing protection',
  'referrer-policy': 'Referrer policy',
  'content-security-policy': 'Content Security Policy',
  'frame-protection': 'Frame embedding protection',
  'server-disclosure': 'Server technology disclosure',
  'cors-policy': 'Cross-origin access policy',
  'error-exposure': 'Error detail exposure',
  'session-cookie': 'Session cookie attributes',
  'access-policy': 'Access policy decisions',
}

export const owaspCategories = [
  'broken-access-control',
  'auth-identity',
  'injection-input',
  'cors-client-side',
  'ssrf-redirects',
  'crypto-tls-transport',
  'misconfig-exposure',
  'upload-storage',
  'business-logic-race',
  'dns-takeover-infra',
  'llm-ai-security',
] as const
export type OwaspCategory = (typeof owaspCategories)[number]

export interface SelectedChecks {
  checks: AssessmentCheckId[]
  source: 'coordinator' | 'standard'
}

export type ReviewPlan =
  | { status: 'pending'; goalMessageId: string; previous?: SelectedChecks }
  | ({ status: 'ready'; goalMessageId: string } & SelectedChecks)

export interface CheckCoverage {
  id: AssessmentCheckId
  caseId?: string
  title: string
  status: 'met' | 'gap' | 'inconclusive' | 'not-applicable' | 'untested'
  expected: string
  observed: string | null
  reason: string
}

export interface ChainTimelineStep {
  id: string
  role: string
  description: string
  origin: string
  method?: string
  path?: string
  status?: number
  exchangeId?: string
}

export interface ThreatModelSummary {
  origin: string
  riskTier: 'critical' | 'high' | 'medium' | 'low'
  surfaceTags: string[]
  rationale: string
}

export interface ReportBody {
  goal: string
  capabilityTier: CapabilityTier
  scope: Candidate[]
  scopeRevision: number
  goalRevision: number
  selectedChecks?: SelectedChecks
  threatModel?: ThreatModelSummary[]
  owaspCoverage?: {
    origin: string
    category: OwaspCategory
    status: CoverageClosureStatus
    summary: string
    enforcingControl?: string | null
    proofGapReason?: string | null
    linkedFindingId?: string | null
  }[]
  openProofGaps?: {
    origin: string
    category: string
    summary: string
    proofGapReason: string
  }[]
  patchProposals?: PatchProposalSummary[]
  metrics?: {
    turnsUsed: number
    requestsUsed: number
    factsRecorded: number
    chainStepsCompleted: number
    chainStepsUntested: number
    spentUsd: number
    /** The share of `spentUsd` that judging the findings cost; absent on older reports. */
    judgingUsd?: number
    spentTokens: number
  }
  coverage: {
    origin: string
    status: string
    evidenceId: string | null
    analysisEvidenceId?: string
    accessEvidence?: { id: string; recordedAt?: string }
    checks?: CheckCoverage[]
  }[]
  findings: Finding[]
  gaps: string[]
  /** C39-W0-E: plain host coverage summary written by `closeRunSession`; absent on legacy reports. */
  coverageSummary?: RunCoverageSummary
}
