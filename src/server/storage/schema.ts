import {
  index,
  integer,
  primaryKey,
  real,
  sqliteTable,
  text,
  uniqueIndex,
} from 'drizzle-orm/sqlite-core'
import type {
  AssessmentCheckId,
  CallerCompatibility,
  CodeLocation,
  DynamicRetestVerdict,
  EndpointSource,
  EvidenceSummary,
  Finding,
  InlineVerifyFeedback,
  OwaspCategory,
  ParamLocation,
  PatchProposalStatus,
  ReportBody,
  SecondOrderCanaryStatus,
  ThreatModelSummary,
  VerificationTier,
} from '../../domain.ts'
import type { DeclarativeReplaySpec } from '../../replay-spec.ts'
import type { ResponseExtent } from '../core/http/sealed-stored-body.ts'
import type { SecretMatch } from '../redact.ts'
import { brokerExchangeAttributionColumns } from './broker-exchange-attribution.ts'
import { assignments, projects, runs } from './schema-control-plane.ts'
import { defineSourceEvidencedFindingsTable } from './schema-source-evidence.ts'

/** Operator configuration and run orchestration tables; this module declares the run-data tables. */
export * from './schema-control-plane.ts'
export * from './schema-team-auth.ts'

export const threatModels = sqliteTable('threat_models', {
  id: text('id').primaryKey().notNull(),
  runId: text('run_id').notNull().references(() => runs.id, { onDelete: 'cascade' }),
  scopeRevision: integer('scope_revision').notNull(),
  goalRevision: integer('goal_revision').notNull(),
  entries: text('entries', { mode: 'json' }).$type<ThreatModelSummary[]>().notNull(),
  summary: text('summary').notNull(),
  createdAt: integer('created_at').notNull(),
}, table => [index('threat_models_run').on(table.runId)])

export {
  STEP_STATUS,
  chainStepActiveStatuses,
  chainStepContinuableStatuses,
  chainStepLostWorkStatuses,
  chainStepRetryableStatuses,
  chainStepStatuses,
  chainStepTerminalStatuses,
  type ChainStepActiveStatus,
  type ChainStepContinuableStatus,
  type ChainStepLostWorkStatus,
  type ChainStepRetryableStatus,
  type ChainStepStatus,
  type ChainStepTerminalStatus,
  type StepStatusMeta,
} from '../../step-status.ts'

export const facts = sqliteTable('facts', {
  id: text('id').primaryKey().notNull(),
  runId: text('run_id').notNull().references(() => runs.id, { onDelete: 'cascade' }),
  assignmentId: text('assignment_id').notNull().references(() => assignments.id, { onDelete: 'cascade' }),
  scopeRevision: integer('scope_revision').notNull(),
  goalRevision: integer('goal_revision').notNull(),
  kind: text('kind').$type<'endpoint' | 'auth' | 'header' | 'cors' | 'cookie' | 'object_ref' | 'redirect' | 'policy_gap' | 'config' | 'dns' | 'tls' | 'secret' | 'dom' | 'note'>().notNull(),
  origin: text('origin').notNull(),
  summary: text('summary').notNull(),
  data: text('data', { mode: 'json' }).$type<Record<string, unknown>>().notNull(),
  sourceOrigins: text('source_origins', { mode: 'json' }).$type<string[]>().notNull(),
  evidenceIds: text('evidence_ids', { mode: 'json' }).$type<string[]>().notNull(),
  exchangeIds: text('exchange_ids', { mode: 'json' }).$type<string[]>().notNull(),
  tainted: integer('tainted', { mode: 'boolean' }).default(false).notNull(),
  coldSinceRound: integer('cold_since_round'),
  digestId: text('digest_id'),
  createdAt: integer('created_at').notNull(),
}, table => [
  index('facts_run').on(table.runId, table.tainted),
  index('facts_run_created').on(table.runId, table.createdAt),
])

export const graphEdges = sqliteTable('graph_edges', {
  id: text('id').primaryKey().notNull(),
  runId: text('run_id').notNull().references(() => runs.id, { onDelete: 'cascade' }),
  fromKind: text('from_kind').$type<'assignment' | 'step' | 'fact' | 'finding' | 'digest'>().notNull(),
  fromId: text('from_id').notNull(),
  toKind: text('to_kind').$type<'assignment' | 'step' | 'fact' | 'finding' | 'digest'>().notNull(),
  toId: text('to_id').notNull(),
  edgeKind: text('edge_kind').$type<'spawns' | 'depends_on' | 'yields' | 'proves' | 'covers' | 'derived_from'>().notNull(),
  createdAt: integer('created_at').notNull(),
}, table => [index('graph_edges_run').on(table.runId, table.fromId), index('graph_edges_to').on(table.runId, table.toId)])

export const brokerExchanges = sqliteTable('broker_exchanges', {
  id: text('id').primaryKey().notNull(),
  runId: text('run_id').notNull().references(() => runs.id, { onDelete: 'cascade' }),
  assignmentId: text('assignment_id').notNull().references(() => assignments.id, { onDelete: 'cascade' }),
  scopeRevision: integer('scope_revision').notNull(),
  origin: text('origin').notNull(),
  finalOrigin: text('final_origin').notNull(),
  redirectOrigins: text('redirect_origins', { mode: 'json' }).$type<string[]>().notNull(),
  method: text('method').notNull(),
  pathAndQuery: text('path_and_query').notNull(),
  personaHandle: text('persona_handle'),
  status: integer('status').notNull(),
  mediaType: text('media_type').notNull(),
  reqHeaders: text('req_headers', { mode: 'json' }).$type<Record<string, string>>().notNull(),
  respHeaders: text('resp_headers', { mode: 'json' }).$type<Record<string, string>>().notNull(),
  bodyPreview: text('body_preview').notNull(),
  bodyArtifactId: text('body_artifact_id'),
  /** C3-P1 S6: redacted, capped request-body artifact (`Store.recordExchangeRequestBody`). */
  reqBodyArtifactId: text('req_body_artifact_id'),
  /** C10: broker-attested, alias-invariant principal credential fingerprint (broker `principalCredentialFingerprint`, the kernel's `credentialFingerprint`; 16-byte hex or `anon`). Never a secret. */
  credentialFingerprint: text('credential_fingerprint'),
  ...brokerExchangeAttributionColumns(), // C47 wireSeq + worker / auth-generation attribution
  bodySha256: text('body_sha256').notNull(),
  /** Whether the host kept the whole response; no default, so every insert says it. Rows from before v17: `unrecorded`. */
  extent: text('extent').$type<ResponseExtent>().notNull(),
  /** Redacted structural evidence from the pre-scrub response (fingerprints only). */
  secretMatches: text('secret_matches', { mode: 'json' }).$type<SecretMatch[]>().default([]).notNull(),
  durationMs: integer('duration_ms').notNull(),
  createdAt: integer('created_at').notNull(),
}, table => [
  index('broker_exchanges_run').on(table.runId, table.origin),
  index('broker_exchanges_run_created').on(table.runId, table.createdAt),
  index('broker_exchanges_body_artifact').on(table.bodyArtifactId),
])

/**
 * Persisted receipt for an agent-script proof. Concrete (serializable) fields only: it is returned
 * by the read API, and the verdict is re-derived by `verifyReceipt()`, never trusted from here.
 */
export interface ReplayProofReceiptRow {
  receipt: {
    vulnClass: string
    target: { origin: string; method?: string; pathAndQuery?: string; param?: string }
    exchangeIds: string[]
    oobEventIds: string[]
    browserTraceIds: string[]
    claimedDelta: string
    oracleEvents?: string[]
    requiredRole?: string
    resourceTenant?: string
    actorTier?: 'unauthenticated' | 'low_privilege' | 'high_privilege' | 'unattested' // host custody tier; absent = unattested
    expectControlDenied?: boolean
    proofPatterns?: string[]
  }
  verification: {
    confirmed: boolean
    vulnClass: string
    rule: string
    reason: string
    observed: string
    expected: string
  }
}

export const replaySpecs = sqliteTable('replay_specs', {
  id: text('id').primaryKey().notNull(),
  runId: text('run_id').notNull().references(() => runs.id, { onDelete: 'cascade' }),
  findingId: text('finding_id').notNull(),
  assignmentId: text('assignment_id').notNull().references(() => assignments.id, { onDelete: 'cascade' }),
  scopeRevision: integer('scope_revision').notNull(),
  goalRevision: integer('goal_revision').notNull(),
  spec: text('spec', { mode: 'json' }).$type<DeclarativeReplaySpec>().notNull(),
  specSha256: text('spec_sha256').notNull(),
  sourceOrigins: text('source_origins', { mode: 'json' }).$type<string[]>().notNull(),
  attemptCount: integer('attempt_count').default(1).notNull(),
  verifiedInline: integer('verified_inline', { mode: 'boolean' }).default(false).notNull(),
  lastVerificationDiff: text('last_verification_diff', { mode: 'json' }).$type<InlineVerifyFeedback | null>(),
  /**
   * v7 M5 agent-script proof columns. A `kovo_verify` script proof persists the oracle verdict,
   * the receipt it was re-checked with and the owner-only artifact holding the script source +
   * receipt. The declarative fields above stay for attribution; confirmation and retest are
   * receipt-first (`verifyReceipt()` over the cited exchanges), never a DSL re-interpretation.
   */
  proofKind: text('proof_kind').$type<'agent_script' | null>(),
  proofVerdict: text('proof_verdict').$type<'confirmed' | 'dismissed' | 'inconclusive' | 'needs_review' | null>(),
  proofRuntime: text('proof_runtime').$type<'ts' | 'python' | null>(),
  proofScriptSha256: text('proof_script_sha256'),
  proofArtifactId: text('proof_artifact_id'),
  proofReceipt: text('proof_receipt', { mode: 'json' }).$type<ReplayProofReceiptRow | null>(),
  createdAt: integer('created_at').notNull(),
}, table => [
  index('replay_specs_run').on(table.runId),
  index('replay_specs_proof').on(table.runId, table.proofKind),
])

export const retestRuns = sqliteTable('retest_runs', {
  id: text('id').primaryKey().notNull(),
  projectId: text('project_id').notNull().references(() => projects.id, { onDelete: 'cascade' }),
  runId: text('run_id').notNull().references(() => runs.id, { onDelete: 'cascade' }),
  findingId: text('finding_id').notNull(),
  replaySpecId: text('replay_spec_id').notNull().references(() => replaySpecs.id, { onDelete: 'cascade' }),
  scopeRevision: integer('scope_revision').notNull(),
  verdict: text('verdict').$type<'reproduced' | 'fixed' | 'inconclusive'>().notNull(),
  summary: text('summary').notNull(),
  evidenceIds: text('evidence_ids', { mode: 'json' }).$type<string[]>().notNull(),
  exchangeIds: text('exchange_ids', { mode: 'json' }).$type<string[]>().notNull(),
  createdAt: integer('created_at').notNull(),
}, table => [index('retest_runs_finding').on(table.findingId)])

export const coverageEntries = sqliteTable('coverage_entries', {
  id: text('id').primaryKey().notNull(),
  runId: text('run_id').notNull().references(() => runs.id, { onDelete: 'cascade' }),
  scopeRevision: integer('scope_revision').notNull(),
  goalRevision: integer('goal_revision').notNull(),
  origin: text('origin').notNull(),
  category: text('category').$type<OwaspCategory>().notNull(),
  status: text('status').$type<'reported' | 'no_issue_found' | 'ruled_out' | 'not_applicable' | 'needs_follow_up'>().notNull(),
  summary: text('summary').notNull(),
  enforcingControl: text('enforcing_control'),
  proofGapReason: text('proof_gap_reason'),
  linkedFindingId: text('linked_finding_id'),
  assignmentId: text('assignment_id').notNull(),
  updatedAt: integer('updated_at').notNull(),
}, table => [uniqueIndex('coverage_origin_cat').on(table.runId, table.goalRevision, table.origin, table.category)])

export const canaries = sqliteTable('canaries', {
  id: text('id').primaryKey().notNull(),
  runId: text('run_id').notNull().references(() => runs.id, { onDelete: 'cascade' }),
  assignmentId: text('assignment_id').notNull(),
  token: text('token').notNull().unique(),
  purpose: text('purpose').notNull(),
  protocol: text('protocol').$type<'http' | 'dns' | 'both'>().default('http').notNull(),
  dnsHost: text('dns_host'),
  hitCount: integer('hit_count').default(0).notNull(),
  triggered: integer('triggered', { mode: 'boolean' }).default(false).notNull(),
  triggerDetail: text('trigger_detail', { mode: 'json' }).$type<Record<string, unknown>>(),
  createdAt: integer('created_at').notNull(),
  triggeredAt: integer('triggered_at'),
}, table => [index('canaries_run').on(table.runId)])

export const evidence = sqliteTable('evidence', {
  id: text('id').primaryKey().notNull(),
  runId: text('run_id').notNull().references(() => runs.id, { onDelete: 'cascade' }),
  assignmentId: text('assignment_id').notNull().references(() => assignments.id, { onDelete: 'cascade' }),
  scopeRevision: integer('scope_revision').notNull(),
  goalRevision: integer('goal_revision').notNull(),
  title: text('title').notNull(),
  kind: text('kind').$type<EvidenceSummary['kind']>().notNull(),
  operationId: text('operation_id'),
  createdAt: integer('created_at').notNull(),
}, table => [
  index('evidence_run').on(table.runId),
  index('evidence_run_created').on(table.runId, table.createdAt),
  uniqueIndex('evidence_operation').on(table.assignmentId, table.operationId),
])

/** v6 provenance contract: where a persisted finding came from. */
export const findingProvenances = ['floor', 'agent_only', 'chain_from_floor'] as const
export type FindingProvenance = typeof findingProvenances[number]

/**
 * v6 verification contract. `confirmed` findings must be `runtime_confirmed`; static-only and
 * open-proof-gap items are persisted as advisories and never counted as confirmed.
 */
export const findingVerificationClasses = [
  'runtime_confirmed', 'pending_oob', 'static_advisory', 'open_proof_gap', 'dismissed',
] as const
export type FindingVerificationClass = typeof findingVerificationClasses[number]

export const findings = sqliteTable('findings', {
  id: text('id').primaryKey().notNull(),
  runId: text('run_id').notNull().references(() => runs.id, { onDelete: 'cascade' }),
  assetId: text('asset_id').notNull(),
  goalRevision: integer('goal_revision').notNull(),
  checkId: text('check_id').$type<AssessmentCheckId | 'chain'>().notNull().default('hsts'),
  caseId: text('case_id').notNull().default(''),
  findingKind: text('finding_kind').$type<'baseline_check' | 'multi_step_chain'>().default('baseline_check').notNull(),
  replaySpecId: text('replay_spec_id'),
  provenance: text('provenance').$type<FindingProvenance>().default('agent_only').notNull(),
  parentFindingIds: text('parent_finding_ids', { mode: 'json' }).$type<string[] | null>(),
  verificationClass: text('verification_class').$type<FindingVerificationClass>().default('runtime_confirmed').notNull(),
  sourceOrigins: text('source_origins', { mode: 'json' }).$type<string[]>().notNull(),
  verificationTier: text('verification_tier').$type<VerificationTier | null>(),
  fingerprintHash: text('fingerprint_hash'),
  supersededByFindingId: text('superseded_by_finding_id'),
  counterevidence: text('counterevidence'),
  confidenceRationale: text('confidence_rationale'),
  severityChangeConditions: text('severity_change_conditions'),
  codeLocations: text('code_locations', { mode: 'json' }).$type<CodeLocation[] | null>(),
  status: text('status').$type<Finding['status']>().default('pending').notNull(),
  severity: text('severity').$type<Finding['severity']>().default('medium').notNull(),
  cwe: text('cwe'),
  origin: text('origin').default('').notNull(),
  triageStatus: text('triage_status').$type<'open' | 'confirmed_by_operator' | 'accepted_risk' | 'false_positive' | 'fixed'>().default('open').notNull(),
  finding: text('finding', { mode: 'json' }).$type<Finding>().notNull(),
}, table => [
  index('findings_run').on(table.runId),
  index('findings_fingerprint').on(table.runId, table.fingerprintHash),
  index('findings_provenance').on(table.runId, table.provenance),
  index('findings_run_verified').on(table.runId, table.verificationClass, table.supersededByFindingId),
  index('findings_run_status_severity').on(table.runId, table.status, table.severity),
  index('findings_run_triage').on(table.runId, table.triageStatus),
  index('findings_run_origin_cwe').on(table.runId, table.origin, table.cwe),
  uniqueIndex('findings_check_case').on(table.runId, table.assetId, table.goalRevision, table.checkId, table.caseId),
])

export const patchProposals = sqliteTable('patch_proposals', {
  id: text('id').primaryKey().notNull(),
  runId: text('run_id').notNull().references(() => runs.id, { onDelete: 'cascade' }),
  findingId: text('finding_id').notNull(),
  repo: text('repo').notNull(),
  status: text('status').$type<PatchProposalStatus>().default('draft').notNull(),
  callerCompatibility: text('caller_compatibility').$type<CallerCompatibility>().default('attacker_only').notNull(),
  diff: text('diff').notNull(),
  codeLocations: text('code_locations', { mode: 'json' }).$type<CodeLocation[]>().notNull(),
  reviewNotes: text('review_notes').default('').notNull(),
  dynamicRetestVerdict: text('dynamic_retest_verdict').$type<DynamicRetestVerdict>().default('skipped').notNull(),
  createdAt: integer('created_at').notNull(),
  updatedAt: integer('updated_at').notNull(),
}, table => [index('patch_proposals_run').on(table.runId, table.findingId)])

export const reports = sqliteTable('reports', {
  id: text('id').primaryKey().notNull(),
  runId: text('run_id').notNull().references(() => runs.id, { onDelete: 'cascade' }),
  version: integer('version').notNull(),
  partial: integer('partial', { mode: 'boolean' }).notNull(),
  body: text('body', { mode: 'json' }).$type<ReportBody>().notNull(),
  createdAt: integer('created_at').notNull(),
}, table => [uniqueIndex('report_version').on(table.runId, table.version)])

export const endpoints = sqliteTable('endpoints', {
  id: text('id').primaryKey().notNull(),
  runId: text('run_id').notNull().references(() => runs.id, { onDelete: 'cascade' }),
  scopeRevision: integer('scope_revision').notNull(),
  origin: text('origin').notNull(),
  method: text('method').notNull(),
  pathTemplate: text('path_template').notNull(),
  source: text('source').$type<EndpointSource>().notNull(),
  framework: text('framework'),
  authRequirement: text('auth_requirement'),
  ownershipGuard: text('ownership_guard'),
  sinkKinds: text('sink_kinds', { mode: 'json' }).$type<string[]>().default([]).notNull(),
  testedClasses: text('tested_classes', { mode: 'json' }).$type<string[]>().default([]).notNull(),
  // Retired columns: mirrored for `verifyStoreSchema` only, never written or ranked by.
  coveragePct: real('coverage_pct'),
  riskScore: integer('risk_score').default(50).notNull(),
  codeLocation: text('code_location', { mode: 'json' }).$type<CodeLocation | null>(),
  createdAt: integer('created_at').notNull(),
  updatedAt: integer('updated_at').notNull(),
}, table => [
  uniqueIndex('endpoints_run_route').on(table.runId, table.origin, table.method, table.pathTemplate),
  index('endpoints_run_risk').on(table.runId, table.riskScore),
  index('endpoints_run_updated').on(table.runId, table.updatedAt),
])

export const endpointParams = sqliteTable('endpoint_params', {
  id: text('id').primaryKey().notNull(),
  runId: text('run_id').notNull().references(() => runs.id, { onDelete: 'cascade' }),
  endpointId: text('endpoint_id').notNull().references(() => endpoints.id, { onDelete: 'cascade' }),
  name: text('name').notNull(),
  location: text('location').$type<ParamLocation>().notNull(),
  inferredType: text('inferred_type'),
  isCsrf: integer('is_csrf', { mode: 'boolean' }).default(false).notNull(),
  isObjectId: integer('is_object_id', { mode: 'boolean' }).default(false).notNull(),
  source: text('source').notNull(),
  createdAt: integer('created_at').notNull(),
}, table => [
  uniqueIndex('endpoint_params_unique').on(table.endpointId, table.name, table.location),
  index('endpoint_params_run').on(table.runId, table.endpointId),
])

export const apiDependencies = sqliteTable('api_dependencies', {
  id: text('id').primaryKey().notNull(),
  runId: text('run_id').notNull().references(() => runs.id, { onDelete: 'cascade' }),
  producerEndpointId: text('producer_endpoint_id').notNull().references(() => endpoints.id, { onDelete: 'cascade' }),
  consumerEndpointId: text('consumer_endpoint_id').notNull().references(() => endpoints.id, { onDelete: 'cascade' }),
  resourceKey: text('resource_key').notNull(),
  sampleResourceIdHash: text('sample_resource_id_hash'),
  personaHandle: text('persona_handle'),
  observedTransitions: text('observed_transitions', { mode: 'json' }).$type<string[]>().default([]).notNull(),
  testedBola: integer('tested_bola', { mode: 'boolean' }).default(false).notNull(),
  createdAt: integer('created_at').notNull(),
}, table => [
  uniqueIndex('api_dependencies_edge').on(table.runId, table.producerEndpointId, table.consumerEndpointId, table.resourceKey),
  index('api_dependencies_run').on(table.runId, table.testedBola),
])

export const secondOrderCanaries = sqliteTable('second_order_canaries', {
  id: text('id').primaryKey().notNull(),
  runId: text('run_id').notNull().references(() => runs.id, { onDelete: 'cascade' }),
  assignmentId: text('assignment_id').notNull(),
  marker: text('marker').notNull().unique(),
  injectedOrigin: text('injected_origin').notNull(),
  injectedEndpoint: text('injected_endpoint').notNull(),
  injectedParam: text('injected_param').notNull(),
  injectedPersona: text('injected_persona'),
  surfacedOrigin: text('surfaced_origin'),
  surfacedEndpoint: text('surfaced_endpoint'),
  surfacedPersona: text('surfaced_persona'),
  surfacedExchangeId: text('surfaced_exchange_id'),
  status: text('status').$type<SecondOrderCanaryStatus>().default('planted').notNull(),
  createdAt: integer('created_at').notNull(),
  surfacedAt: integer('surfaced_at'),
}, table => [
  index('second_order_canaries_run').on(table.runId, table.status),
])

/**
 * v6 M2.1: redacted non-secret sample identifiers harvested per collection. The unique key
 * includes `collection_path` so `/invoices`, `/orders` and `/tickets` keep distinct ids instead
 * of clobbering each other on the same `id` field name.
 */
export const resourceSamples = sqliteTable('resource_samples', {
  id: text('id').primaryKey().notNull(),
  runId: text('run_id').notNull().references(() => runs.id, { onDelete: 'cascade' }),
  ownerPersona: text('owner_persona').notNull(),
  resourceKey: text('resource_key').notNull(),
  collectionPath: text('collection_path').default('').notNull(),
  resourceId: text('resource_id').notNull(),
  origin: text('origin').notNull(),
  endpoint: text('endpoint').notNull(),
  method: text('method').notNull(),
  mediaType: text('media_type'),
  authenticated: integer('authenticated', { mode: 'boolean' }).default(false).notNull(),
  createdAt: integer('created_at').notNull(),
  updatedAt: integer('updated_at').notNull(),
}, table => [
  uniqueIndex('resource_samples_key').on(
    table.runId, table.ownerPersona, table.origin, table.collectionPath, table.resourceKey,
  ),
  index('resource_samples_run').on(table.runId, table.resourceKey),
])

/**
 * C3-P1 Kernel-Input Snapshots: diagnostic-only, secret-free capsules of what a pure kernel oracle saw
 * (`verify/replay/kernel-input-snapshot.ts`); read offline by `scripts/kovo-why.ts`, never by verdict paths.
 */
export const kernelInputSnapshots = sqliteTable('kernel_input_snapshots', {
  id: text('id').primaryKey().notNull(),
  runId: text('run_id').notNull().references(() => runs.id, { onDelete: 'cascade' }),
  attemptIndex: integer('attempt_index').notNull(),
  oracle: text('oracle').notNull(),
  opId: text('op_id'),
  outcome: text('outcome').notNull(),
  reasonCode: text('reason_code'),
  snapshotJson: text('snapshot_json').notNull(),
  createdAt: text('created_at').notNull(),
}, table => [
  uniqueIndex('kernel_input_snapshots_run_attempt').on(table.runId, table.attemptIndex),
])

/**
 * c111 W0-B KIS v3: content-addressed exchange bodies a run's `kis-cas/v3` capsules cite by SHA-256 (each body stored
 * once per run); every hydrated body is re-digested by `readKernelInputSnapshot` (fail closed on mismatch).
 */
export const kisExchanges = sqliteTable('kis_exchanges', {
  runId: text('run_id').notNull().references(() => runs.id, { onDelete: 'cascade' }),
  sha256: text('sha256').notNull(),
  body: text('body').notNull(),
  createdAt: text('created_at').notNull(),
}, table => [primaryKey({ columns: [table.runId, table.sha256] })])

/**
 * C19 unverified verification leads (`storage/repos/verification-leads.ts`): kernel-rejected or not-yet-proven
 * candidates kept OUT of `findings` (no severity / replay spec / verification tier). One row per
 * `(run_id, origin, operation_key, vuln_class, oracle)`; superseded when a confirmed finding lands on the same operation.
 */
export const verificationLeads = sqliteTable('verification_leads', {
  id: text('id').primaryKey().notNull(),
  runId: text('run_id').notNull().references(() => runs.id, { onDelete: 'cascade' }),
  origin: text('origin').notNull(),
  method: text('method').notNull(),
  pathTemplate: text('path_template').notNull(),
  operationKey: text('operation_key').notNull(),
  vulnClass: text('vuln_class').notNull(),
  oracle: text('oracle').notNull(),
  rejectCode: text('reject_code'),
  admitClass: text('admit_class'),
  missingFact: text('missing_fact'),
  witnessKind: text('witness_kind'),
  kisSnapshotId: text('kis_snapshot_id'),
  exchangeIdsJson: text('exchange_ids_json').default('[]').notNull(),
  evidenceJson: text('evidence_json').default('{}').notNull(),
  attemptCount: integer('attempt_count').default(1).notNull(),
  supersededByFindingId: text('superseded_by_finding_id'),
  operatorDisposition: text('operator_disposition').default('open').notNull(),
  operatorNote: text('operator_note'),
  createdAt: integer('created_at').notNull(),
  updatedAt: integer('updated_at').notNull(),
}, table => [
  uniqueIndex('verification_leads_identity').on(
    table.runId, table.origin, table.operationKey, table.vulnClass, table.oracle,
  ),
  index('verification_leads_run_operation').on(table.runId, table.origin, table.operationKey),
])

/**
 * c111 Tier 2 **Judged** assessments (`storage/repos/policy-corroborated-assessments.ts`): advisory corroboration of
 * one open Tier 3 lead by the single blind Defense-Attorney over host-attested source spans. Never a finding, never a
 * confirmed count, and `ci_exit_policy` is pinned to `0` (a CHECK constraint, mirroring the compile-time literal).
 */
export const policyCorroboratedAssessments = sqliteTable('policy_corroborated_assessments', {
  id: text('id').primaryKey().notNull(),
  runId: text('run_id').notNull().references(() => runs.id, { onDelete: 'cascade' }),
  leadId: text('lead_id').notNull(),
  origin: text('origin').notNull(),
  method: text('method').notNull(),
  pathTemplate: text('path_template').notNull(),
  operationKey: text('operation_key').notNull(),
  label: text('label').notNull(),
  steelmanDefense: text('steelman_defense').notNull(),
  citedSpansJson: text('cited_spans_json').notNull(),
  packetSha256: text('packet_sha256').notNull(),
  ciExitPolicy: integer('ci_exit_policy').default(0).notNull(),
  createdAt: integer('created_at').notNull(),
}, table => [
  uniqueIndex('policy_corroborated_assessments_lead').on(table.runId, table.leadId),
])

/** Tier 3 Source-Evidenced findings (`schema-source-evidence.ts`), cascading from `runs`. */
export const sourceEvidencedFindings = defineSourceEvidencedFindingsTable(() => runs.id)
