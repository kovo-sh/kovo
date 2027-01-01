/**
 * Control-plane schema: what the operator configured (workspaces, providers, projects, personas) and how a run is
 * driven (lifecycle, steps, assignments, approvals, board, frontier, audit log). What a run recorded or concluded
 * (exchanges, facts, evidence, findings, reports) lives in `schema.ts`.
 *
 * This module never imports `schema.ts`: run-data tables reference these tables, not the other way round. `schema.ts`
 * re-exports every table here, so `verifyStoreSchema` and the Drizzle schema see one complete store.
 */
import {
  index,
  integer,
  primaryKey,
  real,
  sqliteTable,
  text,
  uniqueIndex,
} from 'drizzle-orm/sqlite-core'
import {
  NOT_RECORDED,
  type ProofAttempts,
  type UnfinishedChecks,
} from '../../shared/unfinished-checks.ts'
import type { AccessPolicySnapshot } from '../../access-policy.ts'
import type {
  ApprovalLeaseScope,
  ApprovalPolicy,
  ApprovedEndpointPattern,
  BenchmarkFunnel,
  BoardAuthorRole,
  BoardMemberRole,
  BoardMemberState,
  BoardMessageKind,
  Candidate,
  CapabilityTier,
  CheckCoverage,
  DnsSource,
  FailureTaxonomyBucket,
  HostRegion,
  LabConfig,
  StoredLabGateway,
  LabSignInProvider,
  LabVendorRoutes,
  OwaspCategory,
  PersonaAuthKind,
  PersonaEntitlement,
  PersonaLoginConfig,
  PersonaPrivilege,
  PersonaSignInCheck,
  PersonaSavedRequest,
  Phase,
  PreparedObservation,
  PromptRetention,
  ProviderProtocol,
  ReviewPlan,
  RoleAffinity,
  RunStatus,
  SpecialistProfile,
  ThinkingLevel,
  WorkerPhase,
  WorkerStatus,
} from '../../domain.ts'
import type { EnvironmentMode } from '../core/scope/policy.ts'
import type { ChainStepStatus } from '../../step-status.ts'

export const workspaces = sqliteTable('workspaces', {
  id: text('id').primaryKey().notNull(),
  name: text('name').notNull(),
  actorId: text('actor_id').notNull(),
  createdAt: integer('created_at').notNull(),
})

/**
 * Key health of a provider credential, kept beside the provider (not per model): `rejected` is an HTTP 401/403 auth
 * refusal, `no_credit` an HTTP 402 quota refusal. Every model on the provider shares the one key.
 */
export type ProviderKeyHealthState = 'ok' | 'rejected' | 'no_credit'

/**
 * One LLM provider account: endpoint + wire protocol + the one API key (`credentials/<credential_id>`, mode 0600, with
 * its `(endpoint, protocol)` pin). Model profiles reference it by `provider_id`, so a key is entered and rotated once.
 */
export const modelProviders = sqliteTable(
  'model_providers',
  {
    id: text('id').primaryKey().notNull(),
    workspaceId: text('workspace_id')
      .notNull()
      .references(() => workspaces.id),
    name: text('name').notNull(),
    endpoint: text('endpoint').notNull(),
    protocol: text('protocol').$type<ProviderProtocol>().notNull(),
    credentialId: text('credential_id').notNull(),
    keyHealth: text('key_health').$type<ProviderKeyHealthState>().default('ok').notNull(),
    keyError: text('key_error'),
    keyHealthAt: integer('key_health_at'),
    updatedAt: integer('updated_at').notNull(),
  },
  table => [
    index('model_providers_workspace_endpoint').on(
      table.workspaceId,
      table.endpoint,
      table.protocol,
    ),
  ],
)

export const modelProfiles = sqliteTable(
  'model_profiles',
  {
    id: text('id').primaryKey().notNull(),
    workspaceId: text('workspace_id')
      .notNull()
      .references(() => workspaces.id),
    providerId: text('provider_id')
      .notNull()
      .references(() => modelProviders.id),
    name: text('name').notNull(),
    model: text('model').notNull(),
    priority: integer('priority').default(100).notNull(),
    enabled: integer('enabled', { mode: 'boolean' }).default(true).notNull(),
    contextWindow: integer('context_window').default(1_048_576).notNull(),
    maxTokens: integer('max_tokens').default(16_384).notNull(),
    thinkingLevel: text('thinking_level').$type<ThinkingLevel>().default('high').notNull(),
    roleAffinity: text('role_affinity').$type<RoleAffinity>().default('any').notNull(),
    inputCostPerMtok: real('input_cost_per_mtok').default(0.15).notNull(),
    cachedInputCostPerMtok: real('cached_input_cost_per_mtok').default(0.003).notNull(),
    outputCostPerMtok: real('output_cost_per_mtok').default(0.6).notNull(),
    /** JSON `ProviderRouting`, `null` = none (codec: `runtime/llm/provider-routing.ts`). */
    providerRouting: text('provider_routing'),
    retention: text('retention').$type<PromptRetention>().default('none').notNull(),
    region: text('region').$type<HostRegion>().default('any').notNull(),
    healthState: text('health_state')
      .$type<'closed' | 'open' | 'half_open'>()
      .default('closed')
      .notNull(),
    cooldownUntil: integer('cooldown_until'),
    lastError: text('last_error'),
    updatedAt: integer('updated_at').notNull(),
  },
  table => [
    index('model_profiles_workspace').on(table.workspaceId, table.priority),
    index('model_profiles_provider').on(table.providerId),
  ],
)

export const projects = sqliteTable(
  'projects',
  {
    id: text('id').primaryKey().notNull(),
    workspaceId: text('workspace_id')
      .notNull()
      .references(() => workspaces.id),
    tenantId: text('tenant_id').default('default').notNull(),
    name: text('name').notNull(),
    environment: text('environment').$type<'public' | 'local-lab'>().default('public').notNull(),
    seeds: text('seeds', { mode: 'json' }).$type<string[]>().notNull(),
    defaultScope: text('default_scope', { mode: 'json' }).$type<string[]>().notNull(),
    labConfig: text('lab_config', { mode: 'json' }).$type<LabConfig | null>(),
    sandboxWriteAllowlist: text('sandbox_write_allowlist', { mode: 'json' })
      .$type<ApprovedEndpointPattern[]>()
      .default([])
      .notNull(),
    /** Lab sign-in identity providers `kovo lab boot` registered (`domain/lab-sign-in.ts`). */
    labSignInProviders: text('lab_sign_in_providers', { mode: 'json' })
      .$type<LabSignInProvider[]>()
      .default([])
      .notNull(),
    /** Faked vendor routes `kovo lab boot` registered (`domain/lab-vendor-routes.ts`); `{kind:'none'}` until then. */
    labVendorRoutes: text('lab_vendor_routes', { mode: 'json' })
      .$type<LabVendorRoutes>()
      .default({ kind: 'none' })
      .notNull(),
    /** The outside hosts the lab file lists (`externalServices`), as the last `kovo lab boot` registered them. */
    labListedHosts: text('lab_listed_hosts', { mode: 'json' })
      .$type<string[]>()
      .default([])
      .notNull(),
    /** Where the lab keeps its data (`isLabDataStore`), as the last `kovo lab boot` registered it. */
    labDataStores: text('lab_data_stores', { mode: 'json' })
      .$type<string[]>()
      .default([])
      .notNull(),
    /** The lab's API gateway `kovo lab boot` registered (`domain/lab-gateway.ts`); `{kind:'none'}` until then. */
    labGateway: text('lab_gateway', { mode: 'json' })
      .$type<StoredLabGateway>()
      .default({ kind: 'none' })
      .notNull(),
    createdAt: integer('created_at').notNull(),
  },
  table => [index('projects_tenant').on(table.tenantId)],
)

export const projectAssets = sqliteTable(
  'project_assets',
  {
    id: text('id').primaryKey().notNull(),
    projectId: text('project_id')
      .notNull()
      .references(() => projects.id, { onDelete: 'cascade' }),
    origin: text('origin').notNull(),
    source: text('source').notNull(),
    thirdParty: integer('third_party', { mode: 'boolean' }).notNull(),
    includeSubdomains: integer('include_subdomains', { mode: 'boolean' }).default(false).notNull(),
    prepared: text('prepared', { mode: 'json' }).$type<PreparedObservation>(),
    dnsSource: text('dns_source', { mode: 'json' }).$type<DnsSource>(),
    accessPolicy: text('access_policy', { mode: 'json' }).$type<AccessPolicySnapshot>(),
  },
  table => [uniqueIndex('project_assets_origin').on(table.projectId, table.origin)],
)

export const projectSpecs = sqliteTable(
  'project_specs',
  {
    id: text('id').primaryKey().notNull(),
    projectId: text('project_id')
      .notNull()
      .references(() => projects.id, { onDelete: 'cascade' }),
    name: text('name').notNull(),
    kind: text('kind').$type<'openapi' | 'graphql' | 'routes' | 'notes'>().notNull(),
    origin: text('origin'),
    content: text('content').notNull(),
    createdAt: integer('created_at').notNull(),
  },
  table => [index('project_specs_project').on(table.projectId)],
)

export const personas = sqliteTable(
  'personas',
  {
    id: text('id').primaryKey().notNull(),
    projectId: text('project_id')
      .notNull()
      .references(() => projects.id, { onDelete: 'cascade' }),
    workspaceId: text('workspace_id')
      .notNull()
      .references(() => workspaces.id),
    handle: text('handle').notNull(),
    roleLabel: text('role_label').notNull(),
    tenantRef: text('tenant_ref'),
    parentTenantRef: text('parent_tenant_ref'),
    platformScope: integer('platform_scope', { mode: 'boolean' }).notNull().default(false),
    privilege: text('privilege').$type<PersonaPrivilege | null>(),
    entitlement: text('entitlement', { mode: 'json' }).$type<PersonaEntitlement | null>(),
    verifyPath: text('verify_path'),
    verifyRequest: text('verify_request', { mode: 'json' }).$type<PersonaSavedRequest | null>(),
    signInCheck: text('sign_in_check', { mode: 'json' }).$type<PersonaSignInCheck | null>(),
    originAllowlist: text('origin_allowlist', { mode: 'json' }).$type<string[]>().notNull(),
    authKind: text('auth_kind').$type<PersonaAuthKind>().notNull(),
    headerName: text('header_name'),
    loginConfig: text('login_config', { mode: 'json' }).$type<PersonaLoginConfig | null>(),
    credentialId: text('credential_id').notNull(),
    canaryMarkers: text('canary_markers', { mode: 'json' }).$type<string[]>().notNull(),
    createdAt: integer('created_at').notNull(),
  },
  table => [uniqueIndex('personas_project_handle').on(table.projectId, table.handle)],
)

export const runs = sqliteTable(
  'runs',
  {
    id: text('id').primaryKey().notNull(),
    projectId: text('project_id')
      .notNull()
      .references(() => projects.id, { onDelete: 'cascade' }),
    workspaceId: text('workspace_id')
      .notNull()
      .references(() => workspaces.id),
    tenantId: text('tenant_id').default('default').notNull(),
    originalGoal: text('original_goal').notNull(),
    goal: text('goal').notNull(),
    goalRevision: integer('goal_revision').notNull(),
    scopeRevision: integer('scope_revision').notNull(),
    // Run-ownership epoch: bumped by the `runs_session_epoch_revoke` trigger (`run-session-ownership.ts`).
    sessionEpoch: integer('session_epoch').default(0).notNull(),
    coordinatorId: text('coordinator_id').notNull(),
    phase: text('phase').$type<Phase>().notNull(),
    status: text('status').$type<RunStatus>().notNull(),
    sourceMode: text('source_mode').$type<'prepared' | 'public'>().default('public').notNull(),
    capabilityTier: integer('capability_tier').$type<CapabilityTier>().default(1).notNull(),
    approvalPolicy: text('approval_policy')
      .$type<ApprovalPolicy>()
      .default('auto_review')
      .notNull(),
    approvedEndpointPatterns: text('approved_endpoint_patterns', { mode: 'json' })
      .$type<ApprovedEndpointPattern[]>()
      .default([])
      .notNull(),
    approvedPersonaIds: text('approved_persona_ids', { mode: 'json' }).$type<string[]>().notNull(),
    roundNo: integer('round_no').default(0).notNull(),
    budgetUsd: real('budget_usd').default(25).notNull(),
    budgetRequests: integer('budget_requests').default(0).notNull(),
    spentUsd: real('spent_usd').default(0).notNull(),
    /** Set aside for model calls under way and for ended calls whose charge is not known (`engine/llm-spend-ledger.ts`). */
    reservedUsd: real('reserved_usd').default(0).notNull(),
    /** The share of `spentUsd` that judging the findings cost; the rest is the main part of the scan. */
    judgingUsd: real('judging_usd').default(0).notNull(),
    spentTokens: integer('spent_tokens').default(0).notNull(),
    spentRequests: integer('spent_requests').default(0).notNull(),
    turnsUsed: integer('turns_used').default(0).notNull(),
    /** Every proof attempt of the run that ended, all sessions together (`recordProofAttempt`). */
    proofAttempts: text('proof_attempts', { mode: 'json' })
      .$type<ProofAttempts>()
      .default(NOT_RECORDED)
      .notNull(),
    /** What a complete run lost. Part of its state (`run-machine.ts`). */
    unfinishedChecks: text('unfinished_checks', { mode: 'json' })
      .$type<UnfinishedChecks>()
      .default(NOT_RECORDED)
      .notNull(),
    maxRpsPerOrigin: integer('max_rps_per_origin').default(5).notNull(),
    workerConcurrency: integer('worker_concurrency').default(6).notNull(),
    workerMaxTurns: integer('worker_max_turns').default(150).notNull(),
    dynamicStepBudget: integer('dynamic_step_budget'),
    multiTrialEnabled: integer('multi_trial_enabled', { mode: 'boolean' }).default(true).notNull(),
    allowWebSearch: integer('allow_web_search', { mode: 'boolean' }).default(true).notNull(),
    phase0CompletedAt: integer('phase0_completed_at'),
    reviewPlan: text('review_plan', { mode: 'json' }).$type<ReviewPlan>(),
    candidates: text('candidates', { mode: 'json' }).$type<Candidate[]>().notNull(),
    approved: text('approved', { mode: 'json' }).$type<string[]>().notNull(),
    // v6 Layer-1: the legacy approved-candidate allowlist remains `targetOrigins` for compatibility;
    // these additive role lists carry the two benign-infrastructure tiers.
    authOrigins: text('auth_origins', { mode: 'json' }).$type<string[]>().default([]).notNull(),
    assetOrigins: text('asset_origins', { mode: 'json' }).$type<string[]>().default([]).notNull(),
    environmentMode: text('environment_mode')
      .$type<EnvironmentMode>()
      .default('prod_readonly')
      .notNull(),
    routeDenylist: text('route_denylist', { mode: 'json' }).$type<string[]>().default([]).notNull(),
    createdAt: integer('created_at').notNull(),
  },
  table => [index('runs_project').on(table.projectId), index('runs_tenant').on(table.tenantId)],
)

// Append-only record of every persona a run EVER approved; trigger-maintained (`store-run-persona-keyring.ts`).
export const runPersonaKeyring = sqliteTable(
  'run_persona_keyring',
  {
    runId: text('run_id').notNull(),
    personaId: text('persona_id').notNull(),
    recordedAt: integer('recorded_at').notNull(),
  },
  table => [
    primaryKey({ columns: [table.runId, table.personaId] }),
    index('run_persona_keyring_persona').on(table.personaId),
  ],
)

export const chainSteps = sqliteTable(
  'chain_steps',
  {
    id: text('id').primaryKey().notNull(),
    runId: text('run_id')
      .notNull()
      .references(() => runs.id, { onDelete: 'cascade' }),
    goalRevision: integer('goal_revision').notNull(),
    scopeRevision: integer('scope_revision').notNull(),
    seq: integer('seq').notNull(),
    title: text('title').notNull(),
    hypothesis: text('hypothesis').notNull(),
    category: text('category')
      .$type<OwaspCategory | string>()
      .default('misconfig-exposure')
      .notNull(),
    priority: integer('priority').default(50).notNull(),
    targetAssetIds: text('target_asset_ids', { mode: 'json' }).$type<string[]>().notNull(),
    skills: text('skills', { mode: 'json' }).$type<string[]>().notNull(),
    dependsOnFactIds: text('depends_on_fact_ids', { mode: 'json' }).$type<string[]>().notNull(),
    dependsOnStepIds: text('depends_on_step_ids', { mode: 'json' }).$type<string[]>().notNull(),
    status: text('status').$type<ChainStepStatus>().notNull(),
    specialistProfile: text('specialist_profile').$type<SpecialistProfile | null>(),
    trialGroupId: text('trial_group_id'),
    trialIndex: integer('trial_index').default(0).notNull(),
    sourceOrigins: text('source_origins', { mode: 'json' }).$type<string[]>().notNull(),
    createdAt: integer('created_at').notNull(),
    updatedAt: integer('updated_at').notNull(),
  },
  table => [index('chain_steps_run').on(table.runId, table.status)],
)

export const assignments = sqliteTable(
  'assignments',
  {
    id: text('id').primaryKey().notNull(),
    runId: text('run_id')
      .notNull()
      .references(() => runs.id, { onDelete: 'cascade' }),
    assetId: text('asset_id'),
    stepId: text('step_id'),
    inputAssignmentId: text('input_assignment_id'),
    phase: text('phase').$type<WorkerPhase>().notNull(),
    status: text('status').$type<WorkerStatus>().notNull(),
    scopeRevision: integer('scope_revision').notNull(),
    goalRevision: integer('goal_revision').notNull(),
    sessionId: text('session_id').notNull(),
    lease: text('lease'),
    leaseExpiresAt: integer('lease_expires_at'),
    /** v6: set while the assignment is parked in awaiting_approval with its slot released. */
    approvalParkedAt: integer('approval_parked_at'),
    attempt: integer('attempt').default(0).notNull(),
    maxTurns: integer('max_turns').default(150).notNull(),
    turnsUsed: integer('turns_used').default(0).notNull(),
    requestsUsed: integer('requests_used').default(0).notNull(),
    parentFactIds: text('parent_fact_ids', { mode: 'json' }).$type<string[]>().notNull(),
    sourceOrigins: text('source_origins', { mode: 'json' }).$type<string[]>().notNull(),
    title: text('title').notNull(),
    objective: text('objective').notNull(),
    outcome: text('outcome'),
    checks: text('checks', { mode: 'json' }).$type<CheckCoverage[]>(),
    createdAt: integer('created_at').notNull(),
  },
  table => [index('assignments_run').on(table.runId)],
)

export const approvalRequests = sqliteTable(
  'approval_requests',
  {
    id: text('id').primaryKey().notNull(),
    runId: text('run_id')
      .notNull()
      .references(() => runs.id, { onDelete: 'cascade' }),
    assignmentId: text('assignment_id')
      .notNull()
      .references(() => assignments.id, { onDelete: 'cascade' }),
    scopeRevision: integer('scope_revision').notNull(),
    origin: text('origin').notNull(),
    method: text('method').notNull(),
    pathAndQuery: text('path_and_query').notNull(),
    personaHandle: text('persona_handle'),
    rationale: text('rationale').notNull(),
    requestPreview: text('request_preview').notNull(),
    status: text('status')
      .$type<'pending' | 'approved' | 'denied' | 'expired' | 'canceled'>()
      .notNull(),
    decidedBy: text('decided_by'),
    decidedAt: integer('decided_at'),
    policyNote: text('policy_note'),
    riskLevel: text('risk_level').$type<'low' | 'medium' | 'high'>(),
    expiresAt: integer('expires_at').notNull(),
    createdAt: integer('created_at').notNull(),
  },
  table => [index('approval_requests_run').on(table.runId, table.status)],
)

/**
 * v6 durable, route-scoped approval leases. An operator approval authorizes the whole normalized
 * route (`POST /api/items/*`) across probe iterations and independent replays, instead of a
 * single-use 60 s exact-body-hash fingerprint. Leases are scoped to the run's current revision and
 * are revoked when that origin leaves scope.
 */
export const approvalLeases = sqliteTable(
  'approval_leases',
  {
    id: text('id').primaryKey().notNull(),
    runId: text('run_id')
      .notNull()
      .references(() => runs.id, { onDelete: 'cascade' }),
    scopeRevision: integer('scope_revision').notNull(),
    origin: text('origin').notNull(),
    method: text('method').notNull(),
    routePattern: text('route_pattern').notNull(),
    leaseScope: text('lease_scope').$type<ApprovalLeaseScope>().default('route').notNull(),
    personaHandle: text('persona_handle'),
    crossPersona: integer('cross_persona', { mode: 'boolean' }).default(false).notNull(),
    status: text('status').$type<'active' | 'revoked' | 'expired'>().notNull(),
    sourceApprovalId: text('source_approval_id'),
    createdBy: text('created_by').notNull(),
    createdAt: integer('created_at').notNull(),
    updatedAt: integer('updated_at').notNull(),
    expiresAt: integer('expires_at'),
    uses: integer('uses').default(0).notNull(),
    maxUses: integer('max_uses'),
    lastUsedAt: integer('last_used_at'),
  },
  table => [
    index('approval_leases_run').on(table.runId, table.status),
    uniqueIndex('approval_leases_route').on(
      table.runId,
      table.origin,
      table.method,
      table.routePattern,
      table.scopeRevision,
    ),
  ],
)

export const messages = sqliteTable(
  'messages',
  {
    id: text('id').primaryKey().notNull(),
    runId: text('run_id')
      .notNull()
      .references(() => runs.id, { onDelete: 'cascade' }),
    threadId: text('thread_id').notNull(),
    role: text('role').$type<'operator' | 'coordinator' | 'worker' | 'kovo'>().notNull(),
    content: text('content').notNull(),
    replyTo: text('reply_to'),
    evidenceIds: text('evidence_ids', { mode: 'json' }).$type<string[]>(),
    createdAt: integer('created_at').notNull(),
  },
  table => [
    index('thread_messages').on(table.runId, table.threadId),
    uniqueIndex('run_replies').on(table.runId, table.replyTo),
  ],
)

export const events = sqliteTable(
  'events',
  {
    id: integer('id').primaryKey({ autoIncrement: true }),
    workspaceId: text('workspace_id')
      .notNull()
      .references(() => workspaces.id),
    runId: text('run_id').references(() => runs.id, { onDelete: 'cascade' }),
    kind: text('kind').notNull(),
    message: text('message').notNull(),
    detail: text('detail', { mode: 'json' }).$type<Record<string, unknown>>().notNull(),
    createdAt: integer('created_at').notNull(),
  },
  table => [
    index('events_run_kind_id').on(table.runId, table.kind, table.id),
    index('events_run').on(table.runId, table.id),
  ],
)

export const operations = sqliteTable(
  'operations',
  {
    id: text('id').primaryKey().notNull(),
    workspaceId: text('workspace_id')
      .notNull()
      .references(() => workspaces.id),
    fingerprint: text('fingerprint').notNull(),
    result: text('result').notNull(),
    createdAt: integer('created_at').default(0).notNull(),
  },
  table => [index('operations_created').on(table.createdAt)],
)

export const boardMembers = sqliteTable(
  'board_members',
  {
    id: text('id').primaryKey().notNull(),
    runId: text('run_id')
      .notNull()
      .references(() => runs.id, { onDelete: 'cascade' }),
    handle: text('handle').notNull(), // e.g. 'coordinator', 'bola', 'auth', 'bola-2'
    role: text('role').$type<BoardMemberRole>().notNull(),
    specialistProfile: text('specialist_profile').$type<SpecialistProfile | null>(),
    sessionId: text('session_id').notNull(),
    activeAssignmentId: text('active_assignment_id'),
    state: text('state').$type<BoardMemberState>().notNull(),
    roleAffinity: text('role_affinity').$type<RoleAffinity | null>(),
    lastReadSeq: integer('last_read_seq').default(0).notNull(),
    turnsUsed: integer('turns_used').default(0).notNull(),
    postsCount: integer('posts_count').default(0).notNull(),
    peerHopsUsed: integer('peer_hops_used').default(0).notNull(),
    scopeRevision: integer('scope_revision').notNull(),
    goalRevision: integer('goal_revision').notNull(),
    sourceOrigins: text('source_origins', { mode: 'json' }).$type<string[]>().notNull(),
    createdAt: integer('created_at').notNull(),
    updatedAt: integer('updated_at').notNull(),
  },
  table => [
    uniqueIndex('board_members_run_handle').on(table.runId, table.handle),
    index('board_members_run_state').on(table.runId, table.state),
  ],
)

export const boardMessages = sqliteTable(
  'board_messages',
  {
    id: text('id').primaryKey().notNull(),
    runId: text('run_id')
      .notNull()
      .references(() => runs.id, { onDelete: 'cascade' }),
    seq: integer('seq').notNull(), // strictly monotonic per run (1, 2, 3, ...)
    authorHandle: text('author_handle').notNull(),
    authorRole: text('author_role').$type<BoardAuthorRole>().notNull(),
    kind: text('kind').$type<BoardMessageKind>().notNull(),
    mentions: text('mentions', { mode: 'json' }).$type<string[]>().notNull(),
    body: text('body').notNull(), // redacted, capped <= 1200 chars
    refFactIds: text('ref_fact_ids', { mode: 'json' }).$type<string[]>().notNull(),
    refExchangeIds: text('ref_exchange_ids', { mode: 'json' }).$type<string[]>().notNull(),
    refFindingIds: text('ref_finding_ids', { mode: 'json' }).$type<string[]>().notNull(),
    refStepId: text('ref_step_id'),
    refApprovalId: text('ref_approval_id'),
    replyToSeq: integer('reply_to_seq'),
    scopeRevision: integer('scope_revision').notNull(),
    goalRevision: integer('goal_revision').notNull(),
    sourceOrigins: text('source_origins', { mode: 'json' }).$type<string[]>().notNull(),
    tainted: integer('tainted', { mode: 'boolean' }).default(false).notNull(),
    createdAt: integer('created_at').notNull(),
    // The structured source-lead columns (`source`, `area`, `origin`, `route`, `route_path`, `oracle`, `raw_body`) are lazy runtime columns
    // (`store-facade-migrations-core.ts#BOARD_MESSAGE_SOURCE_LEAD_COLUMNS`), deliberately not declared here: a Drizzle
    // select names every declared column, so declaring them would break reads of a read-only pre-upgrade store.
  },
  table => [
    uniqueIndex('board_messages_run_seq').on(table.runId, table.seq),
    index('board_messages_run_tainted').on(table.runId, table.tainted, table.seq),
  ],
)

/**
 * v6.2 persistence settings: durable record of the storage configuration the DB was opened with
 * (e.g. `fts_mode`, `fts_max_body_bytes`) so a diagnostic can tell how the FTS index was built
 * without re-reading process arguments.
 */
export const storeSettings = sqliteTable('store_settings', {
  key: text('key').primaryKey().notNull(),
  value: text('value').notNull(),
  updatedAt: integer('updated_at').notNull(),
})

/** v6 crash recovery: persisted LabRunner container IDs so a restart can reclaim orphans. */
export const labContainers = sqliteTable(
  'lab_containers',
  {
    id: text('id').primaryKey().notNull(),
    runId: text('run_id')
      .notNull()
      .references(() => runs.id, { onDelete: 'cascade' }),
    assignmentId: text('assignment_id'),
    containerName: text('container_name').notNull(),
    imageName: text('image_name'),
    status: text('status')
      .$type<'running' | 'orphaned' | 'reclaimed'>()
      .default('running')
      .notNull(),
    createdAt: integer('created_at').notNull(),
    updatedAt: integer('updated_at').notNull(),
  },
  table => [
    uniqueIndex('lab_containers_name').on(table.runId, table.containerName),
    index('lab_containers_run').on(table.runId, table.status),
  ],
)

export const benchmarkRuns = sqliteTable(
  'benchmark_runs',
  {
    id: text('id').primaryKey().notNull(),
    suite: text('suite').notNull(),
    gitSha: text('git_sha').notNull(),
    modelRoutingConfig: text('model_routing_config', { mode: 'json' })
      .$type<Record<string, unknown>>()
      .default({})
      .notNull(),
    targetsTotal: integer('targets_total').notNull(),
    confirmedCount: integer('confirmed_count').notNull(),
    falsePositiveCount: integer('false_positive_count').notNull(),
    funnelCounts: text('funnel_counts', { mode: 'json' }).$type<BenchmarkFunnel>().notNull(),
    failureTaxonomy: text('failure_taxonomy', { mode: 'json' })
      .$type<Record<FailureTaxonomyBucket, number>>()
      .notNull(),
    totalCostUsd: real('total_cost_usd').default(0).notNull(),
    durationMs: integer('duration_ms').default(0).notNull(),
    createdAt: integer('created_at').notNull(),
  },
  table => [index('benchmark_runs_suite').on(table.suite, table.createdAt)],
)

/**
 * v7 M4: append-only hash-chained tenant audit log.
 * CRITICAL SAFETY INVARIANT: Intentionally has NO foreign key and NO `ON DELETE CASCADE` to
 * `runs` or `projects` (enforced further by SQLite `BEFORE UPDATE`/`BEFORE DELETE` abort triggers)
 * so audit records survive run and project deletion intact.
 */
export const tenantAuditLog = sqliteTable(
  'tenant_audit_log',
  {
    seq: integer('seq').primaryKey({ autoIncrement: true }),
    id: text('id').notNull().unique(),
    tenantId: text('tenant_id').notNull(),
    runId: text('run_id'),
    actor: text('actor').notNull(),
    action: text('action').notNull(),
    resourceKind: text('resource_kind').notNull(),
    resourceId: text('resource_id'),
    outcome: text('outcome').notNull(),
    detail: text('detail', { mode: 'json' }).$type<Record<string, unknown>>().notNull(),
    prevHash: text('prev_hash').notNull(),
    entryHash: text('entry_hash').notNull(),
    createdAt: integer('created_at').notNull(),
  },
  table => [index('tenant_audit_log_tenant').on(table.tenantId, table.seq)],
)

/**
 * C7 Unified Frontier Queue (`storage/repos/frontier-store.ts`): durable, conserved priority frontier promoted from `LeadMarket`
 * (zero eviction: the in-heap hot window spills here). One row per frontier item, upserted / enriched in place on
 * `UNIQUE (run_id, item_key)`; pulls page by keyset on `(run_id, status, score DESC, tie_key, id)` (global) and per
 * stratification class on `(run_id, lane, status, class_sig, score DESC, tie_key, id)`.
 *
 * Deliberately NOT a Drizzle table export yet: `FrontierStore` creates it idempotently on its own handle, so it stays out
 * of the `verifyStoreSchema` table-parity check until `store.ts` registers it as additive startup DDL. `cascadeRuns` adds
 * the `runs` FK (Store-managed DBs) so `deleteRun` cascades; standalone frontier DBs carry no FK.
 */
export const FRONTIER_ITEMS_TABLE = 'frontier_items'
export function frontierItemsDdl(opts: { readonly cascadeRuns: boolean }): string {
  return `CREATE TABLE IF NOT EXISTS ${FRONTIER_ITEMS_TABLE} (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT NOT NULL${opts.cascadeRuns ? ' REFERENCES runs(id) ON DELETE CASCADE' : ''},
  item_key TEXT NOT NULL,
  lane TEXT NOT NULL,
  protocol TEXT NOT NULL,
  origin TEXT NOT NULL,
  class_sig TEXT NOT NULL,
  status TEXT NOT NULL,
  score REAL NOT NULL,
  tie_key TEXT NOT NULL DEFAULT '',
  features_json TEXT NOT NULL DEFAULT '{}',
  payload_json TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL,
  UNIQUE (run_id, item_key)
);
DROP INDEX IF EXISTS frontier_items_pull;
DROP INDEX IF EXISTS frontier_items_class_pull;`
}
