/**
 * Shared store-session type surface: Drizzle row aliases, read-model DTOs, retention/footprint
 * reports, tenant-audit rows, the queued exchange write, and the `DbSession` contract every
 * domain repository receives. Type-only leaf (no runtime imports).
 */
import type { EventEmitter } from 'node:events'
import type { DatabaseSync } from 'node:sqlite'
import type { drizzle } from 'drizzle-orm/node-sqlite'
import type { Finding, PublicPersona } from '../../domain.ts'
import type { DeclarativeReplaySpec } from '../../replay-spec.ts'
import type { FindingProvenance, FindingVerificationClass } from '../../report-summary.ts'
import type { RunEventDto } from '../../shared/run-events.ts'
import type { Result } from '../core/fx/result.ts'
import type { HiddenText, FixedOrHidden } from '../core/redact/hidden-text.ts'
import type { NamedSecret } from '../redact.ts'
import type { FilesToRemove } from './store-files-to-remove.ts'
import type { DbContext, DbWriteOptions } from './db-context.ts'
import type { ReplayProofReceiptRow } from './schema.ts'
import type * as tables from './schema.ts'

/** No such run is stored (any more). A run that is there and cannot be read throws the database's own error. */
export type RunMissing = { readonly kind: 'run_not_found' }

/**
 * Why a stored blob has no bytes. `blob_missing`: it was never stored, was removed, or its file is damaged.
 * `blob_unreadable`: the file system refuses to read it now, which does not say that it is gone.
 */
export type BlobLost =
  | { readonly kind: 'blob_missing' }
  | { readonly kind: 'blob_unreadable'; readonly code: string; readonly cause: Error }

/** Where a runtime_confirmed finding's persisted proof currently lives. */
export interface ConfirmationEvidence {
  /** True only when the persisted evidence satisfies the oracle for the claimed class. */
  backed: boolean
  /** True when a persisted spec verdict explicitly contradicts the confirmed claim. */
  contradicted: boolean
  kind: 'spec' | 'receipt' | 'baseline' | 'floor_artifact' | 'none'
  verdict: string | null
  replaySpecId: string | null
}

/** Authorized host/verifier backing kinds that may establish `verifiedInline` / `runtime_confirmed`. */
export type ConfirmationBackingKind =
  | 'inline_verifier'
  | 'floor_engine'
  | 'oob_receipt'
  | 'baseline'
  | 'verifier_receipt'
  | 'harness_assisted'

export interface FindingProvenanceOptions {
  /** Explicit attribution. `floor` is reserved for the deterministic floor's own confirmations. */
  provenance?: FindingProvenance
  /** Findings/primitives this chain was derived from; enables `chain_from_floor` attribution. */
  parentFindingIds?: readonly string[]
  /** Explicit verification class; confirmed + non-runtime is rejected by the store. */
  verificationClass?: FindingVerificationClass
  /** Explicit host/verifier backing kind (`harness_assisted` is always refused for confirmed writes). */
  backingKind?: ConfirmationBackingKind
  /** When true, require a verifier-issued receipt or authorized host backing kind (no bare diff). */
  requireReceiptOrBackingKind?: boolean
}

/**
 * Full-body FTS5 indexing modes (v6.2):
 * - `off`     — no FTS rows are written; `searchExchanges` uses the bounded LIKE fallback.
 * - `preview` — default. Index the stored redacted preview (<= 8 KiB/column) and cap the indexed
 *               body text at `ftsMaxBodyBytes`, preserving pre-v6 search behaviour.
 * - `full`    — index the whole redacted body up to `ftsMaxBodyBytes` (operator opt-in; refused
 *               above `maxFullFtsDbBytes` unless explicitly forced).
 */
export type FtsMode = 'off' | 'preview' | 'full'

export interface PruneExchangesOptions {
  runId: string
  /** Delete exchanges older than this many milliseconds (relative to `now`). */
  olderThanMs?: number
  /** Always keep the newest N exchanges of the run, regardless of age. */
  keepLatest?: number
  /** Rows deleted per IMMEDIATE transaction batch. Default 500 (max 5,000). */
  batchSize?: number
  now?: number
  /** Emit the structured `retention.pruned` note (default true; `prune()` aggregates instead). */
  emitEvent?: boolean
}

export interface PruneExchangesResult {
  runId: string
  /** Exchange rows deleted. */
  exchanges: number
  /** FTS5 rows deleted (0 when the index was never created). */
  ftsRows: number
  /** Content-addressed blob files deleted (unreferenced after the row delete). */
  blobs: number
  /** Bytes reclaimed from deleted blob files. */
  blobBytes: number
  /** Number of bounded delete batches committed. */
  batches: number
  /** Created-at cutoff actually applied (`now - olderThanMs`), or null when age was unbounded. */
  cutoff: number | null
  keepLatest: number
}

export interface PruneOptions {
  /** Age window in days applied per run. Default 14; `<= 0` disables pruning. */
  retentionDays?: number
  /** Always keep the newest N exchanges of every run. Default 0. */
  keepLatest?: number
  /** Restrict pruning to one run (default: every run). */
  runId?: string
  /** Skip runs that are actively executing (default true). */
  skipActiveRuns?: boolean
  batchSize?: number
  now?: number
}

export interface PruneResult {
  runs: number
  exchanges: number
  ftsRows: number
  blobs: number
  blobBytes: number
  batches: number
  retentionDays: number
  keepLatest: number
  perRun: Array<{
    runId: string
    exchanges: number
    ftsRows: number
    blobs: number
    blobBytes: number
  }>
}

export type WorkspaceRow = typeof tables.workspaces.$inferSelect
export type Run = typeof tables.runs.$inferSelect
export type Assignment = typeof tables.assignments.$inferSelect
export type Project = typeof tables.projects.$inferSelect
export type ProjectSpec = typeof tables.projectSpecs.$inferSelect
export type Evidence = typeof tables.evidence.$inferSelect
export type ThreatModel = typeof tables.threatModels.$inferSelect
export type ChainStep = typeof tables.chainSteps.$inferSelect
export type Fact = typeof tables.facts.$inferSelect
export type GraphEdge = typeof tables.graphEdges.$inferSelect
export type BrokerExchange = typeof tables.brokerExchanges.$inferSelect
export type ReplaySpecRow = typeof tables.replaySpecs.$inferSelect

/**
 * Persisted agent-script proof (v7 M5). The receipt is the confirmation primitive: `verifyReceipt()`
 * re-derives the claim from the cited host exchanges, so a re-validation never trusts this row.
 */
export interface AgentScriptProofRecord {
  replaySpecId: string
  findingId: string
  verdict: 'confirmed' | 'dismissed' | 'inconclusive' | 'needs_review'
  runtime: 'ts' | 'python'
  scriptSha256: string
  artifactId?: string | null
  /** `{ receipt, verification }` exactly as validated at confirmation time. */
  receipt?: ReplayProofReceiptRow | null
  createdAt: number
}

export type RetestRun = typeof tables.retestRuns.$inferSelect
export type CoverageEntry = typeof tables.coverageEntries.$inferSelect
export type CanaryRow = typeof tables.canaries.$inferSelect
export type PatchProposal = typeof tables.patchProposals.$inferSelect
export type ReportRow = typeof tables.reports.$inferSelect
export type MessageRow = typeof tables.messages.$inferSelect
export type BoardMemberRow = typeof tables.boardMembers.$inferSelect
export type BoardMessageRow = typeof tables.boardMessages.$inferSelect
export type EndpointRow = typeof tables.endpoints.$inferSelect
export type EndpointParamRow = typeof tables.endpointParams.$inferSelect
export type SecondOrderCanaryRow = typeof tables.secondOrderCanaries.$inferSelect
export type LabContainerRow = typeof tables.labContainers.$inferSelect
export type ResourceSampleTableRow = typeof tables.resourceSamples.$inferSelect
export type BenchmarkRunRow = typeof tables.benchmarkRuns.$inferSelect

export type FactKind =
  | Fact['kind']
  | 'tech_fingerprint'
  | 'cve_hypothesis'
  | 'code_audit_suspect'
  | 'persona_resource'

export type JsonValue =
  | string
  | number
  | boolean
  | null
  | JsonValue[]
  | { [key: string]: JsonValue }
export type SerializableFact = Omit<Fact, 'data'> & { data: Record<string, JsonValue> }
export type SerializableReplaySpecRow = Omit<ReplaySpecRow, 'spec'> & {
  spec: {
    version: 1
    kind: DeclarativeReplaySpec['kind']
    origin: string
    title: string
    category: string
    cwe: string
    severity: Finding['severity']
    severityRationale: string
    impact: string
    remediation: string
    recheckInstructions: string
    assertionsJq: string
    [key: string]: JsonValue
  }
}

export interface ExchangeSummary {
  id: string
  assignmentId: string
  scopeRevision: number
  origin: string
  finalOrigin: string
  redirectOrigins: string[]
  method: string
  pathAndQuery: string
  personaHandle: string | null
  status: number
  mediaType: string
  bodyPreview: string
  bodyArtifactId: string | null
  bodySha256: string
  durationMs: number
  createdAt: number
}

export interface ProjectSpecSummary {
  id: string
  projectId: string
  name: string
  kind: ProjectSpec['kind']
  origin: string | null
  bytes: number
  preview: string
  createdAt: number
}

export interface WorkspaceProjectLatestRun {
  id: string
  goal: string
  status: string
  phase: string
  startedAt: number
  confirmedCount: number
  findingCount: number
}

export interface WorkspaceProjectSummary extends Project {
  runCount: number
  hostCount: number
  latestRun: WorkspaceProjectLatestRun | null
}

export interface WorkspaceRecentRunSummary {
  id: string
  projectId: string
  projectName: string
  goal: string
  status: string
  phase: string
  startedAt: number
  confirmedCount: number
  findings: number
}

/** A run that has not ended, or that has ended and still has work under way (a retest, a proof). */
export interface OpenRun {
  id: string
  projectId: string
  projectName: string
  status: string
  /** Whether it can still send a request as it is: it runs, or a worker or task of it does or is about to. */
  sendsRequests: boolean
}

export interface WorkspaceSummary {
  workspace: { id: string; name: string }
  projects: WorkspaceProjectSummary[]
  recentRuns: WorkspaceRecentRunSummary[]
}

export interface RunShellIndexEntry {
  id: string
  goal: string
  status: string
  phase: string
  createdAt: number
  projectId: string
  projectName: string
  findings: number
}

export interface RunShellSummary {
  runs: RunShellIndexEntry[]
  counts: {
    exchanges: number
    events: number
  }
}

/** v6 pagination contract: `limit` is explicit (never silently capped); offset is stable. */
export interface PaginationOptions {
  limit?: number
  offset?: number
}

export interface RunDetailOptions extends PaginationOptions {
  /** Per-collection overrides; omitted collections inherit `limit`/`offset`. */
  facts?: PaginationOptions
  endpoints?: PaginationOptions
  endpointParams?: PaginationOptions
  exchanges?: PaginationOptions
  evidence?: PaginationOptions
  messages?: PaginationOptions
  boardMessages?: PaginationOptions
  /** Include exact SQL COUNT(*) totals for paginated collections (default: true when paging). */
  includeTotals?: boolean
}

/** Summary returned by `Store.recover()`; persisted so startup recovery is idempotent. */
export interface RecoveryReport {
  pausedRuns: number
  requeuedAssignments: number
  canceledAssignments: number
  resetBoardMembers: number
  reclaimedContainers: Array<{ runId: string; containerName: string }>
  changed: boolean
}

export interface RunEventPayload {
  id: number
  kind: string
  message: string
  detail: Record<string, unknown>
  createdAt: number
}

export type TenantAuditOutcome = 'allowed' | 'denied' | 'tripped' | 'purged' | 'exported'

export interface AppendTenantAuditLogInput {
  tenantId: string
  runId?: string | null
  actor: string
  action: string
  resourceKind: string
  resourceId?: string | null
  outcome: TenantAuditOutcome
  detail?: Record<string, unknown>
  now?: number
}

export interface TenantAuditLogEntry {
  seq: number
  id: string
  tenantId: string
  runId: string | null
  actor: string
  action: string
  resourceKind: string
  resourceId: string | null
  outcome: TenantAuditOutcome
  detail: Record<string, unknown>
  prevHash: string
  entryHash: string
  createdAt: number
}

export interface RawTenantAuditRow {
  seq: number
  id: string
  tenant_id: string
  run_id: string | null
  actor: string
  action: string
  resource_kind: string
  resource_id: string | null
  outcome: string
  detail: string
  prev_hash: string
  entry_hash: string
  created_at: number
}

/** One queued exchange write; `row` is fully redacted and safe to persist at flush time. */
export interface PendingExchangeWrite {
  row: typeof tables.brokerExchanges.$inferInsert
  /** Bounded body text for the FTS row (`preview` body or capped full body); null when FTS is off. */
  ftsBody: string | null
  eventMessage: string
  eventDetail: Record<string, unknown>
}

export type StoreDb = ReturnType<typeof drizzle>

/** Every message is stored only with its secrets hidden, except that what the operator typed is stored as typed. */
export type MessageArgs =
  | [runId: string, threadId: string, role: 'coordinator', content: HiddenText, replyTo: string]
  | [
      runId: string,
      threadId: string,
      role: 'worker' | 'kovo',
      content: HiddenText,
      replyTo?: string | undefined,
      evidenceIds?: string[] | undefined,
    ]
  | [
      runId: string,
      threadId: string,
      role: 'operator',
      content: string,
      replyTo?: string | undefined,
      evidenceIds?: string[] | undefined,
    ]

/**
 * Shared persistence session passed to every domain repository (`ProjectsRepository`,
 * `RunsRepository`, `FindingsRepository`). Owns SQLite transaction nesting, queued exchange
 * flushing, event emission, workspace-scoped lookups, artifact I/O, and cascade-aware cleanup.
 */
export interface DbSession {
  readonly db: StoreDb
  readonly client: DatabaseSync
  readonly workspace: WorkspaceRow
  readonly directory: string
  readonly ftsMode: FtsMode
  readonly ftsMaxBodyBytes: number
  readonly maxFullFtsDbBytes: number
  readonly ftsAvailable: boolean
  readonly ftsTableExists: boolean
  readonly txDepth: number
  /** Authoritative transaction context (BEGIN/SAVEPOINT/COMMIT + post-commit hooks). */
  readonly dbContext: DbContext
  readonly filesToRemove: FilesToRemove
  /** Optional tenant boundary enforced on every project/run/blob read and write when set. */
  readonly tenantId?: string
  transaction<T>(fn: () => T, options?: Pick<DbWriteOptions, 'behavior' | 'durable'>): T
  /**
   * Register a post-commit side-effect (such as disk file deletion) that runs strictly AFTER
   * the outermost SQLite `COMMIT` succeeds. Discarded automatically if the transaction or
   * enclosing savepoint rolls back. When called outside a transaction, executes immediately.
   */
  afterCommit(fn: () => void): void
  operate<Result extends { id: string }>(
    input: { requestId: string },
    apply: () => Result,
    options?: Pick<DbWriteOptions, 'durable'>,
  ): Result
  ensureHighConcurrencyPragmas(minBusyTimeoutMs?: number): {
    journalMode: string
    busyTimeoutMs: number
  }
  flushNow(): void
  /** Exchanges sent but in no row: still queued, or given up on without being charged to the run. */
  unsavedExchanges(): number
  /** Ordering flush of queued writes only (never rethrows a stale background error from an empty queue). */
  flushPendingWrites(): void
  flushBeforeStatement(): void
  enqueueExchange(item: PendingExchangeWrite): void
  /** Counts one request that has left and will have no record: nothing else would count it. */
  chargeRequest(runId: string, assignmentId: string): void
  tableExists(table: string): boolean
  hasCascadeSchema(): boolean
  countRunRows(table: string, runId: string): number
  effectiveRunTenant(runId: string): string | null
  requireProject(projectId: string): Project
  findRun(runId: string): Result<Run, RunMissing>
  requireRun(runId: string): Run
  listProjectPersonas(projectId: string): PublicPersona[]
  event<const M extends string>(
    runId: string | null,
    kind: string,
    message: FixedOrHidden<M>,
    detail?: Record<string, unknown>,
  ): typeof tables.events.$inferSelect
  /** How often an event of the run could not be stored since this store was opened. */
  unstoredEvents(runId: string): number
  /** The run was deleted: nobody asks for its count again. */
  forgetUnstoredEvents(runId: string): void
  message(...args: MessageArgs): string
  onRunEvent(runId: string, fn: (event: RunEventDto) => void): () => void
  onWake(fn: () => void): () => void
  emitWake(): void
  writeArtifactFile(runId: string, id: string, content: string, group?: string): void
  readArtifactFile(runId: string, id: string, group?: string): string | null
  writeBlob(
    content: string,
    secrets?: readonly NamedSecret[],
    runId?: string,
    durable?: boolean,
    tenantId?: string,
  ): { id: string; sha256: string }
  writeBinaryBlob(bytes: Uint8Array, runId: string): { id: string; sha256: string }
  forceBlobs(runId: string): Promise<void> | null
  forceBlobsAtCommit(runId: string): void
  endBeforeForcing<T>(runId: string, end: () => T): T
  forceEndedRun(runId: string): Promise<void>
  areAnswersKnown(runId: string): boolean
  noteAnswersKnown(runId: string): void
  unsettledEnds(): string[]
  clearUnsettledEnd(runId: string): { readonly error: unknown } | null
  readBlobBytes(blobId: string, runId?: string, tenantId?: string): Buffer
  findBlobBytes(blobId: string, runId?: string, tenantId?: string): Result<Buffer, BlobLost>
  readBlob(blobId: string, runId?: string, tenantId?: string): string
  collectRunCleanupFiles(runId: string): { sessionIds: string[]; artifactIds: Set<string> }
  filterUnreferencedFlatArtifacts(artifactIds: ReadonlySet<string>): string[]
  filterUnreferencedTenantBlobs(tenantId: string, artifactIds: ReadonlySet<string>): string[]
  deleteRunRowsInTx(
    runId: string,
    cascade?: boolean,
  ): {
    sessionIds: string[]
    flatArtifactIds: string[]
    tenantBlobFiles: string[]
  }
  /** The run was deleted: its files need not last any more. */
  forgetFilesToForce(runId: string): void
}

export interface StoreSessionConfig {
  db: StoreDb
  client: DatabaseSync
  /** Optional unwrapped SQLite handle for internal non-exchange lookups that must not flush queued exchanges. */
  rawClient?: DatabaseSync
  workspace: WorkspaceRow
  directory: string
  emitter: EventEmitter
  ftsMode: FtsMode
  ftsMaxBodyBytes: number
  maxFullFtsDbBytes: number
  ftsAvailable: boolean
  ftsTableExists: boolean
  listProjectPersonas: (projectId: string) => PublicPersona[]
  /** Store-wide write busy-retry deadline forwarded to `DbContext` (`undefined` = production default). */
  busyDeadlineMs: number | undefined
}
