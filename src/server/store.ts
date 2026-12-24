import { randomUUID } from 'node:crypto'
import { EventEmitter } from 'node:events'
import { mkdirSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { drizzle } from 'drizzle-orm/node-sqlite'
import { purgeExpiredArtifacts } from './storage/artifact-ttl.ts'
import type { ArtifactTtlPurgeRequest, ArtifactTtlPurgeResult } from './storage/artifact-ttl.ts'
import type { NamedSecret } from './redact.ts'
import { cancelOobDrainForRun } from './core/ports/oob-drain.ts'
import { listStoredProjectPersonas } from './storage/store-facade-personas.ts'
import { recordStoreStartupReclaimedContainers } from './core/ports/lifecycle.ts'
import * as tables from './storage/schema.ts'
import { FindingsRepository } from './storage/repos/findings.ts'
import { ProjectsRepository } from './storage/store-projects.ts'
import { RunsRepository } from './storage/repos/runs.ts'
import { applyAdditiveStoreTables, buildStoreMigrations } from './storage/store-facade-migrations.ts'
import { assertSqliteJsonSupport, verifyStoreSchema } from './storage/store-facade-schema.ts'
import { initStoreFts, recordStoreSettings, repairKnownSchemaDrift } from './storage/store-facade-startup.ts'
import { projectDetailWithRollups, workspaceSummaryWithRollups } from './storage/store-facade-rollups.ts'
import { BoundaryRowsRepository } from './storage/repos/boundary-rows.ts'
import { ModelProfilesRepository } from './storage/repos/model-profiles.ts'
import { ModelProvidersRepository } from './storage/repos/model-providers.ts'
import { sweepRetiredModelCredentials } from './storage/store-facade-migrations-providers.ts'
import { RunTelemetryRowsRepository } from './storage/repos/run-telemetry-rows.ts'
import { VerificationLeadsRepository } from './storage/repos/verification-leads.ts'
import { PolicyCorroboratedAssessmentsRepository } from './storage/repos/policy-corroborated-assessments.ts'
import { listStoredBoardLeads, type StoredBoardLead } from './storage/repos/runs-board.ts'
import { recordSourceEvidencedFinding, SourceEvidencedFindingsRepository } from './storage/repos/source-evidenced-findings.ts'
import { SealedEffectFactsRepository } from './storage/repos/sealed-effect-facts.ts'
import { registerDefaultStoreAccessor } from './core/ports/storage-boundary-ports.ts'
// Loads the durable OOB relay, which registers the canary broker's relay factory port.
import './storage/oob-relay.ts'
import {
  DEFAULT_FTS_MAX_BODY_BYTES, DEFAULT_FTS_MODE, DEFAULT_MAX_FULL_FTS_DB_BYTES, FtsModeRefusedError,
  MAX_FTS_MAX_BODY_BYTES, MIN_FTS_MAX_BODY_BYTES, SQLITE_DEFAULT_BUSY_TIMEOUT_MS, SQLITE_JOURNAL_SIZE_LIMIT_BYTES, StoreSession,
  capUtf8Bytes, dataDirectory, ftsModes, openSqliteDatabase, runSqliteMigrations, safeFileSize, sqliteMigrationContext,
  type DbSession, type FtsMode, type MigrationContext, type MigrationRunReport, type MigrationStep, type StoreOptions,
} from './storage/store-session.ts'
import { kovoCredentialsDir } from './core/config/kovo-paths.ts'
import { openReadOnlySqlite } from './storage/sqlite-read-only.ts'

/** Store open mode: `exclusive` holds the data dir's process lock; `read_only` takes no lock and writes nothing. */
type StoreProcessLock = { readonly kind: 'exclusive'; readonly db: DatabaseSync } | { readonly kind: 'read_only' }

function acquireProcessLock(directory: string): StoreProcessLock {
  const db = new DatabaseSync(join(directory, 'process-lock.sqlite'))
  try {
    db.exec('BEGIN EXCLUSIVE')
  } catch {
    db.close()
    throw new Error('Another Kovo server is using this data directory.')
  }
  return { kind: 'exclusive', db }
}

function releaseProcessLock(lock: StoreProcessLock): void {
  if (lock.kind === 'read_only') return
  try { lock.db.exec('ROLLBACK') } catch { /* the lock transaction may already be gone */ }
  try { lock.db.close() } catch { /* teardown is best-effort */ }
}

/**
 * Read-only open (`kovo inspect`): no mkdir, no process lock, no migrations / FTS DDL / settings writes / recovery.
 * The handle is `immutable=1` when no `-wal` / `-shm` exists, so any write attempt fails with SQLITE_READONLY.
 * A schema that drifts from `schema.ts` (e.g. a DB a newer or older kovo has not migrated) fails closed.
 */
function openStoreReadOnly(path: string, ftsMode: FtsMode): {
  client: DatabaseSync; report: MigrationRunReport; ftsAvailable: boolean; ftsTableExists: boolean
} {
  const client = openReadOnlySqlite(path)
  try {
    assertSqliteJsonSupport(client)
    verifyStoreSchema(client, 'read_only_snapshot')
    const version = Number((client.prepare('PRAGMA user_version').get() as { user_version?: unknown }).user_version ?? 0)
    const ftsTableExists = client
      .prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'broker_exchanges_fts'").get() !== undefined
    return {
      client,
      report: { fromVersion: version, toVersion: version, applied: [] },
      ftsAvailable: ftsTableExists && ftsMode !== 'off',
      ftsTableExists,
    }
  } catch (error) {
    client.close()
    throw error
  }
}

export {
  RunDeleteBusyError,
  deleteProjectWithActiveGuard,
  deleteRunWithActiveGuard,
  type DeleteExecutionControl,
  type DeleteLabControl,
} from './storage/store-facade-delete-guard.ts'

export {
  collectionPathFor,
  extractResourceRefsFromExchange,
  isOpaqueResourceId,
  type ExtractedResourceRef,
  type ResourceHarvestExchange,
  type ResourceSampleRow,
} from './resource-harvest.ts'

export {
  DEFAULT_EXCHANGE_RETENTION_DAYS,
  DEFAULT_FTS_MAX_BODY_BYTES,
  DEFAULT_FTS_MODE,
  DEFAULT_MAX_FULL_FTS_DB_BYTES,
  FtsModeRefusedError,
  InvariantError,
  MAX_FTS_MAX_BODY_BYTES,
  MIN_FTS_MAX_BODY_BYTES,
  STORE_SCHEMA_VERSION,
  TenantIsolationError,
  assertConfirmedVerificationClass,
  assessmentAssignments,
  dataDirectory,
  ftsModes,
  replayVerdictConfirmsRuntime,
  resolvePageLimit,
  resolvePageOffset,
  verificationClassForFinding,
  type AgentScriptProofRecord,
  type ApiDependencyRow,
  type AppendTenantAuditLogInput,
  type ApprovalLeaseRow,
  type ApprovalRequest,
  type Assignment,
  type BenchmarkRunRow,
  type BoardMemberRow,
  type BoardMessageRow,
  type BrokerExchange,
  type CanaryRow,
  type ChainStep,
  type ConfirmationEvidence,
  type CoverageEntry,
  type DbSession,
  type EndpointParamRow,
  type EndpointRow,
  type Evidence,
  type ExchangeSummary,
  type Fact,
  type FactKind,
  type FindingProvenanceOptions,
  type FtsMode,
  type GraphEdge, type JsonValue, type LabContainerRow,
  type MessageRow, type PaginationOptions, type PatchProposal, type Project,
  type ProjectSpec,
  type ProjectSpecSummary,
  type PruneExchangesOptions,
  type PruneExchangesResult,
  type PruneOptions,
  type PruneResult,
  type RecoveryReport,
  type ReplaySpecRow,
  type ReportRow,
  type ResourceSampleTableRow,
  type RetestRun,
  type Run,
  type RunDetailOptions,
  type RunEventPayload,
  type RunShellIndexEntry,
  type RunShellSummary,
  type SecondOrderCanaryRow,
  type SerializableFact,
  type SerializableReplaySpecRow,
  type StoreFootprint,
  type StoreOptions,
  type TenantAuditLogEntry,
  type TenantAuditOutcome,
  type ThreatModel,
  type WorkspaceProjectLatestRun,
  type WorkspaceProjectSummary,
  type WorkspaceRecentRunSummary,
  type WorkspaceSummary,
} from './storage/store-session.ts'

/** Finite per-exchange cap on persisted (already redacted) request bodies; truncation is reported to the caller. */
const REQ_BODY_ARTIFACT_MAX_BYTES = 256 * 1024
export type KernelInputSnapshotRow = typeof tables.kernelInputSnapshots.$inferSelect
/** One c111 W0-B `kis_exchanges` body a `kis-cas/v3` capsule cites by SHA-256 (stored once per run). */
export interface KisExchangeBlob { readonly sha256: string; readonly body: string }
/** KIS insert input: the store allocates `attemptIndex` (and defaults `id` / `createdAt`); `exchanges` land with it. */
export type KernelInputSnapshotInsert = Omit<KernelInputSnapshotRow, 'id' | 'createdAt' | 'attemptIndex'> & {
  id?: string; createdAt?: string; readonly exchanges: readonly KisExchangeBlob[]
}
/**
 * Pass-scoped reader of one run's `kis_exchanges` bodies: ONE compiled statement, and each body fetched at most once
 * per digest. Rows are content-addressed and immutable, and JS strings are immutable, so every capsule citing a digest
 * shares the one body string (every resolution is still re-digested by `readKernelInputSnapshot`). The owning pass
 * calls `dispose()` when it completes: the cache is released and any later `read` throws (no cross-run leak).
 */
export interface KisExchangeReader {
  readonly read: (sha256: string) => string | null
  readonly dispose: () => void
}

/**
 * Install fail-closed confirmation-evidence triggers on `findings`.
 *
 * Parity contract with TS `FindingsRepository.assertConfirmationEvidence`:
 *  - Agrees strictly on baseline checks, confirmed `last_verification_diff.verdict = 'confirmed'`,
 *    same-run `replay_specs` single (`receipt` object + `verification.confirmed === true`) and
 *    composite (`compositeReceipt` object + `compositeVerification.confirmed === true`) receipts,
 *    and uncontradicted `oob.receipt_confirmed` events.
 *  - Deliberately STRICTER than TS on legacy `floor_artifact` rows (which lack a confirming spec
 *    diff): raw SQL cannot spoof `provenance = 'floor'` without a confirming spec or OOB receipt.
 *  - Never swallows `syntax error`; fails closed if trigger DDL is invalid. JSON1 is asserted at
 *    store open (`assertSqliteJsonSupport`), so the guards are never silently skipped.
 */
function installConfirmationGuards(ctx: MigrationContext): void {
  if (!ctx.tableExists('findings') || !ctx.tableExists('replay_specs')) return
  const guard = (name: string, event: 'INSERT' | 'UPDATE OF verification_class, replay_spec_id, finding, verification_tier') => `
    DROP TRIGGER IF EXISTS ${name};
    CREATE TRIGGER ${name}
    BEFORE ${event} ON findings
    WHEN NEW.verification_class = 'runtime_confirmed'
      AND json_extract(NEW.finding, '$.status') = 'confirmed'
      AND coalesce(NEW.finding_kind, '') <> 'baseline_check'
      AND coalesce(NEW.verification_tier, json_extract(NEW.finding, '$.verificationTier'), '') <> 'baseline_confirmed'
      AND NOT EXISTS (
        SELECT 1 FROM replay_specs s
        WHERE s.id = NEW.replay_spec_id
          AND s.run_id = NEW.run_id
          AND (
            json_extract(s.last_verification_diff, '$.verdict') = 'confirmed'
            OR (
              json_extract(s.last_verification_diff, '$.verdict') IS NULL
              AND (
                (
                  json_type(s.proof_receipt, '$.receipt') = 'object'
                  AND json_type(s.proof_receipt, '$.verification.confirmed') = 'true'
                )
                OR (
                  json_type(s.proof_receipt, '$.compositeReceipt') = 'object'
                  AND json_type(s.proof_receipt, '$.compositeVerification.confirmed') = 'true'
                )
              )
            )
          )
      )
      ${ctx.tableExists('events') ? `AND NOT (
        EXISTS (
          SELECT 1 FROM events e
          WHERE e.run_id = NEW.run_id
            AND e.kind = 'oob.receipt_confirmed'
            AND json_extract(e.detail, '$.findingId') = NEW.id
        )
        AND NOT EXISTS (
          SELECT 1 FROM replay_specs s
          WHERE s.id = NEW.replay_spec_id
            AND s.run_id = NEW.run_id
            AND json_extract(s.last_verification_diff, '$.verdict') IS NOT NULL
            AND json_extract(s.last_verification_diff, '$.verdict') <> 'confirmed'
        )
      )` : ''}
    BEGIN
      SELECT RAISE(ABORT, 'invariant.confirmation_evidence');
    END;
  `
  ctx.client.exec(guard('findings_confirmation_evidence_insert', 'INSERT'))
  ctx.client.exec(guard('findings_confirmation_evidence_update', 'UPDATE OF verification_class, replay_spec_id, finding, verification_tier'))
}

const STORE_MIGRATIONS: readonly MigrationStep[] = buildStoreMigrations({ installConfirmationGuards })

export class Store {
  /** Ordered transactional SQLite schema migrations (`v -> v+1`). */
  static readonly migrations: readonly MigrationStep[] = STORE_MIGRATIONS

  /** Execute transactional migrations against a raw `DatabaseSync` handle (also exposed for tests). */
  static runMigrations(client: DatabaseSync, steps: readonly MigrationStep[] = STORE_MIGRATIONS): MigrationRunReport {
    return runSqliteMigrations(client, steps)
  }

  /** Verify live SQLite `PRAGMA table_info(...)` matches `src/server/schema.ts` and fail closed on drift. */
  static verifySchema(client: DatabaseSync): void {
    verifyStoreSchema(client, 'migrated')
  }

  readonly db
  readonly client: DatabaseSync
  readonly workspace
  readonly directory: string
  /** FTS indexing mode recorded in `store_settings` and honoured on every exchange write. */
  readonly ftsMode: FtsMode
  /** Bounded per-exchange body cap handed to FTS. */
  readonly ftsMaxBodyBytes: number
  /** DB size threshold above which `ftsMode: 'full'` is refused (unless forced). */
  readonly maxFullFtsDbBytes: number
  /** Migration execution summary for this open. */
  readonly migrationReport: MigrationRunReport
  /** Shared persistence session backing all domain repositories. */
  readonly session: DbSession
  readonly projectsRepo: ProjectsRepository
  readonly findingsRepo: FindingsRepository
  readonly runsRepo: RunsRepository
  /** Persona / canary / project-asset / run-write rows for the boundary layer (`BoundaryRowsPort`). */
  readonly boundaryRows: BoundaryRowsRepository
  readonly modelProfileRows: ModelProfilesRepository
  readonly modelProviderRows: ModelProvidersRepository
  readonly runTelemetryRows: RunTelemetryRowsRepository
  /** C19 unverified verification leads (kept out of `findings`; never counted as confirmed). */
  readonly verificationLeads: VerificationLeadsRepository
  /** c111 Tier 2 Judged assessments (advisory; never findings, never a CI exit code). */
  readonly policyCorroborated: PolicyCorroboratedAssessmentsRepository
  /** Tier 3 Source-Evidenced findings (advisory; never wire-proven, never findings, never a CI exit code). */
  readonly sourceEvidenced: SourceEvidencedFindingsRepository
  /** Sensor-attested DB / OS effect facts of a run's probes (written by the lab sensors; never findings). */
  readonly sealedEffectFacts: SealedEffectFactsRepository
  private readonly processLock: StoreProcessLock
  /** `true` when opened with `readOnly: true` (`kovo inspect`): every write path fails with SQLITE_READONLY. */
  readonly readOnly: boolean
  private readonly emitter = new EventEmitter()
  private ftsAvailable = false
  /** True whenever the FTS5 virtual table exists, even if the active mode is `off`. */
  private ftsTableExists = false
  constructor(directory: string, options: StoreOptions & { autoRecover?: boolean; readOnly?: boolean } = {}) {
    this.directory = directory
    this.readOnly = options.readOnly === true
    const requestedMode = options.ftsMode ?? DEFAULT_FTS_MODE
    if (!ftsModes.includes(requestedMode)) {
      throw new Error(`Invalid ftsMode '${String(requestedMode)}' (expected ${ftsModes.join('|')}).`)
    }
    this.ftsMode = requestedMode
    this.ftsMaxBodyBytes = Math.round(Math.min(
      MAX_FTS_MAX_BODY_BYTES,
      Math.max(MIN_FTS_MAX_BODY_BYTES, options.ftsMaxBodyBytes ?? DEFAULT_FTS_MAX_BODY_BYTES),
    ))
    this.maxFullFtsDbBytes = Math.max(0, options.maxFullFtsDbBytes ?? DEFAULT_MAX_FULL_FTS_DB_BYTES)
    this.emitter.setMaxListeners(256)
    if (!this.readOnly) {
      mkdirSync(directory, { recursive: true, mode: 0o700 })
      mkdirSync(join(directory, 'artifacts'), { recursive: true, mode: 0o700 })
      mkdirSync(kovoCredentialsDir(directory), { recursive: true, mode: 0o700 })
    }
    this.processLock = this.readOnly ? { kind: 'read_only' } : acquireProcessLock(directory)
    let rawClient: DatabaseSync | null = null
    try {
      const path = join(directory, 'kovo.sqlite')
      const readOnlyOpen = this.readOnly ? openStoreReadOnly(path, this.ftsMode) : null
      // Unified SQLite connection hygiene: WAL keeps readers non-blocking under the batched writer;
      // NORMAL skips per-commit fsync; busy_timeout = 5000 lets concurrent readers wait cleanly;
      // journal_size_limit = 64 MiB bounds WAL file size after checkpoints; foreign_keys = ON.
      rawClient = readOnlyOpen?.client ?? openSqliteDatabase(path, {
        busyTimeoutMs: SQLITE_DEFAULT_BUSY_TIMEOUT_MS,
        journalSizeLimitBytes: SQLITE_JOURNAL_SIZE_LIMIT_BYTES,
        foreignKeys: true,
      })
      // Transparent read-after-write safety: any direct `client.prepare/exec` (including engine code
      // and tests that bypass Store helpers) flushes queued exchanges first. Flush/transaction
      // internals are guarded, so this never recurses.
      this.client = new Proxy(rawClient, {
        get: (target, property) => {
          const value = Reflect.get(target, property, target)
          if (typeof value !== 'function') return value
          if (property === 'prepare' || property === 'exec') {
            return (...args: unknown[]) => {
              if (this.session && !this.session.isFlushing && this.session.txDepth === 0) {
                this.session.flushPendingWrites()
              }
              return (value as (...params: unknown[]) => unknown).apply(target, args)
            }
          }
          return value.bind(target)
        },
      }) as DatabaseSync
      this.db = drizzle({ client: this.client })
      if (readOnlyOpen) {
        this.migrationReport = readOnlyOpen.report
        this.ftsAvailable = readOnlyOpen.ftsAvailable
        this.ftsTableExists = readOnlyOpen.ftsTableExists
        const current = this.db.select().from(tables.workspaces).limit(1).get()
        if (!current) throw new Error(`Read-only Store: ${path} has no workspace row (never opened by a writable kovo).`)
        this.workspace = current
      } else {
        assertSqliteJsonSupport(rawClient)
        this.migrationReport = runSqliteMigrations(rawClient, STORE_MIGRATIONS)
        // v15 post-commit half: unlink the duplicate model key files the committed migration retired.
        sweepRetiredModelCredentials(rawClient, directory)
        applyAdditiveStoreTables(sqliteMigrationContext(rawClient))
        repairKnownSchemaDrift(rawClient, installConfirmationGuards)
        Store.verifySchema(rawClient)
        // v6.2 full-body FTS size guard: refuse to switch on an expensive index over a database that is
        // already large unless the operator explicitly forced it. Release the process lock so a
        // subsequent correctly-configured reopen can proceed.
        if (this.ftsMode === 'full' && !options.forceFullFts) {
          const dbBytes = safeFileSize(path)
          if (dbBytes > this.maxFullFtsDbBytes) {
            throw new FtsModeRefusedError(dbBytes, this.maxFullFtsDbBytes)
          }
        }
        const fts = initStoreFts(this.client, this.ftsMode)
        this.ftsAvailable = fts.ftsAvailable
        this.ftsTableExists = fts.ftsTableExists
        const current = this.db.select().from(tables.workspaces).limit(1).get()
        this.workspace = current ?? this.db.insert(tables.workspaces).values({ id: randomUUID(), actorId: randomUUID(), name: 'Personal workspace', createdAt: Date.now() }).returning().get()
        recordStoreSettings(this.client, this.ftsMode, this.ftsMaxBodyBytes)
      }
      this.session = new StoreSession({
        db: this.db, client: this.client, rawClient, workspace: this.workspace, directory: this.directory,
        emitter: this.emitter, ftsMode: this.ftsMode, ftsMaxBodyBytes: this.ftsMaxBodyBytes,
        maxFullFtsDbBytes: this.maxFullFtsDbBytes, ftsAvailable: this.ftsAvailable, ftsTableExists: this.ftsTableExists,
        listProjectPersonas: projectId => listStoredProjectPersonas(this, projectId),
        busyDeadlineMs: options.busyDeadlineMs,
      })
      this.projectsRepo = new ProjectsRepository(this.session)
      this.findingsRepo = new FindingsRepository(this.session)
      this.runsRepo = new RunsRepository(this.session, this.projectsRepo, this.findingsRepo)
      this.boundaryRows = new BoundaryRowsRepository(this, this.workspace.id)
      this.modelProfileRows = new ModelProfilesRepository(this, this.workspace.id)
      this.modelProviderRows = new ModelProvidersRepository(this, this.workspace.id)
      this.runTelemetryRows = new RunTelemetryRowsRepository(this)
      this.verificationLeads = new VerificationLeadsRepository(this)
      this.policyCorroborated = new PolicyCorroboratedAssessmentsRepository(this)
      this.sourceEvidenced = new SourceEvidencedFindingsRepository(this)
      this.sealedEffectFacts = new SealedEffectFactsRepository(this)
      if (!this.readOnly && options.autoRecover !== false) recordStoreStartupReclaimedContainers(this, this.recover().reclaimedContainers)
    } catch (error) {
      if (rawClient) {
        try { rawClient.close() } catch { /* teardown is best-effort */ }
      }
      releaseProcessLock(this.processLock)
      throw error
    }
  }

  close() {
    try { this.flushNow() } catch { /* teardown is best-effort */ }
    try { this.client.close() } catch { /* ignore */ }
    releaseProcessLock(this.processLock)
    const registry = (globalThis as Record<symbol, Map<string, Store> | undefined>)[STORE_SINGLETON_SYMBOL]
    const resolvedDir = resolve(this.directory)
    if (registry?.get(resolvedDir) === this) {
      registry.delete(resolvedDir)
    }
  }

  // --- Shared DbSession Facade ---

  flushNow(): void { return this.session.flushNow() }

  transaction<T>(fn: () => T, options?: { behavior?: 'deferred' | 'immediate' | 'exclusive' }): T {
    return this.session.transaction(fn, options)
  }

  afterCommit(fn: () => void): void { this.session.afterCommit(fn) }
  /** Authoritative W1-B storage transaction context (`storage/db-context.ts`) behind `transaction` / `afterCommit`. */
  get dbContext() { return this.session.dbContext }

  operate<Result extends { id: string }>(input: { requestId: string }, apply: () => Result): Result
  operate(input: { requestId: string }, apply: () => { id: string }): { id: string } {
    return this.session.operate(input, apply)
  }

  hasCascadeSchema(): boolean { return this.session.hasCascadeSchema() }
  verifySchema(): void { Store.verifySchema(this.client) }
  onRunEvent(...args: Parameters<DbSession['onRunEvent']>) { return this.session.onRunEvent(...args) }
  onWake(...args: Parameters<DbSession['onWake']>) { return this.session.onWake(...args) }
  emitWake() { return this.session.emitWake() }
  event(...args: Parameters<DbSession['event']>) { return this.session.event(...args) }
  message(...args: Parameters<DbSession['message']>) { return this.session.message(...args) }
  writeBlob(...args: Parameters<DbSession['writeBlob']>) { return this.session.writeBlob(...args) }
  readBlobBytes(...args: Parameters<DbSession['readBlobBytes']>) { return this.session.readBlobBytes(...args) }
  readBlob(...args: Parameters<DbSession['readBlob']>) { return this.session.readBlob(...args) }

  // --- Projects Repository Facade ---

  project(...args: Parameters<ProjectsRepository['project']>) { return this.projectsRepo.project(...args) }
  listWorkspace() { return this.projectsRepo.listWorkspace() }
  workspaceSummary(...args: Parameters<ProjectsRepository['workspaceSummary']>) {
    return workspaceSummaryWithRollups(this.projectsRepo, this.findingsRepo, ...args)
  }
  listProjectSpecs(...args: Parameters<ProjectsRepository['listProjectSpecs']>) { return this.projectsRepo.listProjectSpecs(...args) }
  listProjectSpecsFull(...args: Parameters<ProjectsRepository['listProjectSpecsFull']>) { return this.projectsRepo.listProjectSpecsFull(...args) }
  getProjectSpec(...args: Parameters<ProjectsRepository['getProjectSpec']>) { return this.projectsRepo.getProjectSpec(...args) }
  importProjectSpec(...args: Parameters<ProjectsRepository['importProjectSpec']>) { return this.projectsRepo.importProjectSpec(...args) }
  upsertProjectSpecRaw(...args: Parameters<ProjectsRepository['upsertProjectSpecRaw']>) { return this.projectsRepo.upsertProjectSpecRaw(...args) }
  deleteProjectSpec(...args: Parameters<ProjectsRepository['deleteProjectSpec']>) { return this.projectsRepo.deleteProjectSpec(...args) }
  projectDetail(...args: Parameters<ProjectsRepository['projectDetail']>) {
    return projectDetailWithRollups(this.projectsRepo, this.findingsRepo, ...args)
  }
  deleteProject(...args: Parameters<ProjectsRepository['deleteProject']>) { return this.projectsRepo.deleteProject(...args) }
  createProject(...args: Parameters<ProjectsRepository['createProject']>) { return this.projectsRepo.createProject(...args) }
  updateProjectLabConfig(...args: Parameters<ProjectsRepository['updateProjectLabConfig']>) { return this.projectsRepo.updateProjectLabConfig(...args) }
  updateProjectSandboxWriteAllowlist(...args: Parameters<ProjectsRepository['updateProjectSandboxWriteAllowlist']>) { return this.projectsRepo.updateProjectSandboxWriteAllowlist(...args) }
  addProjectAsset(...args: Parameters<ProjectsRepository['addProjectAsset']>) { return this.projectsRepo.addProjectAsset(...args) }
  updateProjectAssetScope(...args: Parameters<ProjectsRepository['updateProjectAssetScope']>) { return this.projectsRepo.updateProjectAssetScope(...args) }
  importProjectDns(...args: Parameters<ProjectsRepository['importProjectDns']>) { return this.projectsRepo.importProjectDns(...args) }
  importProjectAccessPolicy(...args: Parameters<ProjectsRepository['importProjectAccessPolicy']>) { return this.projectsRepo.importProjectAccessPolicy(...args) }
  setProjectTenant(...args: Parameters<ProjectsRepository['setProjectTenant']>) { return this.projectsRepo.setProjectTenant(...args) }
  getProjectTenant(...args: Parameters<ProjectsRepository['getProjectTenant']>) { return this.projectsRepo.getProjectTenant(...args) }
  listProjectsForTenant(...args: Parameters<ProjectsRepository['listProjectsForTenant']>) { return this.projectsRepo.listProjectsForTenant(...args) }

  // --- Runs Repository Facade ---

  run(...args: Parameters<RunsRepository['run']>) { return this.runsRepo.run(...args) }
  recover(...args: Parameters<RunsRepository['recover']>) { return this.runsRepo.recover(...args) }
  recordLabContainer(...args: Parameters<RunsRepository['recordLabContainer']>) { return this.runsRepo.recordLabContainer(...args) }
  markLabContainerOrphaned(...args: Parameters<RunsRepository['markLabContainerOrphaned']>) { return this.runsRepo.markLabContainerOrphaned(...args) }
  listLabContainers(...args: Parameters<RunsRepository['listLabContainers']>) { return this.runsRepo.listLabContainers(...args) }
  deleteLabContainer(...args: Parameters<RunsRepository['deleteLabContainer']>) { return this.runsRepo.deleteLabContainer(...args) }
  listOrphanedLabContainers() { return this.runsRepo.listOrphanedLabContainers() }
  scopePolicy(...args: Parameters<RunsRepository['scopePolicy']>) { return this.runsRepo.scopePolicy(...args) }
  hasExplicitEnvironmentMode(...args: Parameters<RunsRepository['hasExplicitEnvironmentMode']>) { return this.runsRepo.hasExplicitEnvironmentMode(...args) }
  setEnvironmentMode(...args: Parameters<RunsRepository['setEnvironmentMode']>) { return this.runsRepo.setEnvironmentMode(...args) }
  setRouteDenylist(...args: Parameters<RunsRepository['setRouteDenylist']>) { return this.runsRepo.setRouteDenylist(...args) }
  setOriginRole(...args: Parameters<RunsRepository['setOriginRole']>) { return this.runsRepo.setOriginRole(...args) }
  boardMember(...args: Parameters<RunsRepository['boardMember']>) { return this.runsRepo.boardMember(...args) }
  listBoardMembers(...args: Parameters<RunsRepository['listBoardMembers']>) { return this.runsRepo.listBoardMembers(...args) }
  upsertBoardMember(...args: Parameters<RunsRepository['upsertBoardMember']>) { return this.runsRepo.upsertBoardMember(...args) }
  updateBoardMemberState(...args: Parameters<RunsRepository['updateBoardMemberState']>) { return this.runsRepo.updateBoardMemberState(...args) }
  retireBoardMember(...args: Parameters<RunsRepository['retireBoardMember']>) { return this.runsRepo.retireBoardMember(...args) }
  postBoardMessage(...args: Parameters<RunsRepository['postBoardMessage']>) { return this.runsRepo.postBoardMessage(...args) }
  /** The run's structured `kovo-board lead` posts (the Tier 3 Source-Evidenced intake). */
  listBoardLeads(runId: string): StoredBoardLead[] { return listStoredBoardLeads(this.client, runId) }
  listBoardMessages(...args: Parameters<RunsRepository['listBoardMessages']>) { return this.runsRepo.listBoardMessages(...args) }
  taintBoardMessagesForRevokedOrigins(...args: Parameters<RunsRepository['taintBoardMessagesForRevokedOrigins']>) { return this.runsRepo.taintBoardMessagesForRevokedOrigins(...args) }
  eventsAfter(...args: Parameters<RunsRepository['eventsAfter']>) { return this.runsRepo.eventsAfter(...args) }
  runShellSummary(...args: Parameters<RunsRepository['runShellSummary']>) { return this.runsRepo.runShellSummary(...args) }
  runActivity(...args: Parameters<RunsRepository['runActivity']>) { return this.runsRepo.runActivity(...args) }
  isRunActive(...args: Parameters<RunsRepository['isRunActive']>) { return this.runsRepo.isRunActive(...args) }
  deleteRun(...args: Parameters<RunsRepository['deleteRun']>) {
    cancelOobDrainForRun(args[0])
    return this.runsRepo.deleteRun(...args)
  }
  runDetail(...args: Parameters<RunsRepository['runDetail']>) { return this.runsRepo.runDetail(...args) }
  workerList(...args: Parameters<RunsRepository['workerList']>) { return this.runsRepo.workerList(...args) }
  runnable() { return this.runsRepo.runnable() }
  runsWithPendingRetests() { return this.runsRepo.runsWithPendingRetests() }
  worker(...args: Parameters<RunsRepository['worker']>) { return this.runsRepo.worker(...args) }
  saveThreatModel(...args: Parameters<RunsRepository['saveThreatModel']>) { return this.runsRepo.saveThreatModel(...args) }
  latestThreatModel(...args: Parameters<RunsRepository['latestThreatModel']>) { return this.runsRepo.latestThreatModel(...args) }
  listChainSteps(...args: Parameters<RunsRepository['listChainSteps']>) { return this.runsRepo.listChainSteps(...args) }
  addChainStep(...args: Parameters<RunsRepository['addChainStep']>) { return this.runsRepo.addChainStep(...args) }
  updateChainStep(...args: Parameters<RunsRepository['updateChainStep']>) { return this.runsRepo.updateChainStep(...args) }
  refreshReadyChainSteps(...args: Parameters<RunsRepository['refreshReadyChainSteps']>) { return this.runsRepo.refreshReadyChainSteps(...args) }
  createApprovalRequest(...args: Parameters<RunsRepository['createApprovalRequest']>) { return this.runsRepo.createApprovalRequest(...args) }
  recordAutoApprovalDecision(...args: Parameters<RunsRepository['recordAutoApprovalDecision']>) { return this.runsRepo.recordAutoApprovalDecision(...args) }
  getApprovalRequest(...args: Parameters<RunsRepository['getApprovalRequest']>) { return this.runsRepo.getApprovalRequest(...args) }
  listApprovalRequests(...args: Parameters<RunsRepository['listApprovalRequests']>) { return this.runsRepo.listApprovalRequests(...args) }
  grantApprovalLease(...args: Parameters<RunsRepository['grantApprovalLease']>) { return this.runsRepo.grantApprovalLease(...args) }
  listApprovalLeases(...args: Parameters<RunsRepository['listApprovalLeases']>) { return this.runsRepo.listApprovalLeases(...args) }
  revokeApprovalLease(...args: Parameters<RunsRepository['revokeApprovalLease']>) { return this.runsRepo.revokeApprovalLease(...args) }
  extendApprovalLease(...args: Parameters<RunsRepository['extendApprovalLease']>) { return this.runsRepo.extendApprovalLease(...args) }
  leaseAuthorizes(...args: Parameters<RunsRepository['leaseAuthorizes']>) { return this.runsRepo.leaseAuthorizes(...args) }
  approvalLeaseAuthorizer(...args: Parameters<RunsRepository['approvalLeaseAuthorizer']>) { return this.runsRepo.approvalLeaseAuthorizer(...args) }
  parkWorkerForApproval(...args: Parameters<RunsRepository['parkWorkerForApproval']>) { return this.runsRepo.parkWorkerForApproval(...args) }
  resumeParkedWorker(...args: Parameters<RunsRepository['resumeParkedWorker']>) { return this.runsRepo.resumeParkedWorker(...args) }
  parkedWorkerCount(...args: Parameters<RunsRepository['parkedWorkerCount']>) { return this.runsRepo.parkedWorkerCount(...args) }
  decideApproval(...args: Parameters<RunsRepository['decideApproval']>) { return this.runsRepo.decideApproval(...args) }
  setApprovalPolicy(...args: Parameters<RunsRepository['setApprovalPolicy']>) { return this.runsRepo.setApprovalPolicy(...args) }
  approveSimilarEndpoint(...args: Parameters<RunsRepository['approveSimilarEndpoint']>) { return this.runsRepo.approveSimilarEndpoint(...args) }
  approveAllPending(...args: Parameters<RunsRepository['approveAllPending']>) { return this.runsRepo.approveAllPending(...args) }
  recordLlmSpend(...args: Parameters<RunsRepository['recordLlmSpend']>) { return this.runsRepo.recordLlmSpend(...args) }
  checkBudgetExceeded(...args: Parameters<RunsRepository['checkBudgetExceeded']>) { return this.runsRepo.checkBudgetExceeded(...args) }
  createRun(...args: Parameters<RunsRepository['createRun']>) { return this.runsRepo.createRun(...args) }
  suggestCandidateHost(...args: Parameters<RunsRepository['suggestCandidateHost']>) { return this.runsRepo.suggestCandidateHost(...args) }
  makeWorker(...args: Parameters<RunsRepository['makeWorker']>) { return this.runsRepo.makeWorker(...args) }
  updateRun(...args: Parameters<RunsRepository['updateRun']>) { return this.runsRepo.updateRun(...args) }
  updateWorker(...args: Parameters<RunsRepository['updateWorker']>) { return this.runsRepo.updateWorker(...args) }
  setStatus(...args: Parameters<RunsRepository['setStatus']>) { return this.runsRepo.setStatus(...args) }
  writeReport(...args: Parameters<RunsRepository['writeReport']>) { return this.runsRepo.writeReport(...args) }
  command(...args: Parameters<RunsRepository['command']>) { return this.runsRepo.command(...args) }
  updateRunPhase0Completed(...args: Parameters<RunsRepository['updateRunPhase0Completed']>) { return this.runsRepo.updateRunPhase0Completed(...args) }
  updateRunDynamicStepBudget(...args: Parameters<RunsRepository['updateRunDynamicStepBudget']>) { return this.runsRepo.updateRunDynamicStepBudget(...args) }
  setRunTenant(...args: Parameters<RunsRepository['setRunTenant']>) { return this.runsRepo.setRunTenant(...args) }
  getRunTenant(...args: Parameters<RunsRepository['getRunTenant']>) { return this.runsRepo.getRunTenant(...args) }
  assertRunTenantAccess(...args: Parameters<RunsRepository['assertRunTenantAccess']>) { return this.runsRepo.assertRunTenantAccess(...args) }
  listRunsForTenant(...args: Parameters<RunsRepository['listRunsForTenant']>) { return this.runsRepo.listRunsForTenant(...args) }
  appendTenantAuditLog(...args: Parameters<RunsRepository['appendTenantAuditLog']>) { return this.runsRepo.appendTenantAuditLog(...args) }
  listTenantAuditLog(...args: Parameters<RunsRepository['listTenantAuditLog']>) { return this.runsRepo.listTenantAuditLog(...args) }
  verifyTenantAuditLogChain(...args: Parameters<RunsRepository['verifyTenantAuditLogChain']>) { return this.runsRepo.verifyTenantAuditLogChain(...args) }

  // --- Tier 2 Judged Facade (c111: advisory corroboration, CI exit 0, never `findings`) ---
  recordPolicyCorroboratedAssessment(
    ...args: Parameters<PolicyCorroboratedAssessmentsRepository['recordPolicyCorroboratedAssessment']>
  ) {
    return this.policyCorroborated.recordPolicyCorroboratedAssessment(...args)
  }
  listPolicyCorroboratedAssessmentsForRun(
    ...args: Parameters<PolicyCorroboratedAssessmentsRepository['listPolicyCorroboratedAssessmentsForRun']>
  ) {
    return this.policyCorroborated.listPolicyCorroboratedAssessmentsForRun(...args)
  }

  // --- Tier 3 Source-Evidenced Facade (reviewed source spans, never wire-proven, CI exit 0, never `findings`) ---
  recordSourceEvidencedFinding(...args: Parameters<typeof recordSourceEvidencedFinding> extends [unknown, ...infer Rest] ? Rest : never) {
    return recordSourceEvidencedFinding(this, ...args)
  }
  listSourceEvidencedFindingsForRun(
    ...args: Parameters<SourceEvidencedFindingsRepository['listSourceEvidencedFindingsForRun']>
  ) {
    return this.sourceEvidenced.listSourceEvidencedFindingsForRun(...args)
  }
  dismissSourceEvidencedFinding(
    ...args: Parameters<SourceEvidencedFindingsRepository['dismissSourceEvidencedFinding']>
  ) {
    return this.sourceEvidenced.dismissSourceEvidencedFinding(...args)
  }

  // --- Verification Leads Facade (C19: unverified leads never touch `findings`) ---
  upsertVerificationLead(...args: Parameters<VerificationLeadsRepository['upsertVerificationLead']>) {
    return this.verificationLeads.upsertVerificationLead(...args)
  }
  listVerificationLeadsForRun(...args: Parameters<VerificationLeadsRepository['listVerificationLeadsForRun']>) {
    return this.verificationLeads.listVerificationLeadsForRun(...args)
  }
  countVerificationLeadsForRun(...args: Parameters<VerificationLeadsRepository['countVerificationLeadsForRun']>) {
    return this.verificationLeads.countVerificationLeadsForRun(...args)
  }
  retractVerificationLead(...args: Parameters<VerificationLeadsRepository['retractVerificationLead']>) {
    return this.verificationLeads.retractVerificationLead(...args)
  }
  supersedeVerificationLeadByOperation(...args: Parameters<VerificationLeadsRepository['supersedeVerificationLeadByOperation']>) {
    return this.verificationLeads.supersedeVerificationLeadByOperation(...args)
  }
  setVerificationLeadDisposition(...args: Parameters<VerificationLeadsRepository['setVerificationLeadDisposition']>) {
    return this.verificationLeads.setVerificationLeadDisposition(...args)
  }

  // --- Findings Repository Facade ---

  assignmentEvidence(...args: Parameters<FindingsRepository['assignmentEvidence']>) { return this.findingsRepo.assignmentEvidence(...args) }
  assignmentObservation(...args: Parameters<FindingsRepository['assignmentObservation']>) { return this.findingsRepo.assignmentObservation(...args) }
  brokerOrigins(...args: Parameters<FindingsRepository['brokerOrigins']>) { return this.findingsRepo.brokerOrigins(...args) }
  artifact(...args: Parameters<FindingsRepository['artifact']>) { return this.findingsRepo.artifact(...args) }
  addArtifact(...args: Parameters<FindingsRepository['addArtifact']>) { return this.findingsRepo.addArtifact(...args) }
  recordExchange(...args: Parameters<FindingsRepository['recordExchange']>) { return this.findingsRepo.recordExchange(...args) }
  getExchange(...args: Parameters<FindingsRepository['getExchange']>) { return this.findingsRepo.getExchange(...args) }
  /** C3-P1 S6: persist a redacted (named secrets + credential shapes), capped request body as an artifact on an exchange. */
  recordExchangeRequestBody(runId: string, exchangeId: string, body: string, secrets: readonly NamedSecret[] = []) {
    if (!body) return { artifactId: null, truncated: false }
    const capped = capUtf8Bytes(body, REQ_BODY_ARTIFACT_MAX_BYTES), artifactId = this.session.writeBlob(capped, secrets, runId, false).id
    this.client.prepare('UPDATE broker_exchanges SET req_body_artifact_id = ? WHERE id = ? AND run_id = ?').run(artifactId, exchangeId, runId)
    return { artifactId, truncated: capped.length < body.length }
  }
  /** `attempt_index` is allocated atomically in SQL (per-run `MAX + 1`), so restarts/resumes and concurrent writers never collide. */
  /** The capsule and its content-addressed bodies commit together (`INSERT OR IGNORE`: one body row per run digest). */
  insertKernelInputSnapshot(r: KernelInputSnapshotInsert): KernelInputSnapshotRow {
    const id = r.id ?? randomUUID(), createdAt = r.createdAt ?? new Date().toISOString()
    return this.transaction(() => {
      const blob = this.client.prepare('INSERT OR IGNORE INTO kis_exchanges (run_id, sha256, body, created_at) VALUES (?, ?, ?, ?)')
      for (const e of r.exchanges) blob.run(r.runId, e.sha256, e.body, createdAt)
      const out = this.client.prepare('INSERT INTO kernel_input_snapshots (id, run_id, attempt_index, oracle, op_id, outcome, '
        + 'reason_code, snapshot_json, created_at) SELECT ?, ?, COALESCE(MAX(attempt_index), -1) + 1, ?, ?, ?, ?, ?, ? '
        + 'FROM kernel_input_snapshots WHERE run_id = ? RETURNING attempt_index AS attemptIndex')
        .get(id, r.runId, r.oracle, r.opId, r.outcome, r.reasonCode, r.snapshotJson, createdAt, r.runId) as { attemptIndex: number }
      return { id, runId: r.runId, attemptIndex: out.attemptIndex, oracle: r.oracle, opId: r.opId, outcome: r.outcome,
        reasonCode: r.reasonCode, snapshotJson: r.snapshotJson, createdAt }
    }, { behavior: 'immediate' })
  }
  /** One run's `kis_exchanges` body by digest (`null` = absent); the reader re-digests it (never trusted as stored). */
  readKisExchange(runId: string, sha256: string): string | null {
    const row = this.client.prepare('SELECT body FROM kis_exchanges WHERE run_id = ? AND sha256 = ?').get(runId, sha256) as
      { body: string } | undefined
    return row?.body ?? null
  }
  /** The pass-scoped memoized form of `readKisExchange` (see `KisExchangeReader`); the caller disposes it. */
  createKisExchangeReader(runId: string): KisExchangeReader {
    const select = this.client.prepare('SELECT body FROM kis_exchanges WHERE run_id = ? AND sha256 = ?')
    const bodies = new Map<string, string>()
    let disposed = false
    return {
      read: sha256 => {
        if (disposed) throw new Error('KisExchangeReader used after dispose')
        const cached = bodies.get(sha256)
        if (cached !== undefined) return cached
        const row = select.get(runId, sha256) as { body: string } | undefined
        if (row === undefined) return null
        bodies.set(sha256, row.body)
        return row.body
      },
      dispose: () => {
        disposed = true
        bodies.clear()
      },
    }
  }
  listKernelInputSnapshots(runId?: string): KernelInputSnapshotRow[] {
    const cols = 'id, run_id AS runId, attempt_index AS attemptIndex, oracle, op_id AS opId, outcome, reason_code AS reasonCode, '
      + 'snapshot_json AS snapshotJson, created_at AS createdAt FROM kernel_input_snapshots'
    const q = runId === undefined ? this.client.prepare(`SELECT ${cols} ORDER BY run_id, attempt_index`)
      : this.client.prepare(`SELECT ${cols} WHERE run_id = ? ORDER BY attempt_index`)
    return (runId === undefined ? q.all() : q.all(runId)) as unknown as KernelInputSnapshotRow[]
  }
  searchExchanges(...args: Parameters<FindingsRepository['searchExchanges']>) { return this.findingsRepo.searchExchanges(...args) }
  pruneExchanges(...args: Parameters<FindingsRepository['pruneExchanges']>) { return this.findingsRepo.pruneExchanges(...args) }
  prune(...args: Parameters<FindingsRepository['prune']>) { return this.findingsRepo.prune(...args) }
  storeFootprint() { return this.findingsRepo.storeFootprint() }
  addFact(...args: Parameters<FindingsRepository['addFact']>) { return this.findingsRepo.addFact(...args) }
  listFacts(...args: Parameters<FindingsRepository['listFacts']>) { return this.findingsRepo.listFacts(...args) }
  addGraphEdge(...args: Parameters<FindingsRepository['addGraphEdge']>) { return this.findingsRepo.addGraphEdge(...args) }
  listGraphEdges(...args: Parameters<FindingsRepository['listGraphEdges']>) { return this.findingsRepo.listGraphEdges(...args) }
  createReplaySpec(...args: Parameters<FindingsRepository['createReplaySpec']>) { return this.findingsRepo.createReplaySpec(...args) }
  setReplaySpecProof(...args: Parameters<FindingsRepository['setReplaySpecProof']>) { return this.findingsRepo.setReplaySpecProof(...args) }
  replaySpecProof(...args: Parameters<FindingsRepository['replaySpecProof']>) { return this.findingsRepo.replaySpecProof(...args) }
  agentProofForFinding(...args: Parameters<FindingsRepository['agentProofForFinding']>) { return this.findingsRepo.agentProofForFinding(...args) }
  getReplaySpec(...args: Parameters<FindingsRepository['getReplaySpec']>) { return this.findingsRepo.getReplaySpec(...args) }
  listReplaySpecs(...args: Parameters<FindingsRepository['listReplaySpecs']>) { return this.findingsRepo.listReplaySpecs(...args) }
  listReplaySpecsForFinding(...args: Parameters<FindingsRepository['listReplaySpecsForFinding']>) { return this.findingsRepo.listReplaySpecsForFinding(...args) }
  queryFindings(...args: Parameters<FindingsRepository['queryFindings']>) { return this.findingsRepo.queryFindings(...args) }
  confirmedFindingCount(...args: Parameters<FindingsRepository['confirmedFindingCount']>) { return this.findingsRepo.confirmedFindingCount(...args) }
  confirmationConflictCount(...args: Parameters<FindingsRepository['confirmationConflictCount']>) { return this.findingsRepo.confirmationConflictCount(...args) }
  assertConfirmationEvidence(...args: Parameters<FindingsRepository['assertConfirmationEvidence']>) { return this.findingsRepo.assertConfirmationEvidence(...args) }
  enforceConfirmationEvidence(runId: string, findingId: string, cause: string): boolean {
    return this.findingsRepo.enforceConfirmationEvidence(runId, findingId, cause)
  }
  recordReplaySpecVerification(...args: Parameters<FindingsRepository['recordReplaySpecVerification']>) { return this.findingsRepo.recordReplaySpecVerification(...args) }
  recordRetestRun(...args: Parameters<FindingsRepository['recordRetestRun']>) { return this.findingsRepo.recordRetestRun(...args) }
  savePatchProposal(...args: Parameters<FindingsRepository['savePatchProposal']>) { return this.findingsRepo.savePatchProposal(...args) }
  listPatchProposals(...args: Parameters<FindingsRepository['listPatchProposals']>) { return this.findingsRepo.listPatchProposals(...args) }
  getPatchProposal(...args: Parameters<FindingsRepository['getPatchProposal']>) { return this.findingsRepo.getPatchProposal(...args) }
  listOpenProofGaps(...args: Parameters<FindingsRepository['listOpenProofGaps']>) { return this.findingsRepo.listOpenProofGaps(...args) }
  updateProposedFinding(...args: Parameters<FindingsRepository['updateProposedFinding']>) { return this.findingsRepo.updateProposedFinding(...args) }
  upsertCoverageEntry(...args: Parameters<FindingsRepository['upsertCoverageEntry']>) { return this.findingsRepo.upsertCoverageEntry(...args) }
  listCoverageEntries(...args: Parameters<FindingsRepository['listCoverageEntries']>) { return this.findingsRepo.listCoverageEntries(...args) }
  findDuplicateChainFinding(...args: Parameters<FindingsRepository['findDuplicateChainFinding']>) { return this.findingsRepo.findDuplicateChainFinding(...args) }
  upsertChainFinding(...args: Parameters<FindingsRepository['upsertChainFinding']>) { return this.findingsRepo.upsertChainFinding(...args) }
  upsertFindingRecord(...args: Parameters<FindingsRepository['upsertFindingRecord']>) { return this.findingsRepo.upsertFindingRecord(...args) }
  upsertEndpoint(...args: Parameters<FindingsRepository['upsertEndpoint']>) { return this.findingsRepo.upsertEndpoint(...args) }
  listEndpoints(...args: Parameters<FindingsRepository['listEndpoints']>) { return this.findingsRepo.listEndpoints(...args) }
  updateEndpointCoverage(...args: Parameters<FindingsRepository['updateEndpointCoverage']>) { return this.findingsRepo.updateEndpointCoverage(...args) }
  upsertEndpointParam(...args: Parameters<FindingsRepository['upsertEndpointParam']>) { return this.findingsRepo.upsertEndpointParam(...args) }
  listEndpointParams(...args: Parameters<FindingsRepository['listEndpointParams']>) { return this.findingsRepo.listEndpointParams(...args) }
  recordApiDependency(...args: Parameters<FindingsRepository['recordApiDependency']>) { return this.findingsRepo.recordApiDependency(...args) }
  listApiDependencies(...args: Parameters<FindingsRepository['listApiDependencies']>) { return this.findingsRepo.listApiDependencies(...args) }
  recordResourceSample(...args: Parameters<FindingsRepository['recordResourceSample']>) { return this.findingsRepo.recordResourceSample(...args) }
  listResourceSamples(...args: Parameters<FindingsRepository['listResourceSamples']>) { return this.findingsRepo.listResourceSamples(...args) }
  trackExchangeResources(...args: Parameters<FindingsRepository['trackExchangeResources']>) { return this.findingsRepo.trackExchangeResources(...args) }
  noteEndpointProbe(...args: Parameters<FindingsRepository['noteEndpointProbe']>) { return this.findingsRepo.noteEndpointProbe(...args) }
  insertSecondOrderCanary(...args: Parameters<FindingsRepository['insertSecondOrderCanary']>) { return this.findingsRepo.insertSecondOrderCanary(...args) }
  insertBenchmarkRun(...args: Parameters<FindingsRepository['insertBenchmarkRun']>) { return this.findingsRepo.insertBenchmarkRun(...args) }
  listBenchmarkRuns(...args: Parameters<FindingsRepository['listBenchmarkRuns']>) { return this.findingsRepo.listBenchmarkRuns(...args) }
  getLatestBenchmarkRun(...args: Parameters<FindingsRepository['getLatestBenchmarkRun']>) { return this.findingsRepo.getLatestBenchmarkRun(...args) }

  /** Deterministically purge expired exchanges, artifacts, and temp files according to `policy`. */
  purgeArtifactsByTtl(policy: ArtifactTtlPurgeRequest): ArtifactTtlPurgeResult {
    return purgeExpiredArtifacts(this, policy)
  }
}

export type StoreRunDetail = ReturnType<Store['runDetail']>

const STORE_SINGLETON_SYMBOL = Symbol.for('kovo.storeSingleton')

function getStoreRegistry(): Map<string, Store> {
  const g = globalThis as Record<symbol, Map<string, Store> | undefined>
  let registry = g[STORE_SINGLETON_SYMBOL]
  if (!registry) {
    registry = new Map<string, Store>()
    g[STORE_SINGLETON_SYMBOL] = registry
  }
  return registry
}

export function store() {
  const dir = resolve(dataDirectory())
  const registry = getStoreRegistry()
  let existing = registry.get(dir)
  if (!existing) {
    existing = new Store(dir)
    registry.set(dir, existing)
  }
  return existing
}

registerDefaultStoreAccessor(store)

declare module './core/ports/storage-boundary-ports.ts' {
  interface StorageBoundaryTypeRegistry {
    store: Store
  }
}
