import {
  DEFAULT_APPROVAL_LEASE_TTL_MS,
  DEFAULT_HOST_LEASE_MAX_USES,
  DEFAULT_ROUTE_LEASE_MAX_USES,
  HOST_NONDESTRUCTIVE_LEASE_METHOD,
  HOST_NONDESTRUCTIVE_LEASE_PATTERN,
} from '../../domain.ts'
import { initCapabilityLedgerSchema } from '../capability-ledger.ts'
import { FindingCodec } from '../core/dedup/finding-codec.ts'
import { SOURCE_EVIDENCED_FINDINGS_DDL } from './schema-source-evidence.ts'
import { widenSourceEvidenceIntake } from './store-facade-migrations-source-evidence.ts'
import {
  BOARD_MESSAGE_SOURCE_LEAD_COLUMNS,
  CORE_SCHEMA_MIGRATION,
  POLICY_CORROBORATED_ASSESSMENTS_DDL,
  POLICY_CORROBORATED_TIER_COLUMNS,
  VERIFICATION_LEADS_DDL,
} from './store-facade-migrations-core.ts'
import { STORE_MIGRATIONS_V2_TO_V5 } from './store-facade-migrations-early.ts'
import { EVENTS_KIND_INDEX_MIGRATION } from './store-facade-migrations-events-kind-index.ts'
import { RUN_LLM_COSTS_MIGRATION } from './store-facade-migrations-llm-costs.ts'
import { MVP_CLEANUP_MIGRATION } from './store-facade-migrations-mvp-cleanup.ts'
import { PARKED_APPROVALS_MIGRATION } from './store-facade-migrations-parked-approvals.ts'
import { PATCH_TRIAL_JOB_MIGRATION } from './store-facade-migrations-patch-trial.ts'
import { STEPS_AND_PATCHES_MIGRATION } from './store-facade-migrations-steps-and-patches.ts'
import { UNFINISHED_CHECKS_MIGRATION } from './store-facade-migrations-unfinished-checks.ts'
import { EXCHANGE_RESPONSE_EXTENT_MIGRATION } from './store-facade-migrations-exchange-extent.ts'
import { FINDING_FINGERPRINT_WORDS_MIGRATION } from './store-facade-migrations-fingerprints.ts'
import { MODEL_PROVIDERS_MIGRATION } from './store-facade-migrations-providers.ts'
import { installTeamAuthTables } from './store-facade-migrations-team.ts'
import { installRunSessionEpoch } from './store-run-session-epoch.ts'
import { installRunPersonaKeyring } from './store-run-persona-keyring.ts'
import { installPromotedFindingSyncTriggers } from './store-facade-schema.ts'
import type { MigrationContext, MigrationStep } from './store-session.ts'

/**
 * Store-owned hooks injected into the ordered migrations. The fail-closed confirmation-evidence
 * trigger installer stays authoritative in `src/server/store.ts` (worker-gate wiring invariant).
 */
export interface StoreMigrationHooks {
  readonly installConfirmationGuards: (ctx: MigrationContext) => void
}

/** Migration v6: findings provenance + confirmation guards. */
function findingsProvenanceAndGuardsMigration({
  installConfirmationGuards,
}: StoreMigrationHooks): MigrationStep {
  return {
    version: 6,
    name: 'v6_findings_provenance_and_guards',
    up(ctx) {
      if (ctx.tableExists('findings')) {
        // Data backfill BEFORE constraints: normalize legacy static_verified + confirmed rows
        // before attaching verification_class CHECK constraints so older DBs never wedge on upgrade.
        ctx.client.exec(`
          UPDATE findings
          SET finding = json_set(finding, '$.status', 'static_verified')
          WHERE verification_tier = 'static_verified'
            AND json_extract(finding, '$.status') = 'confirmed';
        `)
        ctx.ensureColumn(
          'findings',
          'provenance',
          "TEXT NOT NULL DEFAULT 'agent_only' CHECK (provenance IN ('floor', 'agent_only', 'chain_from_floor'))",
        )
        ctx.ensureColumn('findings', 'parent_finding_ids', 'TEXT')
        ctx.ensureColumn(
          'findings',
          'verification_class',
          "TEXT NOT NULL DEFAULT 'runtime_confirmed' CHECK (verification_class IN ('runtime_confirmed', 'pending_oob', 'static_advisory', 'open_proof_gap', 'dismissed')) " +
            "CHECK (json_extract(finding, '$.status') <> 'confirmed' OR verification_class = 'runtime_confirmed') " +
            "CHECK (json_extract(finding, '$.status') <> 'confirmed' OR verification_tier IS NULL OR verification_tier <> 'static_verified')",
        )
        ctx.client.exec(`
          UPDATE findings
          SET verification_class = 'static_advisory'
          WHERE verification_class <> 'static_advisory'
            AND (json_extract(finding, '$.status') = 'static_verified' OR verification_tier = 'static_verified');

          UPDATE findings
          SET verification_class = 'dismissed'
          WHERE verification_class <> 'dismissed'
            AND json_extract(finding, '$.status') = 'dismissed';

          UPDATE findings
          SET verification_class = 'pending_oob'
          WHERE verification_class NOT IN ('pending_oob', 'dismissed')
            AND json_extract(finding, '$.status') IN ('pending', 'inconclusive')
            AND lower(coalesce(json_extract(finding, '$.runtimeProofGap'), '') || ' '
              || coalesce(json_extract(finding, '$.verification'), '') || ' '
              || coalesce(json_extract(finding, '$.reason'), '')) GLOB '*pending*oob*';

          UPDATE findings
          SET verification_class = 'open_proof_gap'
          WHERE verification_class = 'runtime_confirmed'
            AND json_extract(finding, '$.status') IN ('pending', 'inconclusive');
        `)
        if (ctx.tableExists('events')) {
          ctx.client.exec(`
            UPDATE findings
            SET provenance = 'floor'
            WHERE provenance = 'agent_only'
              AND EXISTS (
                SELECT 1 FROM events e
                WHERE e.run_id = findings.run_id
                  AND e.kind = 'deterministic_engine.confirmed'
                  AND json_extract(e.detail, '$.findingId') = findings.id
              );
          `)
        }
        ctx.client.exec(
          'CREATE INDEX IF NOT EXISTS findings_provenance ON findings (run_id, provenance);',
        )
      }
      installConfirmationGuards(ctx)
    },
  }
}

/** SQLite extended result code `SQLITE_CONSTRAINT_UNIQUE` (node:sqlite surfaces it on `errcode`). */
export const SQLITE_CONSTRAINT_UNIQUE = 2067

/**
 * Create a UNIQUE index that pre-v7 rows may already violate. Only the typed
 * `SQLITE_CONSTRAINT_UNIQUE` result with the index verifiably absent is tolerated (and surfaced as
 * a process warning); every other failure aborts the migration.
 */
function createUniqueIndexOverLegacyRows(
  ctx: MigrationContext,
  indexName: string,
  target: string,
): void {
  const exists = () =>
    ctx.client
      .prepare("SELECT 1 AS found FROM sqlite_master WHERE type = 'index' AND name = ?")
      .get(indexName) !== undefined
  if (exists()) return
  try {
    ctx.client.exec(`CREATE UNIQUE INDEX ${indexName} ON ${target};`)
  } catch (error) {
    if ((error as { errcode?: unknown }).errcode !== SQLITE_CONSTRAINT_UNIQUE || exists())
      throw error
    process.emitWarning(`Unique index ${indexName} skipped: legacy duplicate rows`, {
      code: 'KOVO_LEGACY_UNIQUE_INDEX_SKIPPED',
    })
  }
}

/** Migration v7: tenant isolation + append-only audit log. */
const TENANT_ISOLATION_AND_AUDIT_MIGRATION: MigrationStep = {
  version: 7,
  name: 'v7_tenant_isolation_and_audit',
  up(ctx) {
    ctx.ensureColumn('project_assets', 'include_subdomains', 'INTEGER NOT NULL DEFAULT 0')
    ctx.ensureColumn('projects', 'tenant_id', "TEXT NOT NULL DEFAULT 'default'")
    ctx.ensureColumn('runs', 'tenant_id', "TEXT NOT NULL DEFAULT 'default'")
    ctx.client.exec(`
        CREATE INDEX IF NOT EXISTS projects_tenant ON projects (tenant_id);
        CREATE INDEX IF NOT EXISTS runs_tenant ON runs (tenant_id);
        -- CRITICAL SAFETY INVARIANT: append-only audit log intentionally has NO foreign key and
        -- NO ON DELETE CASCADE so audit entries survive run and project deletion.
        CREATE TABLE IF NOT EXISTS tenant_audit_log (
          seq INTEGER PRIMARY KEY AUTOINCREMENT,
          id TEXT NOT NULL UNIQUE,
          tenant_id TEXT NOT NULL,
          run_id TEXT,
          actor TEXT NOT NULL,
          action TEXT NOT NULL,
          resource_kind TEXT NOT NULL,
          resource_id TEXT,
          outcome TEXT NOT NULL,
          detail TEXT NOT NULL,
          prev_hash TEXT NOT NULL,
          entry_hash TEXT NOT NULL,
          created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS tenant_audit_log_tenant ON tenant_audit_log (tenant_id, seq);
        CREATE TRIGGER IF NOT EXISTS tenant_audit_log_no_update
          BEFORE UPDATE ON tenant_audit_log
          BEGIN
            SELECT RAISE(ABORT, 'invariant.audit_log_append_only');
          END;
        CREATE TRIGGER IF NOT EXISTS tenant_audit_log_no_delete
          BEFORE DELETE ON tenant_audit_log
          BEGIN
            SELECT RAISE(ABORT, 'invariant.audit_log_append_only');
          END;
      `)
    createUniqueIndexOverLegacyRows(
      ctx,
      'tenant_audit_log_chain_unique',
      'tenant_audit_log (tenant_id, prev_hash)',
    )
    createUniqueIndexOverLegacyRows(ctx, 'chain_steps_run_seq', 'chain_steps (run_id, seq)')
  },
}

/** Migration v8: capability ledger. */
const CAPABILITY_LEDGER_MIGRATION: MigrationStep = {
  version: 8,
  name: 'v8_capability_ledger',
  up(ctx) {
    initCapabilityLedgerSchema(ctx.client)
    ctx.client.exec(`
        CREATE TRIGGER IF NOT EXISTS runs_after_delete_capability_ledger
          AFTER DELETE ON runs
          BEGIN
            DELETE FROM capability_causal_edges WHERE run_id = OLD.id;
            DELETE FROM capability_negative_edges WHERE run_id = OLD.id;
            DELETE FROM capability_nodes WHERE run_id = OLD.id;
          END;
      `)
  },
}

/** Migration v9: agent script proofs. */
const AGENT_SCRIPT_PROOFS_MIGRATION: MigrationStep = {
  version: 9,
  name: 'v9_agent_script_proofs',
  up(ctx) {
    ctx.ensureColumn('replay_specs', 'proof_kind', 'TEXT')
    ctx.ensureColumn('replay_specs', 'proof_verdict', 'TEXT')
    ctx.ensureColumn('replay_specs', 'proof_runtime', 'TEXT')
    ctx.ensureColumn('replay_specs', 'proof_script_sha256', 'TEXT')
    ctx.ensureColumn('replay_specs', 'proof_artifact_id', 'TEXT')
    ctx.ensureColumn('replay_specs', 'proof_receipt', 'TEXT')
    ctx.client.exec(
      'CREATE INDEX IF NOT EXISTS replay_specs_proof ON replay_specs (run_id, proof_kind);',
    )
  },
}

/** Migration v10: promoted finding columns + operations TTL. */
function promotedFindingColumnsMigration({
  installConfirmationGuards,
}: StoreMigrationHooks): MigrationStep {
  return {
    version: 10,
    name: 'v10_promoted_finding_columns_and_ops_ttl',
    up(ctx) {
      if (ctx.tableExists('operations')) {
        ctx.ensureColumn('operations', 'created_at', 'INTEGER NOT NULL DEFAULT 0')
        ctx.client
          .prepare('UPDATE operations SET created_at = ? WHERE created_at = 0')
          .run(Date.now())
        ctx.client.exec('CREATE INDEX IF NOT EXISTS operations_created ON operations (created_at);')
      }
      if (ctx.tableExists('findings')) {
        ctx.ensureColumn('findings', 'status', "TEXT NOT NULL DEFAULT 'pending'")
        ctx.ensureColumn('findings', 'severity', "TEXT NOT NULL DEFAULT 'medium'")
        ctx.ensureColumn('findings', 'cwe', 'TEXT')
        ctx.ensureColumn('findings', 'origin', "TEXT NOT NULL DEFAULT ''")
        ctx.ensureColumn('findings', 'triage_status', "TEXT NOT NULL DEFAULT 'open'")
        FindingCodec.backfillPromotedColumns(ctx.client)
        ctx.client.exec(`
          CREATE INDEX IF NOT EXISTS findings_run_verified
            ON findings (run_id, verification_class, superseded_by_finding_id);
          CREATE INDEX IF NOT EXISTS findings_run_status_severity
            ON findings (run_id, status, severity);
          CREATE INDEX IF NOT EXISTS findings_run_triage
            ON findings (run_id, triage_status);
          CREATE INDEX IF NOT EXISTS findings_run_origin_cwe
            ON findings (run_id, origin, cwe);
        `)
        installPromotedFindingSyncTriggers(ctx)
      }
      installConfirmationGuards(ctx)
    },
  }
}

/** Migration v11: bounded approval leases. */
const BOUNDED_APPROVAL_LEASES_MIGRATION: MigrationStep = {
  version: 11,
  name: 'v11_bounded_approval_leases',
  up(ctx) {
    if (!ctx.tableExists('approval_leases')) return
    ctx.ensureColumn(
      'approval_leases',
      'lease_scope',
      "TEXT NOT NULL DEFAULT 'route' CHECK (lease_scope IN ('route', 'prefix', 'host_nondestructive'))",
    )
    ctx.ensureColumn('approval_leases', 'max_uses', 'INTEGER')
    ctx.ensureColumn('approval_leases', 'cross_persona', 'INTEGER NOT NULL DEFAULT 0')

    // Conservative backfill (R2-09):
    // Only explicit host non-destructive sentinel rows map to 'host_nondestructive'.
    // Pre-migration rows — including legacy '/x/**'-shaped route_pattern rows — stay
    // conservatively typed as 'route' (NEVER widened into 'prefix').
    ctx.client
      .prepare(`
        UPDATE approval_leases
        SET lease_scope = 'host_nondestructive'
        WHERE lease_scope = 'route' AND upper(trim(method)) = ? AND trim(route_pattern) = ?
      `)
      .run(HOST_NONDESTRUCTIVE_LEASE_METHOD, HOST_NONDESTRUCTIVE_LEASE_PATTERN)

    // Backfill finite bounds onto any legacy leases missing expires_at or max_uses.
    ctx.client
      .prepare(`
        UPDATE approval_leases
        SET expires_at = created_at + ?
        WHERE expires_at IS NULL AND status = 'active'
      `)
      .run(DEFAULT_APPROVAL_LEASE_TTL_MS)
    ctx.client
      .prepare(`
        UPDATE approval_leases
        SET max_uses = CASE
          WHEN lease_scope = 'route' THEN ?
          ELSE ?
        END
        WHERE max_uses IS NULL
      `)
      .run(DEFAULT_ROUTE_LEASE_MAX_USES, DEFAULT_HOST_LEASE_MAX_USES)
  },
}

/** Migration v12: typed persona identity. */
const TYPED_PERSONA_IDENTITY_MIGRATION: MigrationStep = {
  version: 12,
  name: 'v12_typed_persona_identity',
  up(ctx) {
    if (!ctx.tableExists('personas')) return
    ctx.ensureColumn('personas', 'tenant_ref', 'TEXT')
    ctx.ensureColumn('personas', 'privilege', 'TEXT')
  },
}

/** Migration v13: per-run web-search opt-out. */
const RUN_ALLOW_WEB_SEARCH_MIGRATION: MigrationStep = {
  version: 13,
  name: 'v13_run_allow_web_search',
  up(ctx) {
    if (ctx.tableExists('runs'))
      ctx.ensureColumn('runs', 'allow_web_search', 'INTEGER NOT NULL DEFAULT 1')
  },
}

/**
 * Migration v14: drop the four always-empty artifact tables whose only writers were deleted
 * (bl-w5-3). Historical v1-v5 DDL still creates them; this forward step retires them.
 */
const DROP_DEAD_ARTIFACT_TABLES_MIGRATION: MigrationStep = {
  version: 14,
  name: 'v14_drop_dead_artifact_tables',
  up(ctx) {
    ctx.client.exec(`
      DROP TABLE IF EXISTS sast_runs;
      DROP TABLE IF EXISTS surface_probes;
      DROP TABLE IF EXISTS graph_digests;
      DROP TABLE IF EXISTS lab_telemetry;
    `)
  },
}

/**
 * Additive, idempotent tables / columns / triggers (`IF NOT EXISTS`) that every store open re-applies after the ordered
 * steps, so data dirs that were stamped at a `user_version` before these existed still gain them.
 *
 * Nothing new goes here. A new table or column is a numbered step in `buildStoreMigrations`: only a new number makes Kovo save the
 * copy that `kovo upgrade --back` puts back, and the Kovo from before refuses a column it does not know.
 * `tests/store-opens-old-database.test.ts` pins the columns of the newest form.
 */
export function applyAdditiveStoreTables(
  ctx: Pick<MigrationContext, 'client' | 'tableExists' | 'ensureColumn'>,
): void {
  if (ctx.tableExists('runs')) {
    ctx.ensureColumn('runs', 'reserved_usd', 'REAL NOT NULL DEFAULT 0')
    ctx.ensureColumn('runs', 'judging_usd', 'REAL NOT NULL DEFAULT 0')
    ctx.client.exec(VERIFICATION_LEADS_DDL)
    ctx.client.exec(POLICY_CORROBORATED_ASSESSMENTS_DDL)
    for (const [column, definition] of POLICY_CORROBORATED_TIER_COLUMNS)
      ctx.ensureColumn('policy_corroborated_assessments', column, definition)
    ctx.client.exec(SOURCE_EVIDENCED_FINDINGS_DDL)
    widenSourceEvidenceIntake(ctx.client)
  }
  if (ctx.tableExists('model_profiles')) {
    ctx.ensureColumn('model_profiles', 'provider_routing', 'TEXT')
    ctx.ensureColumn('model_profiles', 'retention', "TEXT NOT NULL DEFAULT 'none'")
    ctx.ensureColumn('model_profiles', 'region', "TEXT NOT NULL DEFAULT 'any'")
  }
  if (ctx.tableExists('board_messages'))
    for (const [column, definition] of BOARD_MESSAGE_SOURCE_LEAD_COLUMNS)
      ctx.ensureColumn('board_messages', column, definition)
  installRunSessionEpoch(ctx)
  installRunPersonaKeyring(ctx)
  installTeamAuthTables(ctx)
}

/**
 * Move S5 — Ordered transactional schema migrations (`v -> v+1`).
 * Each step runs atomically inside `BEGIN EXCLUSIVE` with data backfill executed BEFORE
 * constraints and `PRAGMA user_version` stamped inside the same transaction.
 */
export function buildStoreMigrations(hooks: StoreMigrationHooks): readonly MigrationStep[] {
  return [
    CORE_SCHEMA_MIGRATION,
    ...STORE_MIGRATIONS_V2_TO_V5,
    findingsProvenanceAndGuardsMigration(hooks),
    TENANT_ISOLATION_AND_AUDIT_MIGRATION,
    CAPABILITY_LEDGER_MIGRATION,
    AGENT_SCRIPT_PROOFS_MIGRATION,
    promotedFindingColumnsMigration(hooks),
    BOUNDED_APPROVAL_LEASES_MIGRATION,
    TYPED_PERSONA_IDENTITY_MIGRATION,
    RUN_ALLOW_WEB_SEARCH_MIGRATION,
    DROP_DEAD_ARTIFACT_TABLES_MIGRATION,
    MODEL_PROVIDERS_MIGRATION,
    FINDING_FINGERPRINT_WORDS_MIGRATION,
    EXCHANGE_RESPONSE_EXTENT_MIGRATION,
    EVENTS_KIND_INDEX_MIGRATION,
    PATCH_TRIAL_JOB_MIGRATION,
    STEPS_AND_PATCHES_MIGRATION,
    UNFINISHED_CHECKS_MIGRATION,
    MVP_CLEANUP_MIGRATION,
    RUN_LLM_COSTS_MIGRATION,
    PARKED_APPROVALS_MIGRATION,
  ]
}
