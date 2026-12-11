/**
 * CapabilityLedger — v8 negative-edge memo backed by SQLite WAL.
 *
 * Enforces:
 * 1. Zero raw secrets in negative-edge keys / notes.
 * 2. Negative-edge 2-strike branch pruning & bounded `<= 2 KB` hop-checkpoint briefs.
 *
 * The `capability_nodes` / `capability_causal_edges` tables stay in the schema only because the
 * run-delete cascade still names them; the ledger API itself neither writes nor reads them.
 *
 * Facade over `storage/capability-ledger-*.ts` (vocabulary + types, brief helpers, row codecs, and
 * the read-side layer); this file keeps the connection, every SQLite write, and the brief finalizer.
 */
import { mkdirSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { scrubProofDraftPersonaCarryover } from './core/proof-draft-sanitize.ts'; import { redact, scanSecrets } from './redact.ts'
import {
  canonicalPreconditionKey, DERIVED_HANDLE_GLOBAL_RE, fail, NEGATIVE_REASON_SET,
} from './storage/capability-ledger-types.ts'
import type {
  CapabilityLedgerOptions, HopCheckpointBrief, HopProofDraft, NegativeEdge, NegativeEdgeReason,
  RecordNegativeEdgeInput,
} from './storage/capability-ledger-types.ts'
import {
  BRIEF_TRIM_STAGES, compactBriefScalars, compactSpineHops, EXTRA_SECRET_PATTERNS, sanitizeWorkflowNotebook,
  scrubNotebookItem, truncateUtf8Bytes,
} from './storage/capability-ledger-brief.ts'
import { dedupeStrings, reqEnum, reqStr, reqTimestamp } from './storage/capability-ledger-rows.ts'
import { CapabilityLedgerReadLayer } from './storage/capability-ledger-read-layer.ts'

export {
  CapabilityLedgerError, canonicalPreconditionKey, NEGATIVE_EDGE_REASONS,
} from './storage/capability-ledger-types.ts'
export type {
  CapabilityKind, CapabilityLedgerErrorCode, CapabilityLedgerOptions, CapabilitySurface, CausalEdgeBindingKind,
  CompactCheckpointHop, HopCheckpointBrief, HopCheckpointNextGoal, HopProofDraft, HopWorkflowNotebook, NegativeEdge,
  NegativeEdgeReason, RecordNegativeEdgeInput,
} from './storage/capability-ledger-types.ts'
export {
  sanitizeCheckpointHandleRef, sanitizeCheckpointText, sanitizeWorkflowNotebook, truncateBriefText,
} from './storage/capability-ledger-brief.ts'

export const DEFAULT_PRUNE_STRIKE_THRESHOLD = 2
export const DEFAULT_CHECKPOINT_BRIEF_MAX_BYTES = 2048

/** Sanitize + bound a `HopProofDraft`; returns `undefined` when nothing actionable remains. */
export function sanitizeProofDraft(draft?: HopProofDraft | null, options: { stripPersonaBindings?: boolean } = {}): HopProofDraft | undefined {
  if (!draft || typeof draft !== 'object') return undefined
  const cleanText = (v: string, maxLen: number) => scrubNotebookItem(scrubProofDraftPersonaCarryover(v, { stripControlArm: options.stripPersonaBindings }), maxLen)
  const list = (items: unknown, maxItems: number, maxLen: number): string[] => Array.isArray(items)
    ? [...new Set(items.map(v => cleanText(String(v ?? ''), maxLen)).filter(Boolean))].slice(0, maxItems) : []
  const rejectedBy = typeof draft.rejectedBy === 'string' ? cleanText(draft.rejectedBy, 120) : ''
  const missingEvidence = list(draft.missingEvidence, 6, 110)
  const orderedHops = Array.isArray(draft.orderedHops) ? draft.orderedHops.map(v => cleanText(String(v ?? ''), 88)).filter(Boolean).slice(0, 8) : []
  const scriptSkeleton = typeof draft.scriptSkeleton === 'string' ? draft.scriptSkeleton.split('\n').map(l => cleanText(l, 100)).filter(Boolean).join('\n').slice(0, 560) : ''
  if (!rejectedBy && !missingEvidence.length && !orderedHops.length && !scriptSkeleton) return undefined
  return { ...(rejectedBy ? { rejectedBy } : {}), ...(missingEvidence.length ? { missingEvidence } : {}), ...(orderedHops.length ? { orderedHops } : {}), ...(scriptSkeleton ? { scriptSkeleton } : {}) }
}

/**
 * Strictly bound a canonical `v8.hop_checkpoint.v1` brief to `<= maxBytes` UTF-8 (default 2 KB),
 * preserving the root-to-terminal verified hop spine (see `BRIEF_TRIM_STAGES`).
 */
export function finalizeHopCheckpointBrief(rawBrief: HopCheckpointBrief, maxBytes = DEFAULT_CHECKPOINT_BRIEF_MAX_BYTES): { brief: HopCheckpointBrief; checkpointJson: string; checkpointBytes: number } {
  const cap = Math.max(256, Math.min(DEFAULT_CHECKPOINT_BRIEF_MAX_BYTES, Math.floor(maxBytes)))
  const workflowNotebook = sanitizeWorkflowNotebook(rawBrief.workflowNotebook)
  const proofDraft = sanitizeProofDraft(rawBrief.proofDraft)
  const brief: HopCheckpointBrief = {
    ...rawBrief, schema: 'v8.hop_checkpoint.v1', verifiedHops: rawBrief.verifiedHops.map(h => ({ ...h })),
    capabilityHandles: [...rawBrief.capabilityHandles], nextGoal: { ...rawBrief.nextGoal },
    ...(rawBrief.prunedBranches ? { prunedBranches: rawBrief.prunedBranches.map(p => ({ ...p })) } : {}),
    ...(workflowNotebook ? { workflowNotebook } : {}), ...(proofDraft ? { proofDraft } : {}),
    doNotRediscover: true,
  }
  if (!workflowNotebook) delete brief.workflowNotebook
  if (!proofDraft) delete brief.proofDraft
  const measure = () => { const json = JSON.stringify(brief); return { json, bytes: Buffer.byteLength(json, 'utf8') } }
  let m = measure()
  if (m.bytes <= cap) return { brief, checkpointJson: m.json, checkpointBytes: m.bytes }
  brief.truncated = true
  for (const stage of BRIEF_TRIM_STAGES) {
    while (m.bytes > cap && stage(brief)) m = measure()
  }
  if (m.bytes > cap) { compactBriefScalars(brief); m = measure() }
  if (m.bytes > cap) { brief.nextGoal.goal = truncateUtf8Bytes(brief.nextGoal.goal, 12); brief.nextGoal.targetSurfaceKey = truncateUtf8Bytes(brief.nextGoal.targetSurfaceKey, 16); m = measure() }
  if (m.bytes > cap) compactSpineHops(brief, () => (m = measure()).bytes > cap)
  return { brief, checkpointJson: m.json, checkpointBytes: m.bytes }
}

function assertNoRawSecretsInString(text: string, fieldPath: string): void {
  if (!text) return
  const masked = text.replace(DERIVED_HANDLE_GLOBAL_RE, '[cap_handle]')
  const redactHits = scanSecrets(masked, { jsonPaths: false, maxMatches: 1 })
  if (redactHits.length > 0) fail('RAW_SECRET_REJECTED', `Raw secret (${redactHits[0]!.kind}) rejected in ${fieldPath}; use cap:hop_<id>:<slot> + SHA-256 digest.`)
  // Fail closed on every shape core redaction scrubs, not only the fingerprintable subset `scanSecrets` reports.
  if (redact(masked) !== masked)
    fail('RAW_SECRET_REJECTED', `Raw secret (redacted) rejected in ${fieldPath}; use cap:hop_<id>:<slot> + SHA-256 digest.`)
  for (const { kind, pattern } of EXTRA_SECRET_PATTERNS) {
    if (pattern.test(masked)) fail('RAW_SECRET_REJECTED', `Raw secret (${kind}) rejected in ${fieldPath}; use cap:hop_<id>:<slot> + SHA-256 digest.`)
  }
}

/** Idempotently initializes the v8 CapabilityLedger SQLite tables and indexes. */
export function initCapabilityLedgerSchema(db: DatabaseSync): void {
  db.exec(`
    CREATE TABLE IF NOT EXISTS capability_nodes (
      run_id TEXT NOT NULL DEFAULT 'default', cap_id TEXT NOT NULL, kind TEXT NOT NULL,
      promotion_status TEXT NOT NULL DEFAULT 'capability_only',
      terminal_impact_oracle_verified INTEGER NOT NULL DEFAULT 0,
      provenance TEXT NOT NULL, tenant_scope TEXT NOT NULL, actor_persona TEXT NOT NULL,
      service_origin TEXT NOT NULL, surface TEXT NOT NULL,
      temporal_state TEXT NOT NULL DEFAULT 'active', validity_ttl_ms INTEGER,
      parent_hop_receipt_ids_json TEXT NOT NULL DEFAULT '[]', artifact_digest TEXT NOT NULL,
      artifact_summary TEXT NOT NULL DEFAULT '', metadata_json TEXT NOT NULL DEFAULT '{}',
      created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL,
      PRIMARY KEY (run_id, cap_id),
      CHECK (promotion_status IN ('capability_only', 'terminal_eligible')),
      CHECK (kind NOT IN ('opaque_object_ref', 'policy_asymmetry', 'write_sink_handle') OR promotion_status = 'capability_only'),
      CHECK (promotion_status = 'capability_only' OR terminal_impact_oracle_verified = 1)
    );
    CREATE INDEX IF NOT EXISTS capability_nodes_run_kind ON capability_nodes (run_id, kind, temporal_state);
    CREATE INDEX IF NOT EXISTS capability_nodes_run_tenant_actor ON capability_nodes (run_id, tenant_scope, actor_persona);

    CREATE TABLE IF NOT EXISTS capability_causal_edges (
      run_id TEXT NOT NULL DEFAULT 'default', edge_id TEXT NOT NULL,
      precondition_cap_ids_json TEXT NOT NULL, actor_context_json TEXT NOT NULL,
      hop_receipt_id TEXT NOT NULL, edge_binding_kind TEXT NOT NULL,
      postcondition_cap_id TEXT, terminal_impact TEXT,
      source_timestamp_ms INTEGER NOT NULL, target_timestamp_ms INTEGER NOT NULL,
      binding_digest TEXT, metadata_json TEXT NOT NULL DEFAULT '{}', created_at_ms INTEGER NOT NULL,
      PRIMARY KEY (run_id, edge_id),
      CHECK (source_timestamp_ms <= target_timestamp_ms),
      CHECK (postcondition_cap_id IS NOT NULL OR terminal_impact IS NOT NULL),
      CHECK (edge_binding_kind IN ('value_binding', 'derived_crypto_binding', 'state_transition_binding', 'async_pivot_binding')),
      FOREIGN KEY (run_id, postcondition_cap_id) REFERENCES capability_nodes(run_id, cap_id)
    );
    CREATE INDEX IF NOT EXISTS capability_causal_edges_post ON capability_causal_edges (run_id, postcondition_cap_id);
    CREATE INDEX IF NOT EXISTS capability_causal_edges_hop ON capability_causal_edges (run_id, hop_receipt_id);

    CREATE TABLE IF NOT EXISTS capability_negative_edges (
      run_id TEXT NOT NULL DEFAULT 'default', precondition_key TEXT NOT NULL,
      precondition_cap_ids_json TEXT NOT NULL, target_surface_key TEXT NOT NULL,
      hypothesis_class TEXT NOT NULL, falsified_by_exchange_ids_json TEXT NOT NULL,
      reason TEXT NOT NULL, attempt_count INTEGER NOT NULL DEFAULT 1,
      pruned INTEGER NOT NULL DEFAULT 0, notes TEXT NOT NULL DEFAULT '',
      created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL,
      PRIMARY KEY (run_id, precondition_key, target_surface_key, hypothesis_class),
      CHECK (reason IN ('invariant_enforced_hardened', 'control_blocked_cleanly', 'decoy_guard_verified')),
      CHECK (attempt_count >= 1), CHECK (pruned IN (0, 1))
    );
    CREATE INDEX IF NOT EXISTS capability_negative_edges_pruned ON capability_negative_edges (run_id, pruned, target_surface_key);
  `)
}

export class CapabilityLedger extends CapabilityLedgerReadLayer {
  readonly db: DatabaseSync
  readonly runId: string
  readonly pruneStrikeThreshold: number
  private readonly ownsClient: boolean

  constructor(dbOrPath: DatabaseSync | string, options: CapabilityLedgerOptions = {}) {
    super()
    this.runId = reqStr(options.runId ?? 'default', 'runId')
    const threshold = options.pruneStrikeThreshold ?? DEFAULT_PRUNE_STRIKE_THRESHOLD
    if (!Number.isInteger(threshold) || threshold < 1) fail('INVALID_ARGUMENT', 'pruneStrikeThreshold must be an integer >= 1.')
    this.pruneStrikeThreshold = threshold

    if (typeof dbOrPath === 'string') {
      const target = reqStr(dbOrPath, 'dbPath')
      if (target !== ':memory:') mkdirSync(dirname(resolve(target)), { recursive: true, mode: 0o700 })
      this.db = new DatabaseSync(target, { timeout: 5000 })
      this.ownsClient = true
      if (target !== ':memory:') this.db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 5000;')
    } else {
      this.db = dbOrPath
      this.ownsClient = false
    }
    this.db.exec('PRAGMA foreign_keys = ON;')
    initCapabilityLedgerSchema(this.db)
  }

  close(): void { if (this.ownsClient) this.db.close() }

  recordNegativeEdge(input: RecordNegativeEdgeInput): NegativeEdge {
    const preconditionCapIds = dedupeStrings(input.preconditionCapIds, 'preconditionCapIds').sort()
    const preconditionKey = canonicalPreconditionKey(preconditionCapIds)
    const targetSurfaceKey = reqStr(input.targetSurfaceKey, 'targetSurfaceKey')
    const hypothesisClass = reqStr(input.hypothesisClass, 'hypothesisClass')
    const reason = reqEnum<NegativeEdgeReason>(input.reason, NEGATIVE_REASON_SET, 'reason')
    const exchangeIds = dedupeStrings(input.falsifiedByExchangeIds, 'falsifiedByExchangeIds')
    if (exchangeIds.length === 0) fail('INVALID_ARGUMENT', 'falsifiedByExchangeIds must be non-empty.')
    const notes = (input.notes ?? '').trim()
    assertNoRawSecretsInString(targetSurfaceKey, 'targetSurfaceKey')
    assertNoRawSecretsInString(hypothesisClass, 'hypothesisClass')
    assertNoRawSecretsInString(notes, 'notes')
    const ts = reqTimestamp(input.timestampMs ?? Date.now(), 'timestampMs')

    const existing = this.getNegativeEdge(preconditionCapIds, targetSurfaceKey, hypothesisClass)
    if (!existing) {
      const pruned = input.forcePrune === true || 1 >= this.pruneStrikeThreshold
      this.db.prepare(`
        INSERT INTO capability_negative_edges (
          run_id, precondition_key, precondition_cap_ids_json, target_surface_key,
          hypothesis_class, falsified_by_exchange_ids_json, reason, attempt_count,
          pruned, notes, created_at_ms, updated_at_ms
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)
      `).run(
        this.runId, preconditionKey, JSON.stringify(preconditionCapIds), targetSurfaceKey,
        hypothesisClass, JSON.stringify(exchangeIds), reason, pruned ? 1 : 0, notes, ts, ts,
      )
    } else {
      const nextCount = existing.attemptCount + 1
      const pruned = existing.pruned || input.forcePrune === true || nextCount >= this.pruneStrikeThreshold
      const merged = [...new Set([...existing.falsifiedByExchangeIds, ...exchangeIds])]
      this.db.prepare(`
        UPDATE capability_negative_edges
        SET falsified_by_exchange_ids_json = ?, reason = ?, attempt_count = ?, pruned = ?, notes = ?, updated_at_ms = ?
        WHERE run_id = ? AND precondition_key = ? AND target_surface_key = ? AND hypothesis_class = ?
      `).run(
        JSON.stringify(merged), reason, nextCount, pruned ? 1 : 0, notes || existing.notes, ts,
        this.runId, preconditionKey, targetSurfaceKey, hypothesisClass,
      )
    }
    return this.getNegativeEdge(preconditionCapIds, targetSurfaceKey, hypothesisClass)!
  }
}

