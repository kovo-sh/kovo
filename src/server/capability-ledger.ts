/**
 * v8 capability-ledger SQLite schema (`capability_nodes`, `capability_causal_edges`,
 * `capability_negative_edges`).
 *
 * The runtime ledger API retired with its last production consumer (the frontier scheduler); the
 * tables stay because store migrations create them and the run-delete cascade still names them.
 */
import type { DatabaseSync } from 'node:sqlite'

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
