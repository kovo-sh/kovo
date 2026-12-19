/**
 * Additive sidecar table holding the `PersistedProveArtifact` of a confirmed `coding-prove` finding.
 *
 * Lazy and backward compatible (`CREATE TABLE IF NOT EXISTS` on first use, like the funnel-ledger tables): the
 * `findings` table, its promoted columns and confirmation triggers are untouched, and a historical finding simply
 * has no row (`loadFindingProveArtifact` -> `null`). Rows cascade with their run.
 *
 * Storage holds the canonical JSON opaquely (layer rule: storage never imports `verify/**`); the schema, its
 * serializer and fail-closed validator live in `verify/coding-prove/prove-artifact.ts`, which every reader runs.
 * Custody is enforced here too: every blob is structurally re-redacted before the INSERT (a no-op on the
 * serializer's already-scrubbed JSON; a caller bypassing it can never land a plaintext credential, and a script it
 * scrubs fails the artifact's seal at load instead of replaying).
 */
import type { DatabaseSync } from 'node:sqlite'
import { redactJsonValue } from '../../redact.ts'

/** One stored artifact: the canonical JSON its `verify/coding-prove` serializer produced. */
export interface FindingProveArtifactRow {
  readonly version: number
  readonly artifactJson: string
  /** Epoch ms. */
  readonly createdAt: number
}

const FINDING_PROVE_ARTIFACTS_DDL = `
  CREATE TABLE IF NOT EXISTS finding_prove_artifacts (
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    finding_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    artifact_json TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (run_id, finding_id)
  );`

const readyClients = new WeakSet<DatabaseSync>()

function ensureSchema(client: DatabaseSync): void {
  if (readyClients.has(client)) return
  client.exec(FINDING_PROVE_ARTIFACTS_DDL)
  readyClients.add(client)
}

/** The blob as persisted: canonical JSON re-serialized after the structural secret redaction (non-JSON throws). */
function custodyScrubbedArtifactJson(artifactJson: string): string {
  return JSON.stringify(redactJsonValue(JSON.parse(artifactJson) as unknown))
}

/** Upsert (re-confirmation of the same finding replaces its artifact with the latest confirming script). */
export function recordFindingProveArtifact(
  client: DatabaseSync,
  runId: string,
  findingId: string,
  row: FindingProveArtifactRow,
): void {
  ensureSchema(client)
  client
    .prepare(
      `INSERT INTO finding_prove_artifacts (run_id, finding_id, version, artifact_json, created_at)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT (run_id, finding_id) DO UPDATE SET
         version = excluded.version, artifact_json = excluded.artifact_json, created_at = excluded.created_at`,
    )
    .run(
      runId,
      findingId,
      row.version,
      custodyScrubbedArtifactJson(row.artifactJson),
      row.createdAt,
    )
}

/** The finding's stored artifact row, `null` for a finding without one (every historical record). */
export function loadFindingProveArtifact(
  client: DatabaseSync,
  runId: string,
  findingId: string,
): FindingProveArtifactRow | null {
  ensureSchema(client)
  const row = client
    .prepare(
      `SELECT version, artifact_json AS artifactJson, created_at AS createdAt
       FROM finding_prove_artifacts WHERE run_id = ? AND finding_id = ?`,
    )
    .get(runId, findingId) as Record<string, unknown> | undefined
  if (!row) return null
  const { version, artifactJson, createdAt } = row
  if (
    typeof version !== 'number' ||
    typeof artifactJson !== 'string' ||
    typeof createdAt !== 'number'
  ) {
    throw new Error(`finding_prove_artifacts row for ${findingId} is malformed`)
  }
  return { version, artifactJson, createdAt }
}

/**
 * Move a merged-away finding's artifact onto the canonical row it was deduplicated into. When both ids hold one,
 * the later confirmation wins (same rule as `recordFindingProveArtifact`); the source row never survives the merge.
 */
export function rekeyFindingProveArtifact(
  client: DatabaseSync,
  runId: string,
  fromFindingId: string,
  toFindingId: string,
): void {
  if (fromFindingId === toFindingId) return
  ensureSchema(client)
  client
    .prepare(
      `INSERT INTO finding_prove_artifacts (run_id, finding_id, version, artifact_json, created_at)
       SELECT run_id, ?, version, artifact_json, created_at FROM finding_prove_artifacts
       WHERE run_id = ? AND finding_id = ?
       ON CONFLICT (run_id, finding_id) DO UPDATE SET
         version = excluded.version, artifact_json = excluded.artifact_json, created_at = excluded.created_at
       WHERE excluded.created_at > finding_prove_artifacts.created_at`,
    )
    .run(toFindingId, runId, fromFindingId)
  client
    .prepare('DELETE FROM finding_prove_artifacts WHERE run_id = ? AND finding_id = ?')
    .run(runId, fromFindingId)
}
