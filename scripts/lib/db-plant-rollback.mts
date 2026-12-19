/**
 * `kovo-db-plant --auto --plant` post-plant re-login liveness and rollback.
 *
 * Planting writes the lab DB, so it can break the very sessions the scan is about to use (e.g. a planted row trips
 * an app invariant the login / current-user path reads). After the plant, every static persona whose declared
 * current-user readback (`--whoami-path`) the app answered `2xx` before the plant presents its credential again
 * (`readPersonaWhoami`, the same request). A persona the app answered `2xx` before but no longer does (non-`2xx`,
 * redirect, transport error) lost its session to the plant: every planted row of the run is deleted again
 * (`DbPlant.deletePlantedRows`: by primary key, only while its marker cell still holds one of the run's canaries for
 * that key, children before parents, then read back with the key gone), the bundle is written unchanged and the run
 * fails closed (exit 1).
 *
 * Bedrock: only a persona with a pre-plant `2xx` baseline can be judged (a login persona or a run without
 * `--whoami-path` has no declared authenticated readback, and is reported `unchecked`, never guessed). Raised
 * integer key counters are never lowered (upward-only, no existing row was written).
 */
import type { PersonaPlantedRow } from '../../src/domain/persona.ts'
import {
  createDbPlant,
  type DbConnection,
  type DbPlantedRowRef,
  type DbPlantExecutor,
} from '../../src/server/runtime/lab/db-plant.ts'
import {
  labDbConnections,
  type LabDbPlantStartupOutcome,
  type LabDbScope,
} from '../../src/server/runtime/lab/lab-db-plant-startup.ts'
import type { PersonaBundleEntry } from '../../src/server/runtime/lab/persona-bundle.ts'
import { redact } from '../../src/server/redact.ts'
import { readPersonaWhoami, type WhoamiOutcome, type WhoamiReadback } from './db-plant-whoami.mts'

/** One persona's post-plant liveness (secret-free). */
export type PostPlantLiveness =
  | { readonly handle: string; readonly kind: 'live' }
  | { readonly handle: string; readonly kind: 'lost'; readonly reason: string }
  | { readonly handle: string; readonly kind: 'unchecked' }

/** True when the app answered the readback `2xx` without a redirect (whatever its body held). */
const wireAccepted = (w: WhoamiOutcome): boolean =>
  w.kind === 'attested' || (w.kind === 'failed' && 'credential' in w)

/** Re-present every persona's credential to the declared readback after a plant that wrote rows (bundle order). */
export async function postPlantLiveness(
  entries: readonly PersonaBundleEntry[],
  readback: WhoamiReadback | null,
  before: readonly WhoamiOutcome[],
  rowsPlanted: number,
  signal: AbortSignal,
): Promise<PostPlantLiveness[]> {
  if (rowsPlanted === 0) return []
  const baseline = new Map(before.map(w => [w.handle, w]))
  const out: PostPlantLiveness[] = []
  for (const e of entries) {
    const prior = baseline.get(e.handle)
    if (readback === null || prior === undefined || !wireAccepted(prior)) {
      out.push({ handle: e.handle, kind: 'unchecked' })
      continue
    }
    const now = await readPersonaWhoami(e, readback, signal)
    out.push(
      wireAccepted(now)
        ? { handle: e.handle, kind: 'live' }
        : { handle: e.handle, kind: 'lost', reason: now.kind === 'failed' ? now.reason : now.kind },
    )
  }
  return out
}

/** The rollback of one run's planted rows. */
export type PlantRollback =
  | { readonly kind: 'rolled_back'; readonly rows: number }
  | { readonly kind: 'rollback_failed'; readonly detail: string }

const sameDatabase = (conn: DbConnection, engine: string, database: string): boolean =>
  conn.engine === engine && (conn.engine === 'sqlite' ? conn.file : conn.database) === database

/**
 * Delete every row `outcome` planted, database by database, in reverse plant order (a later wave's row references an
 * earlier one). Connections are re-discovered through the ONE lab discovery path (`labDbConnections`); a Postgres
 * database beyond the image's own is reached through its server's connection, as the plant reached it.
 */
export async function rollbackPlant(
  exec: DbPlantExecutor,
  scope: LabDbScope,
  outcome: Extract<LabDbPlantStartupOutcome, { kind: 'planted' }>,
  signal: AbortSignal,
): Promise<PlantRollback> {
  // Custody handles carry no database: a `[table, pk]` can repeat across the run's databases (one sequence floor base
  // per run, same-schema databases), each with its own canary. Every planted row is offered EVERY canary the run minted
  // for its key; canaries are unique, so a delete still removes only a row this run planted, and the read-back proves
  // the key gone (`deletePlantedRows`), never trusting one database's canary for another's row.
  const plaintextsOf = new Map<string, Set<string>>()
  for (const rows of outcome.plantedRowsByPersona.values())
    for (const r of rows as readonly PersonaPlantedRow[]) {
      const key = JSON.stringify([r.table, r.pk])
      plaintextsOf.set(key, (plaintextsOf.get(key) ?? new Set()).add(r.plaintext))
    }
  try {
    const found = await labDbConnections(exec, scope, signal)
    if (found.kind === 'skipped') return { kind: 'rollback_failed', detail: found.detail }
    let deleted = 0
    for (const db of outcome.databases) {
      const planted = db.rows.filter(r => r.status === 'planted')
      const rows: DbPlantedRowRef[] = planted.flatMap(r => {
        const plaintexts = plaintextsOf.get(JSON.stringify([r.table, r.pkValue]))
        if (plaintexts === undefined)
          throw new Error(`${r.table}: planted row has no custody handle`)
        return [...plaintexts].map(plaintext => ({
          table: r.table,
          pk: r.pkValue,
          column: r.col,
          plaintext,
        }))
      })
      if (rows.length === 0) continue
      const server = found.conns.find(
        c => c.container === db.container && (c.engine !== 'sqlite' || c.file === db.database),
      )
      const conn =
        found.conns.find(
          c => c.container === db.container && sameDatabase(c, db.engine, db.database),
        ) ??
        (server !== undefined && server.engine !== 'sqlite'
          ? { ...server, database: db.database }
          : undefined)
      if (conn === undefined)
        throw new Error(`${db.engine}@${db.container.slice(0, 12)}: no longer discovered`)
      await createDbPlant(conn, exec).deletePlantedRows(rows.reverse(), signal)
      deleted += planted.length
    }
    return { kind: 'rolled_back', rows: deleted }
  } catch (error) {
    signal.throwIfAborted()
    return {
      kind: 'rollback_failed',
      detail: error instanceof Error ? error.message : String(error),
    }
  }
}

/** The fail-closed stderr line of a post-plant re-login failure (handles and typed reasons only, never a secret). */
export function rollbackDiagnostic(
  liveness: readonly PostPlantLiveness[],
  rollback: PlantRollback,
): string {
  const lost = liveness.flatMap(l => (l.kind === 'lost' ? [`${l.handle} (${l.reason})`] : []))
  const undone =
    rollback.kind === 'rolled_back'
      ? `rolled back ${rollback.rows} planted row(s); the persona bundle is unchanged`
      : `ROLLBACK FAILED, the lab DB still holds planted rows: ${redact(rollback.detail)}`
  return `kovo-db-plant: post-plant re-login failed for ${lost.join(', ')}; ${undone}\n`
}
