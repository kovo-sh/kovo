/**
 * External kill-switch snapshots: decode the 0600 JSON file payload and the SQLite rows into
 * `ExternalKillSwitchSnapshot`s, and merge snapshots monotonically by generation (`H-2`).
 */
import type { DatabaseSync } from 'node:sqlite'
import {
  emptyState,
  type ExternalKillSwitchSnapshot,
  type KillSwitchState,
  normalizeTenantId,
} from './kill-switch-state.ts'

/** The persisted trip fields of one scope entry (a JSON file entry or a SQLite row). */
type KillSwitchEntryFields = Pick<KillSwitchState, 'active' | 'reason' | 'trippedBy' | 'trippedAt'>

/** The single builder for an in-memory scope entry, shared by the file and DB decoders. */
function killSwitchEntry(
  f: KillSwitchEntryFields,
  tenantId: string | null,
  generation: number,
): KillSwitchState {
  return {
    active: f.active,
    reason: f.reason,
    trippedBy: f.trippedBy,
    trippedAt: f.trippedAt,
    tenantId,
    generation,
  }
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

const isOptionalString = (value: unknown): value is string | null | undefined =>
  value === undefined || value === null || typeof value === 'string'

const isOptionalNumber = (value: unknown): value is number | undefined =>
  value === undefined || (typeof value === 'number' && Number.isFinite(value))

const isNullableNumber = (value: unknown): value is number | null | undefined =>
  value === null || isOptionalNumber(value)

type FileEntry = KillSwitchEntryFields & {
  tenantId: string | null | undefined
  generation: number | undefined
}

/** One persisted file entry (the top-level slot or a `tenants[...]` value); `null` = malformed. */
function decodeFileEntry(raw: unknown): FileEntry | null {
  if (!isPlainObject(raw) || typeof raw.active !== 'boolean') return null
  const { reason, trippedBy, tenantId, trippedAt, generation } = raw
  if (!isOptionalString(reason) || !isOptionalString(trippedBy) || !isOptionalString(tenantId))
    return null
  if (!isNullableNumber(trippedAt) || !isOptionalNumber(generation)) return null
  return {
    active: raw.active,
    reason: reason ?? null,
    trippedBy: trippedBy ?? null,
    trippedAt: trippedAt ?? null,
    tenantId,
    generation,
  }
}

/**
 * Monotonic generation merge for a single scope (global or tenant) (`H-2`).
 * Higher `generation` always wins; equal generations fail closed (`active === true` wins).
 */
function mergeKillSwitchEntry(
  local: KillSwitchState | undefined,
  incoming: KillSwitchState,
): KillSwitchState {
  if (!local) return { ...incoming }
  if (incoming.generation > local.generation) return { ...incoming }
  if (incoming.generation < local.generation) return { ...local }
  if (incoming.active && !local.active) return { ...incoming }
  return { ...local }
}

export function mergeExternalSnapshots(
  base: ExternalKillSwitchSnapshot,
  incoming: ExternalKillSwitchSnapshot,
): ExternalKillSwitchSnapshot {
  const global = mergeKillSwitchEntry(base.global, { ...incoming.global, tenantId: null })
  const tenants = new Map<string, KillSwitchState>()
  let maxGen = Math.max(base.generation, incoming.generation, global.generation)
  for (const [tid, st] of base.tenants) {
    tenants.set(tid, { ...st, tenantId: tid })
    if (st.generation > maxGen) maxGen = st.generation
  }
  for (const [tid, st] of incoming.tenants) {
    const merged = mergeKillSwitchEntry(tenants.get(tid), { ...st, tenantId: tid })
    tenants.set(tid, merged)
    if (merged.generation > maxGen) maxGen = merged.generation
  }
  return { global, tenants, generation: maxGen }
}

/**
 * Validate and decode a parsed JSON backing-file payload in one pass. Every payload `persistExternal` writes
 * decodes; anything else is `'unreadable'` and callers must fail closed (SL-KS-04). `currentGeneration` is the
 * in-memory generation, used (+1) when the payload carries no generation.
 */
export function decodeFileSnapshotPayload(
  raw: unknown,
  currentGeneration: number,
): ExternalKillSwitchSnapshot | 'unreadable' {
  const top = decodeFileEntry(raw)
  if (!top || !isPlainObject(raw)) return 'unreadable'
  const { globalGeneration, tenants: rawTenants } = raw
  if (!isOptionalNumber(globalGeneration)) return 'unreadable'
  if (rawTenants !== undefined && !isPlainObject(rawTenants)) return 'unreadable'
  const topGen = top.generation ?? currentGeneration + 1
  const globalGen = globalGeneration ?? topGen
  const tenants = new Map<string, KillSwitchState>()
  let maxGen = Math.max(topGen, globalGen)
  for (const [rawKey, rawVal] of Object.entries(rawTenants ?? {})) {
    const entry = decodeFileEntry(rawVal)
    if (!entry) return 'unreadable'
    const key = normalizeTenantId(rawKey)
    if (!key) continue
    const generation = entry.generation ?? topGen
    tenants.set(key, killSwitchEntry(entry, key, generation))
    maxGen = Math.max(maxGen, generation)
  }
  const topTenant = normalizeTenantId(top.tenantId)
  // Backwards compatibility: legacy single-slot tenant file must not overwrite global state.
  if (topTenant && top.active) {
    if (!tenants.has(topTenant)) tenants.set(topTenant, killSwitchEntry(top, topTenant, topGen))
    return { global: emptyState(0), tenants, generation: maxGen }
  }
  return { global: killSwitchEntry(top, null, globalGen), tenants, generation: maxGen }
}

type KillSwitchRow = {
  active: number
  reason: string | null
  tripped_by: string | null
  tripped_at: number | null
  generation: number
}

const rowFields = (r: KillSwitchRow): KillSwitchEntryFields => ({
  active: r.active === 1,
  reason: r.reason,
  trippedBy: r.tripped_by,
  trippedAt: r.tripped_at,
})

/**
 * Outcome of reading the kill-switch rows. `absent` = readable tables with no rows; `unreadable` = the SELECT
 * threw (SQLITE_BUSY, closed/corrupt DB, missing table): callers MUST fail closed (SL-KS-04), exactly like an
 * unreadable backing file, and never treat the error as "no external state".
 */
export type KillSwitchDbRead =
  | { readonly kind: 'absent' }
  | { readonly kind: 'present'; readonly snapshot: ExternalKillSwitchSnapshot }
  | { readonly kind: 'unreadable'; readonly cause: unknown }

/** Read the global + per-tenant kill-switch rows from SQLite. */
export function readDbSnapshot(db: DatabaseSync): KillSwitchDbRead {
  let row: (KillSwitchRow & { tenant_id: string | null }) | undefined
  let tenantRows: Array<KillSwitchRow & { tenant_id: string }>
  try {
    row = db
      .prepare(
        'SELECT active, reason, tripped_by, tripped_at, tenant_id, generation FROM kill_switch_state WHERE id = 1',
      )
      .get() as (KillSwitchRow & { tenant_id: string | null }) | undefined
    tenantRows = db
      .prepare(
        'SELECT tenant_id, active, reason, tripped_by, tripped_at, generation FROM kill_switch_tenants',
      )
      .all() as Array<KillSwitchRow & { tenant_id: string }>
  } catch (cause) {
    return { kind: 'unreadable', cause }
  }
  if (!row && tenantRows.length === 0) return { kind: 'absent' }
  const tenants = new Map<string, KillSwitchState>()
  let maxGen = row?.generation ?? 0
  for (const tr of tenantRows) {
    const key = normalizeTenantId(tr.tenant_id)
    if (!key) continue
    if (tr.generation > maxGen) maxGen = tr.generation
    tenants.set(key, killSwitchEntry(rowFields(tr), key, tr.generation))
  }
  const legacyTenant = normalizeTenantId(row?.tenant_id)
  if (row && legacyTenant && row.active === 1) {
    if (!tenants.has(legacyTenant))
      tenants.set(legacyTenant, killSwitchEntry(rowFields(row), legacyTenant, row.generation))
    return { kind: 'present', snapshot: { global: emptyState(0), tenants, generation: maxGen } }
  }
  const global = row ? killSwitchEntry(rowFields(row), null, row.generation) : emptyState(0)
  return { kind: 'present', snapshot: { global, tenants, generation: maxGen } }
}
