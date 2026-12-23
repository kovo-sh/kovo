/**
 * Kill-switch state model: public state/option types, the typed trip error, and the
 * scope-normalization primitives shared by the in-memory switch and its external snapshots.
 */
import type { DatabaseSync } from 'node:sqlite'
import { hasModuleCopyBrand } from '../js/module-copy-brand.ts'

export interface KillSwitchState {
  active: boolean
  reason: string | null
  trippedBy: string | null
  trippedAt: number | null
  /** `null` means global (all tenants halted); non-null halts only that tenant. */
  tenantId: string | null
  generation: number
}

export interface KillSwitchTripInput {
  reason: string
  trippedBy?: string
  tenantId?: string | null
  now?: number
}

/**
 * SL-TX-05: DB backing port for the kill switch. The storage-layer `DbContext` satisfies it structurally, so the
 * kill switch never opens raw transactions (immediate lock, savepoint nesting, rollback, busy budget live there).
 */
export interface KillSwitchDbContext {
  readonly client: DatabaseSync
  write<T>(fn: (tx: { readonly client: DatabaseSync }) => T): T
}

export interface KillSwitchOptions {
  /** Optional path to an owner-only (0600) JSON backing file for cross-process trips. */
  filePath?: string
  /** Optional DB-backed persistence through the shared storage transaction owner (`DbContext`). */
  db?: KillSwitchDbContext
  /** Minimum interval between external file/DB polls when in-memory state is inactive (ms). Default 25 ms. */
  pollIntervalMs?: number
  /** Optional injectable clock for deterministic tests. */
  now?: () => number
}

const KILL_SWITCH_TRIPPED: unique symbol = Symbol.for('kovo.KillSwitchTrippedError')

export class KillSwitchTrippedError extends Error {
  static override [Symbol.hasInstance](value: unknown): value is KillSwitchTrippedError {
    return hasModuleCopyBrand(value, KILL_SWITCH_TRIPPED)
  }

  get [KILL_SWITCH_TRIPPED](): true {
    return true
  }

  readonly code = 'KILL_SWITCH_TRIPPED'
  readonly trippedAt: number
  readonly reason: string
  readonly tenantId: string | null

  constructor(state: KillSwitchState) {
    const scope = state.tenantId ? `tenant "${state.tenantId}"` : 'global'
    const reason = state.reason || 'Operator triggered emergency kill switch.'
    super(`Kill switch active (${scope}): ${reason}`)
    this.name = 'KillSwitchTrippedError'
    this.trippedAt = state.trippedAt ?? Date.now()
    this.reason = reason
    this.tenantId = state.tenantId
  }
}

export interface RegisteredController {
  controller: AbortController
  tenantId: string | null
}

/** The implicit single-tenant id; kill-switch scope for it is the global scope (`null`). */
const KILL_SWITCH_DEFAULT_TENANT_ID = 'default'

/**
 * Canonical kill-switch scope: blank/absent and the implicit `"default"` tenant both map to global (`null`), so a
 * trip/reset/status for `"default"` stops default-tenant runs (registered unscoped) and closes their SSE streams.
 */
export function normalizeTenantId(tenantId?: string | null): string | null {
  if (typeof tenantId !== 'string') return null
  const trimmed = tenantId.trim()
  if (trimmed.length === 0 || trimmed === KILL_SWITCH_DEFAULT_TENANT_ID) return null
  return trimmed
}

export function emptyState(generation = 0, tenantId: string | null = null): KillSwitchState {
  return {
    active: false,
    reason: null,
    trippedBy: null,
    trippedAt: null,
    tenantId,
    generation,
  }
}

export interface ExternalKillSwitchSnapshot {
  global: KillSwitchState
  tenants: Map<string, KillSwitchState>
  generation: number
}
