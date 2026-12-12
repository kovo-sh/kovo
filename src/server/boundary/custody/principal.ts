/**
 * Track C1: Unified Principal Custody Store.
 *
 * Composes `DerivedCapabilityVault` (single cryptographic sealing/HMAC/JWT source of truth) with
 * run-scoped `Principal` records, exact-value scrub history for every persona / isolated / cloned
 * credential it custodies (raw, `Bearer `-stripped, and cookie-pair values), and deterministic
 * run-scoped disposal.
 */
import { existsSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import type { PersonaAuthKind, PersonaPrivilege } from '../../../domain.ts'
import { DECLARED_EDITOR_RANK, classifyPersonaPrivilege, type PersonaPrivilegeClassification } from '../../persona-privilege.ts'
import {
  DerivedCapabilityVault, isScrubbableCapabilityValue, vaultScrubDescriptors, type DerivedCapabilityVaultOptions,
} from './derived.ts'
import { personaSecrets, type ResolvedPersona } from './vault.ts'
import { isRedactionCandidateHeader } from '../../core/http/credential-headers.ts'
import type { NamedSecret } from '../../redact.ts'
import { registerRunDisposer } from '../../run-disposers.ts'

export type PrincipalKind = 'configured_persona' | 'isolated_clone'

export interface Principal {
  principalId: string; kind: PrincipalKind; runId: string; handle: string; roleLabel: string
  tenantRef: string | null; privilege: PersonaPrivilege | null; privilegeClass: PersonaPrivilegeClassification
  configIndex: number; authKind: PersonaAuthKind | 'none'; originAllowlist: string[]; canaryMarkers: string[]
  harvestedIds: string[]; parentPrincipalId?: string
  sessionGeneration: number; expiresAtMs: number | null; active: boolean
}
export interface PrincipalCustodyStoreOptions { runId: string; vault?: DerivedCapabilityVault; persistDir?: string; vaultOptions?: Omit<DerivedCapabilityVaultOptions, 'runId'>; now?: () => number }
export interface RegisterIsolatedSessionInput { sessionKey: string; personaHandle: string; origin: string; headers: Record<string, string>; mintedAt?: number; expiresAtMs?: number | null }
export interface RegisterClonedPersonaInput { assignmentId: string; persona: ResolvedPersona; cloneId: string; generation?: number; rotatedCookies?: readonly string[]; headersByOrigin?: Readonly<Record<string, Record<string, string>>> }

interface CustodyInternals {
  readonly runId: string; readonly persistPath?: string | undefined
  readonly principals: Map<string, Principal>; readonly principalByHandle: Map<string, string>
  readonly scrubHistory: Map<string, NamedSecret>
}

const custodyInternals = new WeakMap<PrincipalCustodyStore, CustodyInternals>()
const custodyStoresByRun = new Map<string, PrincipalCustodyStore>()

const SAFE_ID_RE = /^[A-Za-z0-9._-]{1,128}$/
const EXPLICIT_PRIVILEGE_RANK: Record<PersonaPrivilege, { rank: number; tier: PersonaPrivilegeClassification['tier']; elevated: boolean }> = {
  viewer: { rank: 0, tier: 'low', elevated: false }, member: { rank: 1, tier: 'standard', elevated: false },
  editor: { rank: DECLARED_EDITOR_RANK, tier: 'standard', elevated: false },
  admin: { rank: 4, tier: 'elevated', elevated: true }, owner: { rank: 5, tier: 'elevated', elevated: true },
}
const safeCustodyRunId = (runId: string): string => SAFE_ID_RE.test(runId) ? runId : runId.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 128) || 'run'
const resolvePersistPath = (persistDir: string | undefined, safeId: string): string | undefined => persistDir && existsSync(persistDir) ? join(persistDir, 'capability-vaults', `${safeId}.json`) : undefined
const normalizeOriginSafe = (raw: string | undefined): string | null => {
  if (!raw) return null
  try { const u = new URL(raw); return u.protocol === 'http:' || u.protocol === 'https:' ? u.origin : null } catch { return null }
}
export function resolvePrivilegeClass(
  handle: string, roleLabel: string, explicit?: PersonaPrivilege | null, tenantRef?: string | null,
): PersonaPrivilegeClassification {
  const inferred = classifyPersonaPrivilege(handle, roleLabel, {
    ...(explicit !== undefined ? { privilege: explicit } : {}), ...(tenantRef !== undefined ? { tenantRef } : {}),
  }), mapped = explicit ? EXPLICIT_PRIVILEGE_RANK[explicit] : undefined
  if (!mapped) return inferred
  return { ...inferred, rank: mapped.rank, elevated: mapped.elevated, tier: inferred.revokedStale || inferred.multiTenant ? inferred.tier : mapped.tier }
}
const clonePrincipal = (p: Principal): Principal => ({
  ...p, privilegeClass: { ...p.privilegeClass, tenants: [...p.privilegeClass.tenants] }, originAllowlist: [...p.originAllowlist], canaryMarkers: [...p.canaryMarkers], harvestedIds: [...p.harvestedIds],
})
const getState = (store: PrincipalCustodyStore): CustodyInternals => { const s = custodyInternals.get(store); if (!s) throw new Error('Invalid PrincipalCustodyStore instance.'); return s }

/** Record a custodied secret (plus its `Bearer `-stripped and `name=value` cookie-pair value) into exact-scrub history. */
function recordScrubVariants(state: CustodyInternals, rawValue: string, placeholder: string): void {
  const trimmed = rawValue.trim()
  if (trimmed.length < 6) return
  const remember = (v: string) => {
    if (isScrubbableCapabilityValue(v, 6) && !state.scrubHistory.has(v)) state.scrubHistory.set(v, { value: v, placeholder })
  }
  remember(trimmed)
  const bare = /^Bearer\s+(.+)$/i.exec(trimmed)?.[1]?.trim()
  if (bare && bare.length >= 6) remember(bare)
  const eq = trimmed.indexOf('=')
  if (eq > 0 && eq < trimmed.length - 1 && !trimmed.includes(';')) {
    const cookieVal = trimmed.slice(eq + 1).trim()
    if (cookieVal.length >= 8 && !cookieVal.includes('=')) recordScrubVariants(state, cookieVal, placeholder)
  }
}

function indexHeaderMapForPrincipal(state: CustodyInternals, handle: string, headers: Readonly<Record<string, string>>): void {
  for (const [k, v] of Object.entries(headers)) {
    if (typeof v !== 'string' || !v.trim()) continue
    const lower = k.toLowerCase()
    if (lower === 'cookie') {
      for (const pair of v.split(';')) {
        const eq = pair.indexOf('=')
        if (eq <= 0) continue
        const name = pair.slice(0, eq).trim(), val = pair.slice(eq + 1).trim()
        if (name && val.length >= 8) recordScrubVariants(state, val, `[redacted:principal:${handle}:cookie:${name}]`)
      }
    } else if (isRedactionCandidateHeader(lower)) recordScrubVariants(state, v, `[redacted:principal:${handle}:${lower}]`)
  }
}

function parseSetCookieLine(line: string): { name: string; value: string } | null {
  const seg = line.split(';', 1)[0]?.trim()
  const eq = seg ? seg.indexOf('=') : -1
  if (!seg || eq <= 0) return null
  const name = seg.slice(0, eq).trim(), value = seg.slice(eq + 1).trim()
  return name && value ? { name, value } : null
}

function upsertClonePrincipal(
  state: CustodyInternals, principalId: string, handle: string,
  opts: {
    roleLabel?: string | undefined; tenantRef?: string | null | undefined; privilege?: PersonaPrivilege | null | undefined
    authKind?: PersonaAuthKind
    originAllowlist: readonly string[]; canaryMarkers?: readonly string[]; generation?: number | undefined; expiresAtMs?: number | null
  },
): Principal {
  const parentId = state.principalByHandle.get(handle)
  const parent = parentId ? state.principals.get(parentId) : undefined
  const existing = state.principals.get(principalId)
  const origins = new Set<string>([...(parent?.originAllowlist ?? []), ...(existing?.originAllowlist ?? []), ...opts.originAllowlist])
  const roleLabel = opts.roleLabel ?? parent?.roleLabel ?? handle
  const privilege = opts.privilege ?? parent?.privilege ?? null
  const principal: Principal = {
    principalId, kind: 'isolated_clone', runId: state.runId, handle, roleLabel,
    tenantRef: opts.tenantRef ?? parent?.tenantRef ?? null, privilege,
    privilegeClass: parent ? { ...parent.privilegeClass, tenants: [...parent.privilegeClass.tenants] } : resolvePrivilegeClass(handle, roleLabel, privilege, opts.tenantRef ?? null),
    configIndex: parent?.configIndex ?? state.principals.size, authKind: opts.authKind ?? parent?.authKind ?? 'header',
    originAllowlist: [...origins], canaryMarkers: [...(opts.canaryMarkers ?? parent?.canaryMarkers ?? [])],
    harvestedIds: existing ? [...existing.harvestedIds] : [], ...(parent ? { parentPrincipalId: parent.principalId } : {}),
    sessionGeneration: opts.generation ?? ((existing?.sessionGeneration ?? 0) + 1),
    expiresAtMs: opts.expiresAtMs ?? null, active: true,
  }
  state.principals.set(principalId, principal)
  return principal
}

export class PrincipalCustodyStore {
  readonly runId: string
  readonly vault: DerivedCapabilityVault

  constructor(options: PrincipalCustodyStoreOptions) {
    const safeRunId = safeCustodyRunId(options.runId)
    const persistPath = options.vaultOptions?.persistPath ?? resolvePersistPath(options.persistDir, safeRunId)
    const now = options.now ?? Date.now
    const vault = options.vault ?? new DerivedCapabilityVault({
      runId: safeRunId, now, ...(options.vaultOptions ?? {}), ...(persistPath ? { persistPath } : {}),
    })
    this.runId = options.runId
    this.vault = vault
    custodyInternals.set(this, {
      runId: options.runId, persistPath, principals: new Map(), principalByHandle: new Map(), scrubHistory: new Map(),
    })
  }

  registerPersona(persona: ResolvedPersona, configIndex?: number): Principal {
    const state = getState(this), principalId = `persona:${persona.handle}`, existing = state.principals.get(principalId)
    const principal: Principal = {
      principalId, kind: 'configured_persona', runId: state.runId, handle: persona.handle,
      roleLabel: persona.roleLabel, tenantRef: persona.tenantRef ?? null, privilege: persona.privilege ?? null,
      privilegeClass: resolvePrivilegeClass(persona.handle, persona.roleLabel, persona.privilege, persona.tenantRef),
      configIndex: configIndex ?? existing?.configIndex ?? state.principals.size, authKind: persona.authKind,
      originAllowlist: [...persona.originAllowlist], canaryMarkers: [...persona.canaryMarkers],
      harvestedIds: existing ? [...existing.harvestedIds] : [],
      sessionGeneration: persona.session?.generation ?? (existing ? existing.sessionGeneration + 1 : 1),
      expiresAtMs: persona.session?.expiresAt ?? null, active: true,
    }
    state.principals.set(principalId, principal)
    state.principalByHandle.set(persona.handle, principalId)
    for (const n of personaSecrets(new Map([[persona.handle, persona]]))) recordScrubVariants(state, n.value, n.placeholder)
    if (persona.secret) recordScrubVariants(state, persona.secret, `[redacted:persona:${persona.handle}]`)
    for (const prev of persona.secretHistory ?? []) recordScrubVariants(state, prev, `[redacted:persona:${persona.handle}:history]`)
    if (persona.session?.value) recordScrubVariants(state, persona.session.value, `[redacted:persona:${persona.handle}:session]`)
    for (const tok of persona.session?.scrubTokens ?? []) recordScrubVariants(state, tok, `[redacted:persona:${persona.handle}:scrub]`)
    return clonePrincipal(principal)
  }

  registerPersonas(resolved: ReadonlyMap<string, ResolvedPersona>): Principal[] {
    const out: Principal[] = []
    let idx = 0
    for (const persona of resolved.values()) { out.push(this.registerPersona(persona, idx)); idx += 1 }
    return out
  }

  registerIsolatedSession(input: RegisterIsolatedSessionInput): Principal {
    const state = getState(this), normOrigin = normalizeOriginSafe(input.origin)
    const principal = upsertClonePrincipal(state, `iso:${input.sessionKey}:${input.personaHandle}`, input.personaHandle, { originAllowlist: normOrigin ? [normOrigin] : [], expiresAtMs: input.expiresAtMs ?? null })
    indexHeaderMapForPrincipal(state, input.personaHandle, input.headers)
    return clonePrincipal(principal)
  }
  registerClonedPersona(input: RegisterClonedPersonaInput): Principal {
    const state = getState(this), p = input.persona
    const principal = upsertClonePrincipal(state, `clone:${input.assignmentId}:${p.handle}`, p.handle, {
      roleLabel: p.roleLabel, tenantRef: p.tenantRef, privilege: p.privilege, authKind: p.authKind,
      originAllowlist: p.originAllowlist, canaryMarkers: p.canaryMarkers, generation: input.generation, expiresAtMs: p.session?.expiresAt ?? null,
    })
    for (const n of personaSecrets(new Map([[p.handle, p]]))) recordScrubVariants(state, n.value, n.placeholder)
    for (const hdrs of Object.values(input.headersByOrigin ?? {})) indexHeaderMapForPrincipal(state, p.handle, hdrs)
    for (const line of input.rotatedCookies ?? []) {
      const parsed = parseSetCookieLine(line)
      if (parsed) recordScrubVariants(state, parsed.value, `[redacted:clone:${p.handle}:cookie:${parsed.name}]`)
    }
    return clonePrincipal(principal)
  }
  recordRotatedCloneCookies(input: { assignmentId: string; personaHandle: string; setCookieLines: readonly string[]; generation?: number }): void {
    const state = getState(this), existing = state.principals.get(`clone:${input.assignmentId}:${input.personaHandle}`)
    if (existing) existing.sessionGeneration = input.generation ?? existing.sessionGeneration + 1
    for (const line of input.setCookieLines) {
      const parsed = parseSetCookieLine(line)
      if (parsed) recordScrubVariants(state, parsed.value, `[redacted:clone:${input.personaHandle}:cookie:${parsed.name}]`)
    }
  }
  getPrincipal(principalIdOrHandle: string): Principal | null {
    const state = getState(this)
    const hit = state.principals.get(principalIdOrHandle) ?? state.principals.get(state.principalByHandle.get(principalIdOrHandle) ?? '')
    return hit ? clonePrincipal(hit) : null
  }
  scrubDescriptors(minLength = 6): NamedSecret[] {
    const byValue = new Map<string, NamedSecret>()
    for (const item of vaultScrubDescriptors(this.vault, minLength)) byValue.set(item.value, item)
    for (const item of getState(this).scrubHistory.values()) if (!byValue.has(item.value) && isScrubbableCapabilityValue(item.value, minLength)) byValue.set(item.value, item)
    return [...byValue.values()]
  }
  dispose(): void {
    const state = getState(this)
    for (const meta of this.vault.list()) this.vault.revoke(meta.handle)
    state.principals.clear(); state.principalByHandle.clear(); state.scrubHistory.clear()
    if (state.persistPath) { try { rmSync(state.persistPath, { force: true }) } catch { /* ignore */ } }
  }
  toJSON(): { runId: string; principalCount: number; principals: Principal[] } {
    const s = getState(this)
    return { runId: s.runId, principalCount: s.principals.size, principals: [...s.principals.values()].map(clonePrincipal) }
  }
  [Symbol.for('nodejs.util.inspect.custom')](): string {
    const s = getState(this)
    return `PrincipalCustodyStore(runId=${s.runId}, principals=${s.principals.size})`
  }
}

export function getOrCreatePrincipalCustodyStore(runId: string, opts: Omit<PrincipalCustodyStoreOptions, 'runId'> = {}): PrincipalCustodyStore {
  const key = runId.trim() || '__default__'
  let store = custodyStoresByRun.get(key)
  if (!store) { store = new PrincipalCustodyStore({ ...opts, runId: key }); custodyStoresByRun.set(key, store) }
  return store
}
export function getPrincipalCustodyStore(runId: string): PrincipalCustodyStore | undefined { return custodyStoresByRun.get(runId.trim() || '__default__') }
export function disposePrincipalCustodyStore(runId: string, persistDir?: string): boolean {
  const key = runId.trim() || '__default__', store = custodyStoresByRun.get(key)
  custodyStoresByRun.delete(key)
  if (store) store.dispose()
  const diskPath = resolvePersistPath(persistDir, safeCustodyRunId(key))
  if (diskPath) { try { rmSync(diskPath, { force: true }) } catch { /* ignore */ } }
  return Boolean(store)
}
export function mergeRunSecretsWithCustody(target: NamedSecret[], latestPersonaSecrets: readonly NamedSecret[], custody?: PrincipalCustodyStore | null): NamedSecret[] {
  const seen = new Set(target.map(s => `${s.placeholder}\0${s.value}`))
  const addAll = (items: readonly NamedSecret[]) => { for (const item of items) { const k = `${item.placeholder}\0${item.value}`; if (!seen.has(k)) { seen.add(k); target.push(item) } } }
  addAll(latestPersonaSecrets); if (custody) addAll(custody.scrubDescriptors())
  return target
}
registerRunDisposer('principal-custody:run-stores', runId => { disposePrincipalCustodyStore(runId) })
