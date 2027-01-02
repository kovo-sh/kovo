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
import { isAcceptablePrimarySecretNeedle, looksLikeCookieHeaderString } from './vault-secret-needles.ts'
import { isRedactionCandidateHeader } from '../../core/http/credential-headers.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import type { NamedSecret } from '../../redact.ts'
import { registerRunDisposer } from '../../run-disposers.ts'

/** Disposal never throws, but a custody file it could not remove is reported: it still holds secrets. */
function removePersistedCustody(path: string): void {
  try { rmSync(path, { force: true }) } catch (err) {
    console.warn(JSON.stringify({ type: 'custody.persisted_file.left_on_disk', error: (err as Error).message }))
  }
}

export type PrincipalKind = 'configured_persona' | 'isolated_clone'

export interface Principal {
  principalId: string; kind: PrincipalKind; runId: string; handle: string; roleLabel: string
  tenantRef: string | null; privilege: PersonaPrivilege | null; privilegeClass: PersonaPrivilegeClassification
  configIndex: number; authKind: PersonaAuthKind | 'none'; originAllowlist: string[]; canaryMarkers: string[]
  harvestedIds: string[]; parentPrincipalId?: string
  sessionGeneration: number; expiresAtMs: number | null; active: boolean
}
export interface PrincipalCustodyStoreOptions { runId: string; vault?: DerivedCapabilityVault; persistDir?: string; vaultOptions?: Omit<DerivedCapabilityVaultOptions, 'runId'>; now?: () => number }
export interface RegisterIsolatedSessionInput {
  sessionKey: string; personaHandle: string; origin: string; headers: NonNullable<HeaderBag>
  /** What the login's own answer held beyond `headers`, such as a refresh token (`[]`: nothing, or already registered). */
  loginObserved: readonly NamedSecret[]
  mintedAt?: number; expiresAtMs?: number | null
}
export interface RegisterClonedPersonaInput {
  assignmentId: string; persona: ResolvedPersona; cloneId: string; generation?: number; rotatedCookies?: readonly string[]
  headersByOrigin?: Readonly<Record<string, NonNullable<HeaderBag>>>
}

interface CustodyInternals {
  readonly runId: string; readonly persistPath?: string | undefined
  readonly principals: Map<string, Principal>; readonly principalByHandle: Map<string, string>
  readonly scrubHistory: Map<string, ScrubRecord>
  /** Secret lists in use that must hold every later login too (`keepCurrent`). */
  readonly currentLists: Set<NamedSecret[]>
}
/**
 * Where a custodied value came from. The persona credential tiers (R4-H-2 primary floor vs R4-H-17 strict target
 * cookie gate) are decided only by the shared needle builder (`personaSecrets`); this store never re-tiers a persona
 * field, so a target-minted cookie value can never reach the floor-only gate.
 *  - `needle_builder`: emitted by the builder, already admitted under its tier; recorded verbatim (+ `Bearer `-stripped).
 *  - `persona_field`: a raw persona credential field, widened past the builder's shape gate only (fail-closed word
 *    chains on the derived gate). It inherits the builder's exclusions: cookie structure (its pair values belong to the
 *    builder's cookie tiers), the universal primary floor (`isScrubbableByGate`), and the declared persona identity,
 *    carried as a required member so no caller can record a persona field without it.
 *  - `harvested_header`: clone / isolated header maps and rotated `Set-Cookie` values; derived gate + cookie-pair split.
 */
type ScrubSource =
  | { readonly kind: 'needle_builder' }
  | { readonly kind: 'persona_field'; readonly exclusions: PersonaFieldExclusions }
  | { readonly kind: 'harvested_header' }
/** Builder non-secret exclusions for one persona: its declared identity labels (the builder's `finalize` filter). */
interface PersonaFieldExclusions { readonly declaredIdentity: ReadonlySet<string> }
const NEEDLE_BUILDER: ScrubSource = { kind: 'needle_builder' }
const HARVESTED_HEADER: ScrubSource = { kind: 'harvested_header' }
const personaFieldExclusions = (p: Pick<Principal, 'handle' | 'roleLabel'> & { tenantRef?: string | null }): PersonaFieldExclusions => ({
  declaredIdentity: new Set([p.handle, p.roleLabel, p.tenantRef].map(l => l?.trim()).filter((l): l is string => Boolean(l))),
})
/** Exact-scrub admission gate of one history entry: builder-admitted entries only re-check the scrub length floor. */
type ScrubGate = 'builder_admitted' | 'derived_shape'
interface ScrubRecord { readonly secret: NamedSecret; readonly gate: ScrubGate }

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

const assertNeverScrub = (value: never, what: string): never => { throw new Error(`Unknown scrub ${what}: ${String(value)}`) }

/**
 * Every builder tier implies the primary floor, so no gate admits below it: a host sentinel (`browser_session`) or JSON
 * literal never becomes an exact needle, whether recorded verbatim, `Bearer `-stripped, or as a persona-field widening.
 */
function isScrubbableByGate(value: string, gate: ScrubGate, minLength: number): boolean {
  if (!isAcceptablePrimarySecretNeedle(value)) return false
  switch (gate) {
    case 'builder_admitted': return value.trim().length >= Math.max(1, minLength)
    case 'derived_shape': return isScrubbableCapabilityValue(value, minLength)
    default: return assertNeverScrub(gate, 'gate')
  }
}

/** Record a custodied value (plus its `Bearer `-stripped and, for harvested headers, `name=value` pair value). */
function recordScrubVariants(state: CustodyInternals, rawValue: string, placeholder: string, source: ScrubSource): void {
  const trimmed = rawValue.trim()
  if (trimmed.length < 6) return
  let gate: ScrubGate, splitCookiePair: boolean, excluded: (v: string) => boolean
  switch (source.kind) {
    case 'needle_builder': gate = 'builder_admitted'; splitCookiePair = false; excluded = () => false; break
    case 'persona_field': {
      // R4-H-17: a persona cookie header (minted session, login history, browser-session secret) is tiered by the
      // builder; recording it here would let its target-chosen pair value become an exact needle.
      if (looksLikeCookieHeaderString(trimmed)) return
      // A declared identity label is published by design, never secret material (the builder's `finalize` filter).
      const { declaredIdentity } = source.exclusions
      gate = 'derived_shape'; splitCookiePair = false; excluded = v => declaredIdentity.has(v); break
    }
    case 'harvested_header': gate = 'derived_shape'; splitCookiePair = true; excluded = () => false; break
    default: return assertNeverScrub(source, 'source')
  }
  const remember = (v: string) => {
    if (excluded(v)) return
    const prior = state.scrubHistory.get(v)
    // First placeholder wins; a later builder sighting only upgrades the admission gate.
    if (prior && (prior.gate === 'builder_admitted' || gate === 'derived_shape')) return
    if (!isScrubbableByGate(v, gate, 6)) return
    const secret = prior?.secret ?? { value: v, placeholder }
    state.scrubHistory.set(v, { secret, gate })
    if (!prior) for (const list of state.currentLists) list.push(secret)
  }
  remember(trimmed)
  const bare = /^Bearer\s+(.+)$/i.exec(trimmed)?.[1]?.trim()
  if (bare && bare.length >= 6) remember(bare)
  const eq = trimmed.indexOf('=')
  if (splitCookiePair && eq > 0 && eq < trimmed.length - 1 && !trimmed.includes(';')) {
    const cookieVal = trimmed.slice(eq + 1).trim()
    if (cookieVal.length >= 8 && !cookieVal.includes('=')) recordScrubVariants(state, cookieVal, placeholder, source)
  }
}

function indexHeaderMapForPrincipal(state: CustodyInternals, handle: string, headers: NonNullable<HeaderBag>): void {
  for (const [k, v] of Object.entries(headers)) {
    if (typeof v !== 'string' || !v.trim()) continue
    const lower = k.toLowerCase()
    if (lower === 'cookie') {
      for (const pair of v.split(';')) {
        const eq = pair.indexOf('=')
        if (eq <= 0) continue
        const name = pair.slice(0, eq).trim(), val = pair.slice(eq + 1).trim()
        if (name && val.length >= 8) recordScrubVariants(state, val, `[redacted:principal:${handle}:cookie:${name}]`, HARVESTED_HEADER)
      }
    } else if (isRedactionCandidateHeader(lower)) {
      recordScrubVariants(state, v, `[redacted:principal:${handle}:${lower}]`, HARVESTED_HEADER)
    }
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
      currentLists: new Set(),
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
    // Tiers come only from the shared needle builder; raw fields only widen its shape gate, never its exclusions.
    const vaultNeedles = personaSecrets(new Map([[persona.handle, persona]]))
    for (const n of vaultNeedles) recordScrubVariants(state, n.value, n.placeholder, NEEDLE_BUILDER)
    const field: ScrubSource = { kind: 'persona_field', exclusions: personaFieldExclusions(persona) }
    const single = (value: string | undefined, placeholder: string) => {
      if (value) recordScrubVariants(state, value, placeholder, field)
    }
    single(persona.secret, `[redacted:persona:${persona.handle}]`)
    for (const prev of persona.secretHistory ?? []) single(prev, `[redacted:persona:${persona.handle}:history]`)
    single(persona.session?.value, `[redacted:persona:${persona.handle}:session]`)
    for (const tok of persona.session?.scrubTokens ?? []) single(tok, `[redacted:persona:${persona.handle}:scrub]`)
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
    const observed: ScrubSource = { kind: 'persona_field', exclusions: personaFieldExclusions(principal) }
    for (const { value, placeholder } of input.loginObserved) recordScrubVariants(state, value, placeholder, observed)
    return clonePrincipal(principal)
  }
  registerClonedPersona(input: RegisterClonedPersonaInput): Principal {
    const state = getState(this), p = input.persona
    const principal = upsertClonePrincipal(state, `clone:${input.assignmentId}:${p.handle}`, p.handle, {
      roleLabel: p.roleLabel, tenantRef: p.tenantRef, privilege: p.privilege, authKind: p.authKind,
      originAllowlist: p.originAllowlist, canaryMarkers: p.canaryMarkers, generation: input.generation, expiresAtMs: p.session?.expiresAt ?? null,
    })
    for (const n of personaSecrets(new Map([[p.handle, p]]))) recordScrubVariants(state, n.value, n.placeholder, NEEDLE_BUILDER)
    for (const hdrs of Object.values(input.headersByOrigin ?? {})) indexHeaderMapForPrincipal(state, p.handle, hdrs)
    for (const line of input.rotatedCookies ?? []) {
      const parsed = parseSetCookieLine(line)
      if (parsed) recordScrubVariants(state, parsed.value, `[redacted:clone:${p.handle}:cookie:${parsed.name}]`, HARVESTED_HEADER)
    }
    return clonePrincipal(principal)
  }
  recordRotatedCloneCookies(input: { assignmentId: string; personaHandle: string; setCookieLines: readonly string[]; generation?: number }): void {
    const state = getState(this), existing = state.principals.get(`clone:${input.assignmentId}:${input.personaHandle}`)
    if (existing) existing.sessionGeneration = input.generation ?? existing.sessionGeneration + 1
    for (const line of input.setCookieLines) {
      const parsed = parseSetCookieLine(line)
      if (!parsed) continue
      recordScrubVariants(state, parsed.value, `[redacted:clone:${input.personaHandle}:cookie:${parsed.name}]`, HARVESTED_HEADER)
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
    for (const { secret, gate } of getState(this).scrubHistory.values()) {
      if (!byValue.has(secret.value) && isScrubbableByGate(secret.value, gate, minLength)) byValue.set(secret.value, secret)
    }
    return [...byValue.values()]
  }
  /** A credential the app issued mid-run in place of `handle`'s own: a token, or the pairs of a cookie header. */
  recordAdoptedCredential(handle: string, credential: string): void {
    for (const part of credential.split(';'))
      recordScrubVariants(getState(this), part, `[redacted:principal:${handle}:adopted]`, HARVESTED_HEADER)
  }
  /** Adds the secrets of every login recorded from now on to `list`, in place, until the returned stop is called. */
  keepCurrent(list: NamedSecret[]): () => void {
    const { currentLists } = getState(this)
    currentLists.add(list)
    return () => void currentLists.delete(list)
  }
  dispose(): void {
    const state = getState(this)
    for (const meta of this.vault.list()) this.vault.revoke(meta.handle)
    state.principals.clear(); state.principalByHandle.clear(); state.scrubHistory.clear(); state.currentLists.clear()
    if (state.persistPath) removePersistedCustody(state.persistPath)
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
  if (diskPath) removePersistedCustody(diskPath)
  return Boolean(store)
}
export function mergeRunSecretsWithCustody(target: NamedSecret[], latestPersonaSecrets: readonly NamedSecret[], custody?: PrincipalCustodyStore | null): NamedSecret[] {
  const seen = new Set(target.map(s => `${s.placeholder}\0${s.value}`))
  const addAll = (items: readonly NamedSecret[]) => { for (const item of items) { const k = `${item.placeholder}\0${item.value}`; if (!seen.has(k)) { seen.add(k); target.push(item) } } }
  addAll(latestPersonaSecrets); if (custody) addAll(custody.scrubDescriptors())
  return target
}
registerRunDisposer('principal-custody:run-stores', runId => { disposePrincipalCustodyStore(runId) })
