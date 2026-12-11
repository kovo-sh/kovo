/** Layer-1 Derived Capability Custody (`cap:hop_<hopReceiptId>:<slot>`) (v8 M0). */
import { createHash, randomBytes } from 'node:crypto'
import { accessSync, chmodSync, constants, lstatSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'
import { isStaticRouteLiteral } from '../../core/url/static-route-literal.ts'
import type { NamedSecret } from '../../redact.ts'
import {
  DEFAULT_MAX_SEAL_ATTEMPTS, DEFAULT_MAX_VAULT_ENTRIES, HARD_MAX_SEAL_ATTEMPTS, HARD_MAX_VAULT_ENTRIES,
} from '../../run-safety-budgets.ts'
export type DerivedCapabilityHandle = `cap:hop_${string}:${string}`
export type DerivedSecretKind = 'bearer_token' | 'api_token' | 'cookie' | 'signed_url' | 'oidc_assertion' | 'signing_salt' | 'hmac_key' | 'jwt' | 'header_secret' | 'generic_secret'
export type DerivedCustodyErrorCode = 'INVALID_HANDLE' | 'UNKNOWN_HANDLE' | 'EXPIRED_HANDLE' | 'RUN_MISMATCH' | 'ORIGIN_NOT_ALLOWED' | 'INVALID_INPUT' | 'UNSAFE_HEADER' | 'PERSISTENCE_ERROR' | 'CAPACITY_EXCEEDED' | 'MONOTONIC_VIOLATION' | 'HANDLE_IMMUTABLE'
export class DerivedCustodyError extends Error {
  readonly code: DerivedCustodyErrorCode
  constructor(code: DerivedCustodyErrorCode, message: string) { super(message); this.name = 'DerivedCustodyError'; this.code = code }
}

export interface CapabilitySourceProvenance { sourceExchangeId?: string; sourcePersonaHandle?: string | null; sourceActorRoleLabel?: string | null; sourceActorRole?: string | null; sourceActorTenant?: string | null }
export interface DerivedCapabilityMeta {
  handle: DerivedCapabilityHandle; runId: string; hopReceiptId: string; slot: string; kind: DerivedSecretKind; sha256: string; sha256Prefix: string; createdAtMs: number; expiresAtMs: number | null
  derivedFromCapabilityId?: DerivedCapabilityHandle; defaultHeaderName?: string; defaultCookieName?: string; allowedOrigins?: readonly string[]
}
export interface DerivedCapabilityVaultOptions { runId: string; persistPath?: string; defaultTtlMs?: number | null; maxEntries?: number; maxSealAttempts?: number; now?: () => number }
export interface SealDerivedCapabilityInput { hopReceiptId: string; slot: string; rawValue: string; kind?: DerivedSecretKind
  ttlMs?: number | null | undefined; derivedFromCapabilityId?: DerivedCapabilityHandle; defaultHeaderName?: string
  defaultCookieName?: string; allowedOrigins?: readonly string[] | undefined; sourceProvenance?: CapabilitySourceProvenance }
export interface MatchedSealedHandle { handleId: DerivedCapabilityHandle; rawDigest: string }
export interface MatchSealedHandlesInput { runId?: string; targetOrigin?: string; parts: readonly string[]; minLength?: number }

const SAFE_ID_RE = /^[A-Za-z0-9._-]{1,128}$/, SAFE_SLOT_RE = /^[A-Za-z0-9._-]{1,64}$/
const HANDLE_RE = /^cap:hop_([A-Za-z0-9._-]{1,128}):([A-Za-z0-9._-]{1,64})$/
const MAX_SECRET_BYTES = 32_768, DEFAULT_AUTOBIND_MIN_LENGTH = 8
const MIN_SCRUB_LENGTH = 6
const TRIVIAL_AUTOBIND_VALUES = new Set(['undefined','approved','accepted','rejected','completed','complete','processing','succeeded','disabled','password','username','anonymous','localhost','application/json','text/plain','text/html','authorization','content-type','connection','keep-alive','transfer-encoding','not_found','internal_error','forbidden','unauthorized','bad_request','placeholder','default_value','readonly','readwrite','status','active','public','failed','errors','result','object','string','number','delete','create','update','cancel','submit','search','header','cookie','bearer','tokens','secret','health','method','origin','target','client','server','system','normal','medium','simple','custom','strict','legacy','verify','access','denied','closed','opened','paused','queued','pending','success','warning','message','payload','request','headers','cookies','session','account','profile','default','enabled','unknown','invalid','missing','timeout','aborted','allowed','blocked','content','charset','options','connect','upgrade','expires','max-age','boolean','nullish','integer','version','referer','refresh'])
export function isScrubbableCapabilityValue(rawValue: string, minLength = MIN_SCRUB_LENGTH): boolean {
  const floor = Math.max(1, minLength), trimmed = rawValue.trim()
  if (!trimmed || rawValue.length < floor || trimmed.length < floor || /^(.)\1+$/.test(trimmed) || TRIVIAL_AUTOBIND_VALUES.has(trimmed.toLowerCase()) || isStaticRouteLiteral(trimmed)) return false // C9-A: a static endpoint route is public structure, never scrubbed into a hop route
  return !(trimmed.length < 8 && new Set(trimmed).size < 3)
}
function assertCustody(cond: unknown, code: DerivedCustodyErrorCode, msg: string): asserts cond { if (!cond) throw new DerivedCustodyError(code, msg) }
export function formatDerivedHandle(hopReceiptId: string, slot: string): DerivedCapabilityHandle {
  assertCustody(SAFE_ID_RE.test(hopReceiptId), 'INVALID_HANDLE', `Invalid hopReceiptId "${hopReceiptId}".`)
  assertCustody(SAFE_SLOT_RE.test(slot), 'INVALID_HANDLE', `Invalid capability slot "${slot}".`)
  return `cap:hop_${hopReceiptId}:${slot}`
}
export function isDerivedCapabilityHandle(value: string): value is DerivedCapabilityHandle { return HANDLE_RE.test(value) }
function sha256Hex(value: string | Uint8Array): string { return createHash('sha256').update(value).digest('hex') }
function normalizeOrigin(raw: string): string {
  let parsed: URL
  try { parsed = new URL(raw) } catch { throw new DerivedCustodyError('INVALID_INPUT', `Invalid origin URL "${raw}".`) }
  assertCustody(parsed.protocol === 'http:' || parsed.protocol === 'https:', 'INVALID_INPUT', `Unsupported origin protocol in "${raw}".`)
  return parsed.origin
}
function cloneMeta(meta: DerivedCapabilityMeta): DerivedCapabilityMeta { return { ...meta, ...(meta.allowedOrigins ? { allowedOrigins: [...meta.allowedOrigins] } : {}) } }

// --- Module-Private Custody Store & 0600 Persistence ---
interface SealedEntry { meta: DerivedCapabilityMeta; rawValue: string; sourceProvenance?: CapabilitySourceProvenance }
interface ScrubRecord { handle: DerivedCapabilityHandle; rawValue: string }
interface PersistedVaultPayload { v: 1; runId: string; entries: SealedEntry[]; scrubHistory: ScrubRecord[] }
function cloneProvenance(prov: CapabilitySourceProvenance | undefined): CapabilitySourceProvenance | null {
  return prov ? { ...prov } : null
}
interface VaultInternals {
  readonly runId: string; readonly persistPath?: string | undefined; readonly defaultTtlMs: number | null
  readonly maxEntries: number; readonly maxSealAttempts: number; sealAttempts: number; readonly now: () => number
  readonly entries: Map<DerivedCapabilityHandle, SealedEntry>; readonly scrubHistory: Map<string, ScrubRecord>
  readonly sealedDigests: Map<DerivedCapabilityHandle, string>
}
const vaultInternals = new WeakMap<DerivedCapabilityVault, VaultInternals>()
function getInternals(vault: DerivedCapabilityVault): VaultInternals {
  const state = vaultInternals.get(vault)
  assertCustody(state, 'INVALID_INPUT', 'Invalid DerivedCapabilityVault instance.')
  return state
}

function readPersistedVault(path: string, expectedRunId: string): PersistedVaultPayload | null {
  let stat: ReturnType<typeof lstatSync>
  try { stat = lstatSync(path) } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw new DerivedCustodyError('PERSISTENCE_ERROR', `Failed to stat custody file: ${(err as Error).message}`)
  }
  assertCustody(!stat.isSymbolicLink(), 'PERSISTENCE_ERROR', 'Derived custody file must not be a symbolic link.')
  assertCustody((stat.mode & 0o077) === 0, 'PERSISTENCE_ERROR', 'Derived custody file must have owner-only (0600) permissions.')
  assertCustody(stat.isFile(), 'PERSISTENCE_ERROR', 'Derived custody path is not a regular file.')
  accessSync(path, constants.R_OK)
  const raw = readFileSync(path, 'utf8').trim()
  if (!raw) return null
  let parsed: Partial<PersistedVaultPayload>
  try { parsed = JSON.parse(raw) as Partial<PersistedVaultPayload> } catch { throw new DerivedCustodyError('PERSISTENCE_ERROR', 'Derived custody file contains invalid JSON.') }
  assertCustody(parsed.v === 1 && typeof parsed.runId === 'string', 'PERSISTENCE_ERROR', 'Derived custody file has unsupported schema.')
  assertCustody(parsed.runId === expectedRunId, 'RUN_MISMATCH', `Persisted runId "${parsed.runId}" != "${expectedRunId}".`)
  return { v: 1, runId: parsed.runId, entries: Array.isArray(parsed.entries) ? parsed.entries : [], scrubHistory: Array.isArray(parsed.scrubHistory) ? parsed.scrubHistory : [] }
}

function writePersistedVault(state: VaultInternals): void {
  if (!state.persistPath) return
  const dir = dirname(state.persistPath)
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  chmodSync(dir, 0o700)
  const payload: PersistedVaultPayload = { v: 1, runId: state.runId, entries: Array.from(state.entries.values()), scrubHistory: Array.from(state.scrubHistory.values()) }
  const tmpPath = `${state.persistPath}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`
  try {
    writeFileSync(tmpPath, JSON.stringify(payload), { mode: 0o600, encoding: 'utf8' })
    chmodSync(tmpPath, 0o600)
    renameSync(tmpPath, state.persistPath)
    chmodSync(state.persistPath, 0o600)
  } catch (err) {
    try { unlinkSync(tmpPath) } catch { /* ignore */ }
    throw new DerivedCustodyError('PERSISTENCE_ERROR', `Failed to persist custody file: ${(err as Error).message}`)
  }
}

export class DerivedCapabilityVault {
  readonly runId: string

  constructor(options: DerivedCapabilityVaultOptions) {
    assertCustody(SAFE_ID_RE.test(options.runId), 'INVALID_INPUT', `Invalid runId "${options.runId}".`)
    const maxEntries = options.maxEntries ?? DEFAULT_MAX_VAULT_ENTRIES
    assertCustody(Number.isInteger(maxEntries) && maxEntries >= 1 && maxEntries <= HARD_MAX_VAULT_ENTRIES, 'INVALID_INPUT', `maxEntries must be 1..${HARD_MAX_VAULT_ENTRIES}.`)
    const maxSealAttempts = options.maxSealAttempts ?? DEFAULT_MAX_SEAL_ATTEMPTS
    assertCustody(Number.isInteger(maxSealAttempts) && maxSealAttempts >= 1 && maxSealAttempts <= HARD_MAX_SEAL_ATTEMPTS, 'INVALID_INPUT', `maxSealAttempts must be 1..${HARD_MAX_SEAL_ATTEMPTS}.`)
    assertCustody(options.defaultTtlMs === undefined || options.defaultTtlMs === null || (Number.isFinite(options.defaultTtlMs) && options.defaultTtlMs >= 0), 'INVALID_INPUT', 'defaultTtlMs must be a non-negative finite number or null.')
    this.runId = options.runId
    const state: VaultInternals = {
      runId: options.runId, persistPath: options.persistPath, defaultTtlMs: options.defaultTtlMs ?? null,
      maxEntries, maxSealAttempts, sealAttempts: 0, now: options.now ?? Date.now, entries: new Map(), scrubHistory: new Map(), sealedDigests: new Map(),
    }
    const loaded = options.persistPath ? readPersistedVault(options.persistPath, options.runId) : null
    if (loaded) {
      for (const e of loaded.entries) {
        if (e?.meta && isDerivedCapabilityHandle(e.meta.handle) && typeof e.rawValue === 'string') {
          state.entries.set(e.meta.handle, e); state.scrubHistory.set(e.rawValue, { handle: e.meta.handle, rawValue: e.rawValue })
          state.sealedDigests.set(e.meta.handle, e.meta.sha256)
        }
      }
      for (const rec of loaded.scrubHistory) {
        if (rec && isDerivedCapabilityHandle(rec.handle) && typeof rec.rawValue === 'string') {
          state.scrubHistory.set(rec.rawValue, rec)
          if (!state.sealedDigests.has(rec.handle)) state.sealedDigests.set(rec.handle, sha256Hex(rec.rawValue))
        }
      }
    }
    vaultInternals.set(this, state)
  }

  seal(input: SealDerivedCapabilityInput): DerivedCapabilityMeta {
    const state = getInternals(this)
    state.sealAttempts += 1
    assertCustody(state.sealAttempts <= state.maxSealAttempts, 'CAPACITY_EXCEEDED', `Vault seal attempt cap (${state.maxSealAttempts}) exceeded.`)
    assertCustody(typeof input.rawValue === 'string' && input.rawValue.length > 0, 'INVALID_INPUT', 'rawValue must be a non-empty string.')
    assertCustody(Buffer.byteLength(input.rawValue, 'utf8') <= MAX_SECRET_BYTES, 'INVALID_INPUT', `rawValue exceeds ${MAX_SECRET_BYTES} bytes.`)
    const handle = formatDerivedHandle(input.hopReceiptId, input.slot)
    assertCustody(!state.entries.has(handle) && !state.sealedDigests.has(handle), 'HANDLE_IMMUTABLE', `Capability handle "${handle}" is immutable and cannot be overwritten or re-sealed.`)
    assertCustody(state.entries.size < state.maxEntries, 'CAPACITY_EXCEEDED', `Vault capacity (${state.maxEntries}) reached.`)
    const ttl = input.ttlMs === undefined ? state.defaultTtlMs : input.ttlMs
    assertCustody(ttl === null || (Number.isFinite(ttl) && ttl >= 0), 'INVALID_INPUT', 'ttlMs must be a non-negative finite number or null.')
    assertCustody(input.derivedFromCapabilityId === undefined || isDerivedCapabilityHandle(input.derivedFromCapabilityId), 'INVALID_HANDLE', 'Invalid derivedFromCapabilityId.')
    const allowedOrigins = input.allowedOrigins?.map(normalizeOrigin)
    const createdAtMs = state.now()
    const digest = sha256Hex(input.rawValue)
    const meta: DerivedCapabilityMeta = {
      handle, runId: state.runId, hopReceiptId: input.hopReceiptId, slot: input.slot, kind: input.kind ?? 'generic_secret',
      sha256: digest, sha256Prefix: digest.slice(0, 12), createdAtMs, expiresAtMs: ttl === null ? null : createdAtMs + ttl,
      ...(input.derivedFromCapabilityId ? { derivedFromCapabilityId: input.derivedFromCapabilityId } : {}),
      ...(input.defaultHeaderName ? { defaultHeaderName: input.defaultHeaderName } : {}),
      ...(input.defaultCookieName ? { defaultCookieName: input.defaultCookieName } : {}),
      ...(allowedOrigins?.length ? { allowedOrigins } : {}),
    }
    state.entries.set(handle, {
      meta, rawValue: input.rawValue,
      ...(input.sourceProvenance ? { sourceProvenance: { ...input.sourceProvenance } } : {}),
    })
    state.sealedDigests.set(handle, digest)
    state.scrubHistory.set(input.rawValue, { handle, rawValue: input.rawValue })
    writePersistedVault(state)
    return cloneMeta(meta)
  }

  hasEverSealed(handle: string): boolean { const s = getInternals(this); return isDerivedCapabilityHandle(handle) && (s.entries.has(handle) || s.sealedDigests.has(handle)) }
  getSourceProvenance(handle: string): CapabilitySourceProvenance | null { return cloneProvenance(isDerivedCapabilityHandle(handle) ? getInternals(this).entries.get(handle)?.sourceProvenance : undefined) }
  getMeta(handle: string): DerivedCapabilityMeta | null { const e = isDerivedCapabilityHandle(handle) ? getInternals(this).entries.get(handle) : undefined; return e ? cloneMeta(e.meta) : null }
  isExpired(handle: string): boolean { const s = getInternals(this), e = isDerivedCapabilityHandle(handle) ? s.entries.get(handle) : undefined; return Boolean(e && e.meta.expiresAtMs !== null && s.now() >= e.meta.expiresAtMs) }
  hasActive(handle: string): boolean { const s = getInternals(this), e = isDerivedCapabilityHandle(handle) ? s.entries.get(handle) : undefined; return Boolean(e && (e.meta.expiresAtMs === null || s.now() < e.meta.expiresAtMs)) }
  list(): DerivedCapabilityMeta[] { return Array.from(getInternals(this).entries.values(), e => cloneMeta(e.meta)) }
  revoke(handle: string): boolean { const s = getInternals(this), rm = isDerivedCapabilityHandle(handle) && s.entries.delete(handle); if (rm) writePersistedVault(s); return rm }
  purgeExpired(): number {
    const s = getInternals(this), nowMs = s.now(); let removed = 0
    for (const [h, e] of s.entries) if (e.meta.expiresAtMs !== null && nowMs >= e.meta.expiresAtMs) { s.entries.delete(h); removed += 1 }
    if (removed > 0) writePersistedVault(s); return removed
  }
  matchSealedHandlesInRequest(input: MatchSealedHandlesInput): MatchedSealedHandle[] {
    const state = getInternals(this)
    if (input.runId !== undefined && input.runId !== state.runId) return []
    const parts = input.parts.filter((p): p is string => typeof p === 'string' && p.length > 0)
    if (!parts.length) return []
    const minLen = typeof input.minLength === 'number' && Number.isFinite(input.minLength) ? Math.max(1, Math.floor(input.minLength)) : DEFAULT_AUTOBIND_MIN_LENGTH
    let targetOrigin: string | null = null
    if (input.targetOrigin) { try { targetOrigin = normalizeOrigin(input.targetOrigin) } catch { /* invalid origin */ } }
    const nowMs = state.now()
    const matches: MatchedSealedHandle[] = []
    for (const entry of state.entries.values()) {
      if (entry.meta.runId !== state.runId || (entry.meta.expiresAtMs !== null && nowMs >= entry.meta.expiresAtMs)) continue
      if (entry.meta.allowedOrigins?.length && (!targetOrigin || !entry.meta.allowedOrigins.includes(targetOrigin))) continue
      const raw = entry.rawValue, trimmed = raw.trim()
      if (trimmed.length < minLen || /^(.)\1+$/.test(trimmed) || TRIVIAL_AUTOBIND_VALUES.has(trimmed.toLowerCase())) continue
      const needles = [raw]
      const encoded = encodeURIComponent(raw)
      if (encoded !== raw) {
        needles.push(encoded)
        const lower = encoded.replace(/%[0-9A-F]{2}/g, m => m.toLowerCase())
        if (lower !== encoded) needles.push(lower)
        if (encoded.includes('%20')) needles.push(encoded.replaceAll('%20', '+'))
      }
      if (/["\\\r\n\t\x00-\x1f]/.test(raw)) needles.push(JSON.stringify(raw).slice(1, -1))
      if (needles.some(n => parts.some(p => p.includes(n)))) matches.push({ handleId: entry.meta.handle, rawDigest: entry.meta.sha256 })
    }
    return matches
  }
  toJSON(): { runId: string; count: number; handles: DerivedCapabilityHandle[] } {
    const state = getInternals(this)
    return { runId: state.runId, count: state.entries.size, handles: Array.from(state.entries.keys()) }
  }
  [Symbol.for('nodejs.util.inspect.custom')](): string {
    const state = getInternals(this)
    return `DerivedCapabilityVault(runId=${state.runId}, entries=${state.entries.size})`
  }
}

export function vaultScrubDescriptors(vault: DerivedCapabilityVault, minLength = MIN_SCRUB_LENGTH): NamedSecret[] {
  const floor = Math.max(1, minLength)
  const list: NamedSecret[] = []
  for (const rec of getInternals(vault).scrubHistory.values()) {
    if (isScrubbableCapabilityValue(rec.rawValue, floor)) {
      list.push({ value: rec.rawValue, placeholder: `[redacted:${rec.handle}]` })
    }
  }
  return list
}

/** Host redaction sentinel (`[redacted]`, `[redacted:<handle>]`, `[pii:redacted]`) — never a real secret value. */
export const REDACTION_SENTINEL_RE = /\[(?:pii:)?redacted(?::[^\]\r\n]{0,256})?\]/i
