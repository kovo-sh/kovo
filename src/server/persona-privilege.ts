/**
 * Single authoritative typed persona privilege & tenant metadata classifier
 * (`src/server/persona-privilege.ts`).
 *
 * Privilege tier comes strictly from explicit typed persona config (`privilege`, structured `memberships`,
 * typed `tenants`). Free-text `roleLabel` / `role` words and `handle` spelling never confer or lower a tier:
 * an untyped persona classifies `typed: false` and fails closed (never a default low-privilege actor, so
 * never one side of a privilege premise). Label annotations only ever remove eligibility (revoked/stale,
 * `memberships=`) or add declared tenants (`tenantRef` first), which same-tenant vetoes rely on.
 */

import type { PersonaPrivilege, PersonaTenancyScope } from '../domain/persona.ts'
import { isRealTenant } from './core/auth/unauthenticated-persona.ts'

/** Lowest-privilege-first rank of a declared `editor`: strictly above `member` (1), strictly below `elevated` (4-5). */
export const DECLARED_EDITOR_RANK = 2

export type PersonaPrivilegeLevel = 'low' | 'elevated' | 'revoked'
export type PersonaPrivilegeTier = 'low' | 'standard' | 'multi_tenant' | 'revoked_stale' | 'elevated'

export interface PersonaMembershipInput {
  tenant: string
  role?: string | null
  privilege?: string | null
}

export interface PersonaMetadataInput {
  handle: string
  role?: string | null
  roleLabel?: string | null
  privilege?: string | null
  tenant?: string | null
  tenantRef?: string | null
  tenants?: readonly string[] | null
  memberships?: readonly (string | PersonaMembershipInput)[] | Readonly<Record<string, string>> | null
  /** Host-attested credential lifecycle state; exactly `'revoked'` removes eligibility (never confers a tier). */
  authState?: string | null
}

export interface PersonaPrivilegeClassification {
  /** Authoritative 3-level privilege classification. */
  privilege: PersonaPrivilegeLevel
  /** Normalized unique tenant identifiers from structured metadata (never `_a`/`_b` handle suffixes). */
  tenants: string[]
  /** Ordering tier for low-priv-first scheduling. */
  tier: PersonaPrivilegeTier
  elevated: boolean
  multiTenant: boolean
  revokedStale: boolean
  rank: number
  /** True only when the tier comes from explicit typed config; untyped personas are premise-ineligible. */
  typed: boolean
}

/**
 * Declared non-active persona lifecycle states. A label / handle / privilege token equal to one (exact, case-insensitive,
 * tokens split at every non-alphanumeric char) only ever removes eligibility, never confers a tier.
 */
type RevokedLifecycleState = 'revoked' | 'demoted' | 'stale' | 'disabled' | 'suspended' | 'former' | 'expired'
const REVOKED_LIFECYCLE_STATE: Readonly<Record<RevokedLifecycleState, true>> = {
  revoked: true,
  demoted: true,
  stale: true,
  disabled: true,
  suspended: true,
  former: true,
  expired: true,
}

const isAsciiAlnum = (ch: string): boolean => (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
/** `\s` membership without a regex: `String.prototype.trim` strips exactly the ECMAScript WhiteSpace + LineTerminator set. */
const isSpace = (ch: string): boolean => ch.length > 0 && ch.trim() === ''

/** Maximal ASCII-alphanumeric runs of `text` (every other char is a delimiter). */
function alnumTokens(text: string): string[] {
  const out: string[] = []
  let cur = ''
  for (const ch of text) {
    if (isAsciiAlnum(ch)) cur += ch
    else if (cur) out.push(cur), (cur = '')
  }
  if (cur) out.push(cur)
  return out
}

/** True when any alphanumeric token of `text` is exactly a declared non-active lifecycle state. */
const carriesRevokedLifecycle = (text: string): boolean =>
  alnumTokens(text).some(token => Object.hasOwn(REVOKED_LIFECYCLE_STATE, token.toLowerCase()))

/** A declared typed privilege: the `PersonaPrivilege` enum, plus the classifier's own `elevated` tier name. */
type DeclaredPrivilege = PersonaPrivilege | 'elevated'
interface DeclaredRung {
  readonly privilege: Exclude<PersonaPrivilegeLevel, 'revoked'>
  readonly tier: PersonaPrivilegeTier
  readonly rank: number
}
/**
 * Universal privilege rank ladder over the declared enum only (aligned with `principal.ts` `EXPLICIT_PRIVILEGE_RANK`):
 *   rank 0 `low` — `viewer`; rank 1 `standard` — `member`; rank 2 `standard` — the declared mid-tier `editor`
 *   (`DECLARED_EDITOR_RANK`); rank 5 `elevated` — `admin` / `owner`. Other tiers: rank 2 `multi_tenant`,
 *   rank 3 `revoked_stale`. Any other spelling is not a declared privilege, so the persona stays untyped (fail closed).
 */
const DECLARED_PRIVILEGE_RUNG: Readonly<Record<DeclaredPrivilege, DeclaredRung>> = {
  viewer: { privilege: 'low', tier: 'low', rank: 0 },
  member: { privilege: 'low', tier: 'standard', rank: 1 },
  editor: { privilege: 'low', tier: 'standard', rank: DECLARED_EDITOR_RANK },
  admin: { privilege: 'elevated', tier: 'elevated', rank: 5 },
  owner: { privilege: 'elevated', tier: 'elevated', rank: 5 },
  elevated: { privilege: 'elevated', tier: 'elevated', rank: 5 },
}

/** Exact (case-insensitive) declared privilege lookup; never a substring or token match. */
function declaredPrivilegeOf(raw: string): DeclaredPrivilege | null {
  const norm = raw.trim().toLowerCase()
  return Object.hasOwn(DECLARED_PRIVILEGE_RUNG, norm) ? (norm as DeclaredPrivilege) : null
}
const isPairSeparator = (ch: string | undefined): boolean => ch === ':' || ch === '@'

/** First `[content]` (non-empty, no `]`) of `text`, or `null`. */
function firstBracketContent(text: string): string | null {
  for (let open = text.indexOf('['); open >= 0; open = text.indexOf('[', open + 1)) {
    const close = text.indexOf(']', open + 1)
    if (close < 0) return null
    if (close > open + 1) return text.slice(open + 1, close)
  }
  return null
}

/** A membership-shaped part: a `[tenant]` bracket, or a whitespace-free `left:right` / `left@right` word. */
function isMembershipPairShaped(part: string): boolean {
  if (firstBracketContent(part) !== null) return true
  return part
    .split(',')
    .flatMap(chunk => chunk.split(';'))
    .flatMap(chunk => [...chunk].reduce<string[]>((words, ch) => {
      if (isSpace(ch)) words.push('')
      else words[words.length - 1] += ch
      return words
    }, ['']))
    .some(word => [...word].some((ch, i) => i > 0 && i < word.length - 1 && isPairSeparator(ch)))
}

/** A `key=value` label annotation (`[slug=acme]`, `id=7`, `email=a@b`) is display/lookup metadata, whatever the key. */
const isKeyValueAnnotation = (token: string): boolean => token.includes('=')
const isAnnotationBoundary = (ch: string): boolean => isSpace(ch) || ch === '[' || ch === ';' || ch === ','
const isAnnotationKeyChar = (ch: string): boolean => !isAnnotationBoundary(ch) && ch !== '=' && ch !== ']'
const isAnnotationValueChar = (ch: string): boolean => !isSpace(ch) && ch !== ';' && ch !== ',' && ch !== ']'

/** End index of a `key = value` annotation starting at `start`, or `-1`. */
function keyValueAnnotationEnd(label: string, start: number): number {
  let i = start
  while (i < label.length && isAnnotationKeyChar(label[i]!)) i += 1
  if (i === start) return -1
  while (i < label.length && isSpace(label[i]!)) i += 1
  if (label[i] !== '=') return -1
  i += 1
  while (i < label.length && isSpace(label[i]!)) i += 1
  while (i < label.length && isAnnotationValueChar(label[i]!)) i += 1
  return i
}

/** Replace every boundary-led `key=value` annotation with one space (the leading boundary char is kept). */
function stripKeyValueAnnotations(label: string): string {
  let out = ''
  let i = 0
  while (i < label.length) {
    const end = i === 0 || isAnnotationBoundary(label[i - 1]!) ? keyValueAnnotationEnd(label, i) : -1
    if (end > i) {
      out += ' '
      i = end
    } else {
      out += label[i]
      i += 1
    }
  }
  return out
}

/** Collapse every run of whitespace / `-` into one `_`. */
function underscoreSeparators(raw: string): string {
  let out = ''
  let inRun = false
  for (const ch of raw) {
    const sep = ch === '-' || isSpace(ch)
    if (sep && !inRun) out += '_'
    else if (!sep) out += ch
    inRun = sep
  }
  return out
}

/**
 * A tenant token is structural: never a declared privilege enum value (that names a role), never a `key=value`
 * annotation, and never the host's shared "no tenant" sentinel ({@link isRealTenant}).
 */
function normalizeTenantToken(raw: unknown): string | undefined {
  if (typeof raw !== 'string') return undefined
  const norm = underscoreSeparators(raw.trim().toLowerCase())
  if (norm.length < 2 || isKeyValueAnnotation(norm) || declaredPrivilegeOf(norm) !== null || !isRealTenant(norm)) {
    return undefined
  }
  return norm
}

function addTenant(target: Set<string>, raw: unknown): void {
  const norm = normalizeTenantToken(raw)
  if (norm) target.add(norm)
}

interface ParsedMembership {
  tenant?: string
}

function membership(tenant: string | undefined): ParsedMembership {
  return tenant === undefined ? {} : { tenant }
}

type MembershipPair = readonly [left: string, right: string]
type PairOrientation = 'role_first' | 'tenant_first'

/** Exactly one `:` / `@` separator between two non-empty, whitespace-free sides; otherwise `null`. */
function colonPair(part: string): MembershipPair | null {
  const chars = [...part]
  const seps = chars.flatMap((ch, i) => (isPairSeparator(ch) ? [i] : []))
  if (seps.length !== 1) return null
  const left = chars.slice(0, seps[0]).join('').trim()
  const right = chars.slice(seps[0]! + 1).join('').trim()
  const solid = (side: string): boolean => side.length > 0 && ![...side].some(isSpace)
  return solid(left) && solid(right) ? [left, right] : null
}

const isWordChar = (ch: string | undefined): boolean => ch !== undefined && (isAsciiAlnum(ch) || ch === '_')
const MEMBERSHIPS_KEY = 'membership'

/**
 * `label` after its first word-bounded `membership[s] [:=]` prefix (case-insensitive, first line only), or `null`
 * when the label carries no such prefix.
 */
function afterMembershipsPrefix(label: string): string | null {
  const lineEnd = [...label].findIndex(ch => ch === '\n' || ch === '\r' || ch === '\u2028' || ch === '\u2029')
  const line = lineEnd < 0 ? label : label.slice(0, lineEnd)
  for (let at = 0; at + MEMBERSHIPS_KEY.length <= line.length; at += 1) {
    if (isWordChar(line[at - 1]) || line.slice(at, at + MEMBERSHIPS_KEY.length).toLowerCase() !== MEMBERSHIPS_KEY) continue
    let i = at + MEMBERSHIPS_KEY.length
    for (const optionalS of [true, false]) {
      let j = i
      if (optionalS) {
        if (line[j] !== 's' && line[j] !== 'S') continue
        j += 1
      }
      while (j < line.length && isSpace(line[j]!)) j += 1
      if (line[j] !== ':' && line[j] !== '=') continue
      j += 1
      while (j < label.length && isSpace(label[j]!)) j += 1
      return label.slice(j)
    }
    i = at
  }
  return null
}

/** Drop a trailing `(<tenantId>)` suffix (no nested parens) and the whitespace around it. */
function stripTrailingParenGroup(text: string): string {
  const trimmed = text.trimEnd()
  if (!trimmed.endsWith(')')) return text
  const open = trimmed.lastIndexOf('(', trimmed.length - 2)
  if (open < 0 || trimmed.slice(open + 1, -1).includes(')')) return text
  return trimmed.slice(0, open).trimEnd()
}

/** `(token)` / `[token]` annotations: 2-41 chars, alphanumeric first, then alphanumeric / `.` / `_` / `-`. */
function delimitedTenantTokens(label: string, open: string, close: string): string[] {
  const isTokenChar = (ch: string): boolean => isAsciiAlnum(ch) || ch === '.' || ch === '_' || ch === '-'
  const out: string[] = []
  for (let at = label.indexOf(open); at >= 0; at = label.indexOf(open, at + 1)) {
    let end = at + 1
    while (end < label.length && isTokenChar(label[end]!)) end += 1
    const len = end - at - 1
    if (label[end] === close && len >= 2 && len <= 41 && isAsciiAlnum(label[at + 1]!)) {
      out.push(label.slice(at + 1, end))
      at = end
    }
  }
  return out
}

/** A pair whose exactly one side is a declared privilege fixes its own orientation; otherwise `null`. */
function declaredOrientation([left, right]: MembershipPair): PairOrientation | null {
  const leftDeclared = declaredPrivilegeOf(left) !== null
  const rightDeclared = declaredPrivilegeOf(right) !== null
  if (leftDeclared === rightDeclared) return null
  return rightDeclared ? 'tenant_first' : 'role_first'
}

/**
 * Column orientation of one membership list: the first pair with exactly one declared privilege side fixes the role
 * column for every pair in the list; with none, role-first (`role:tenant`, the kernel's `parseRoleMemberships` grammar).
 */
function listOrientation(pairs: readonly MembershipPair[]): PairOrientation {
  for (const pair of pairs) {
    const fixed = declaredOrientation(pair)
    if (fixed) return fixed
  }
  return 'role_first'
}

function orientedMembership(pair: MembershipPair, column: PairOrientation): ParsedMembership {
  const orientation = declaredOrientation(pair) ?? column
  return membership(normalizeTenantToken(orientation === 'tenant_first' ? pair[0] : pair[1]))
}

function parseRoleLabelMemberships(roleLabel: string): ParsedMembership[] {
  const raw = roleLabel.trim()
  if (!raw) return []
  const afterPrefix = afterMembershipsPrefix(raw)
  const unprefixed = afterPrefix ?? raw
  const hadPrefix = afterPrefix !== null && afterPrefix !== raw
  let stripped = stripKeyValueAnnotations(unprefixed)
  // `memberships=...` embedded in a bracket annotation ends at the closing `]` (drop the `(<tenantId>)` suffix).
  if (hadPrefix) {
    const close = stripped.indexOf(']')
    stripped = stripTrailingParenGroup(close < 0 ? stripped : stripped.slice(0, close))
  }
  const parts = stripped
    .split(',')
    .flatMap(chunk => chunk.split(';'))
    .map(s => s.trim())
    .filter(Boolean)
  if (parts.length < 2) return []
  const pairCount = parts.filter(isMembershipPairShaped).length
  if (!hadPrefix && pairCount < 2) return []
  const column = listOrientation(parts.map(colonPair).filter((p): p is MembershipPair => p !== null))
  return parts.map(part => {
    const bracket = firstBracketContent(part)
    if (bracket !== null) return membership(normalizeTenantToken(bracket))
    const pair = colonPair(part)
    return pair ? orientedMembership(pair, column) : membership(undefined)
  })
}

function collectStructuredMemberships(input: PersonaMetadataInput, tenants: Set<string>): ParsedMembership[] {
  const out: ParsedMembership[] = []
  const raw = input.memberships
  if (Array.isArray(raw)) {
    const items: readonly (string | PersonaMembershipInput)[] = raw
    const column = listOrientation(
      items.flatMap(item => (typeof item === 'string' ? [colonPair(item)].filter((p): p is MembershipPair => p !== null) : [])),
    )
    for (const item of items) {
      if (typeof item === 'string') {
        const parsed = parseRoleLabelMemberships(`memberships=${item}`)
        if (parsed.length) out.push(...parsed)
        else {
          const pair = colonPair(item)
          if (pair) {
            const m = orientedMembership(pair, column)
            if (m.tenant) tenants.add(m.tenant)
            out.push(m)
          } else {
            addTenant(tenants, item)
          }
        }
      } else if (item && typeof item === 'object') {
        const tenant = normalizeTenantToken(item.tenant)
        if (tenant) tenants.add(tenant)
        out.push(membership(tenant))
      }
    }
  } else if (raw && typeof raw === 'object') {
    for (const k of Object.keys(raw)) {
      const tenant = normalizeTenantToken(k)
      if (tenant) tenants.add(tenant)
      out.push(membership(tenant))
    }
  }
  // An explicit `memberships=...` annotation is structured config; it can only demote to `multi_tenant`.
  const roleLabel = (input.roleLabel ?? input.role ?? '').trim()
  if (out.length === 0 && roleLabel) {
    for (const m of parseRoleLabelMemberships(roleLabel)) {
      if (m.tenant) tenants.add(m.tenant)
      out.push(m)
    }
  }
  return out
}

/**
 * Typed tenant fields, plus the structural tenant annotations an operator label carries: a bare `(tenant)` or
 * `[tenant]` token. Same-tenant vetoes (0 FP) need every membership a persona declares; none confers a privilege tier.
 */
function extractStructuredTenants(input: PersonaMetadataInput, tenants: Set<string>): void {
  addTenant(tenants, input.tenant)
  addTenant(tenants, input.tenantRef)
  if (Array.isArray(input.tenants)) {
    for (const t of input.tenants) addTenant(tenants, t)
  }
  const roleLabel = stripKeyValueAnnotations(input.roleLabel ?? input.role ?? '').trim()
  if (!roleLabel) return
  for (const token of delimitedTenantTokens(roleLabel, '(', ')')) addTenant(tenants, token)
  for (const token of delimitedTenantTokens(roleLabel, '[', ']')) addTenant(tenants, token)
}

function makeClassification(
  privilege: PersonaPrivilegeLevel,
  tier: PersonaPrivilegeTier,
  rank: number,
  tenants: string[],
  multiTenant = false,
  typed = true,
): PersonaPrivilegeClassification {
  return {
    privilege,
    tenants,
    tier,
    elevated: privilege === 'elevated',
    multiTenant,
    revokedStale: privilege === 'revoked',
    rank,
    typed,
  }
}

/**
 * Authoritative typed persona metadata classifier.
 * Precedence:
 *   1. Revoked/stale status (explicit `privilege`, else a revoked marker in `roleLabel` / `handle`; only ever
 *      removes eligibility, never confers a tier)
 *   2. Two or more `memberships` (array/map or a `memberships=` label annotation) => `multi_tenant`, whatever the
 *      membership role words say (even when the primary `privilege` is `admin`: a single-tenant privilege field
 *      cannot describe a persona's other memberships, and label text only ever demotes)
 *   3. Explicit single-tenant typed `privilege` config field, matched exactly against the declared enum
 *   4. Explicit typed `tenants: [a, b]` => `multi_tenant`
 *   5. Otherwise untyped (`typed: false`): free-text `roleLabel` and `handle` spelling never confer a tier, so an
 *      untyped persona is never a default low-privilege actor nor an elevated one (fail closed).
 */
export function classifyPersonaMetadata(input: PersonaMetadataInput): PersonaPrivilegeClassification {
  const handle = (input.handle ?? '').trim()
  const roleLabel = (input.roleLabel ?? input.role ?? '').trim()
  const explicitPriv = (input.privilege ?? '').trim().toLowerCase()
  const declared = declaredPrivilegeOf(explicitPriv)
  const rung = declared === null ? null : DECLARED_PRIVILEGE_RUNG[declared]

  const tenantSet = new Set<string>()
  const memberships = collectStructuredMemberships(input, tenantSet)
  const explicitTenantsCount = new Set((input.tenants ?? []).map(normalizeTenantToken).filter((t): t is string => Boolean(t))).size
  extractStructuredTenants(input, tenantSet)
  const tenants = [...tenantSet]
  const hasExplicitMultiTenants = memberships.length >= 2 || explicitTenantsCount >= 2

  // 1. Revoked/stale status: privilege field first, then roleLabel or handle whenever not elevated
  //    (a non-elevated privilege enum like `viewer`/`member` cannot itself express revocation).
  const nonElevatedRevokedMeta = carriesRevokedLifecycle(roleLabel) || carriesRevokedLifecycle(handle)
  const declaredElevated = rung?.privilege === 'elevated'
  const attestedRevoked = (input.authState ?? '').trim().toLowerCase() === 'revoked'
  if (attestedRevoked || carriesRevokedLifecycle(explicitPriv) || (nonElevatedRevokedMeta && !declaredElevated)) {
    return makeClassification('revoked', 'revoked_stale', 3, tenants, false)
  }

  // 2. Multi-tenant memberships win over a single-tenant `privilege` field.
  if (memberships.length >= 2) return makeClassification('low', 'multi_tenant', 2, tenants, true)

  // 3. Explicit single-tenant declared `privilege` (never overridden by label or handle text). Without structured
  //    memberships an elevated privilege over bare `tenants: [a, b]` stays elevated. The declared mid tier `editor`
  //    keeps its own rung (never collapsed into `member`), yet stays non-elevated.
  if (rung !== null) {
    if (!declaredElevated && hasExplicitMultiTenants) return makeClassification('low', 'multi_tenant', 2, tenants, true)
    return makeClassification(rung.privilege, rung.tier, rung.rank, tenants, false)
  }

  // 4. Typed multi-tenant `tenants` list without a privilege: multi-tenant personas are never default actors.
  if (explicitTenantsCount >= 2) {
    return makeClassification('low', 'multi_tenant', 2, tenants, true)
  }

  // 5. Untyped: ordered as a standard member, but `typed: false` keeps it out of every privilege premise.
  return makeClassification('low', 'standard', 1, tenants, false, false)
}

/**
 * A persona's typed tenancy scope: the operator's `tenantRef` (`declared`) wins; otherwise the first tenant parsed out
 * of the free-text role label (declared privilege names filtered) is a `label_fallback`, reported to `onLabelFallback`
 * so every caller counts how many tenants still rest on label text; else `unscoped`.
 */
export function personaTenancyScopeOf(
  input: PersonaMetadataInput,
  onLabelFallback: (handle: string) => void,
): PersonaTenancyScope {
  const declared = (input.tenantRef ?? '').trim().toLowerCase()
  if (declared) return { kind: 'declared', tenant: declared }
  const parsed = classifyPersonaMetadata(input).tenants[0]
  if (parsed === undefined) return { kind: 'unscoped' }
  onLabelFallback(input.handle)
  return { kind: 'label_fallback', tenant: parsed }
}

/** Backwards-compatible wrapper accepting either `(handle, roleLabel?, extras?)` or a structured `PersonaMetadataInput`. */
export function classifyPersonaPrivilege(
  handleOrInput: string | PersonaMetadataInput,
  roleLabel?: string | null,
  extras?: Omit<PersonaMetadataInput, 'handle' | 'roleLabel'>,
): PersonaPrivilegeClassification {
  if (typeof handleOrInput === 'object' && handleOrInput !== null) {
    return classifyPersonaMetadata(handleOrInput)
  }
  return classifyPersonaMetadata({
    handle: handleOrInput,
    ...(roleLabel === undefined ? {} : { roleLabel }),
    ...extras,
  })
}

/** A persona classification paired with its stable configured position (lower = earlier in config). */
export interface RankedPersona<T> {
  item: T
  cls: PersonaPrivilegeClassification
  configIndex: number
}

/**
 * Default low-privilege origin persona: typed, never elevated, revoked/stale, or multi-tenant. Those (and
 * untyped) personas stay available as explicit fallbacks, but never as the default passive/discovery actor.
 */
export function isDefaultLowPrivPersona(cls: PersonaPrivilegeClassification): boolean {
  return cls.typed && !cls.elevated && !cls.revokedStale && !cls.multiTenant
}

/**
 * Single authoritative lowest-privilege-first persona ordering spine: `classifyPersonaMetadata` rank ASC,
 * tie-broken by `configIndex` ASC (the caller-supplied configured order, else the input position).
 * Never alphabetical — handle spelling carries no privilege meaning.
 */
export function rankPersonasLowestPrivFirst<T>(
  items: Iterable<T>,
  metadataOf: (item: T) => PersonaMetadataInput & { configIndex?: number | null },
): RankedPersona<T>[] {
  return [...items]
    .map((item, position) => {
      const meta = metadataOf(item)
      const configIndex = typeof meta.configIndex === 'number' && Number.isFinite(meta.configIndex) ? meta.configIndex : position
      return { item, cls: classifyPersonaMetadata(meta), configIndex, position }
    })
    .sort((a, b) => (a.cls.rank - b.cls.rank) || (a.configIndex - b.configIndex) || (a.position - b.position))
    .map(({ item, cls, configIndex }) => ({ item, cls, configIndex }))
}
const sharesTenant = (a: readonly string[], b: readonly string[]): boolean =>
  a.some(tenant => b.includes(tenant))

/** Tenants unknown on either side cannot prove a shared tenant, so they never disqualify a candidate. */
const disjointTenants = (a: readonly string[], b: readonly string[]): boolean =>
  a.length === 0 || b.length === 0 || !sharesTenant(a, b)

/**
 * Stratified representative persona selection for the Phase-0 browser crawl: up to one highest-privilege
 * primary-tenant owner/admin, one same-tenant lower-privilege member, and one peer-tenant owner/admin, in that order.
 * The primary tenant is the lowest-privilege member's tenant (the default discovery actor); revoked/stale and
 * multi-tenant personas never qualify. Without any elevated persona, the low-privilege-first fallback is unchanged
 * (low-privilege personas, else every usable persona; `[]` means anonymous-only).
 */
export function selectStratifiedCrawlPersonas(
  ranked: readonly RankedPersona<string>[],
  usable: (handle: string) => boolean = () => true,
): string[] {
  const live = ranked.filter(entry => usable(entry.item) && !entry.cls.revokedStale)
  const lowPriv = live.filter(entry => isDefaultLowPrivPersona(entry.cls))
  // Highest privilege first; configured order breaks ties (never alphabetical).
  const elevated = live
    .filter(entry => entry.cls.elevated && !entry.cls.multiTenant)
    .sort((a, b) => b.cls.rank - a.cls.rank || a.configIndex - b.configIndex)
  if (elevated.length === 0) {
    const fallback = lowPriv.length > 0 ? lowPriv : live
    return fallback.map(entry => entry.item)
  }
  const anchor = lowPriv[0]
  const primaryTenants = anchor?.cls.tenants ?? []
  const owner =
    elevated.find(entry => sharesTenant(entry.cls.tenants, primaryTenants)) ?? elevated[0]!
  const ownerTenants = owner.cls.tenants.length > 0 ? owner.cls.tenants : primaryTenants
  // Same-tenant member first, then a member whose tenant is unknown, then the default discovery actor.
  const member =
    lowPriv.find(entry => sharesTenant(entry.cls.tenants, ownerTenants)) ??
    lowPriv.find(entry => entry.cls.tenants.length === 0) ??
    anchor
  const peer = elevated.find(
    entry => entry !== owner && disjointTenants(entry.cls.tenants, ownerTenants),
  )
  return [owner, member, peer]
    .filter((entry): entry is RankedPersona<string> => Boolean(entry))
    .map(entry => entry.item)
}

/** Why one persona cannot anchor a cross-account premise; `null` when it can. */
export type PersonaAccessGap = 'untyped' | 'tenant' | 'revoked'

/** Non-secret typed access descriptor for one configured persona (never credentials, cookies, or headers). */
export interface PersonaAccessDescriptor {
  handle: string
  roleLabel: string | null
  /** Typed privilege tier, or `untyped` when the persona carries no explicit privilege config (fails closed). */
  privilegeTier: PersonaPrivilegeTier | 'untyped'
  tenantRef: string | null
  /** Picked by the Phase-0 stratified crawl selector itself, so the UI and the crawler never disagree. */
  crawlSelected: boolean
  gap: PersonaAccessGap | null
}

/** N-persona typed access matrix: every configured persona, never a fixed number of slots. */
export interface PersonaAccessMatrix {
  /** Lowest-privilege first (configured order breaks ties). */
  personas: PersonaAccessDescriptor[]
  /** Distinct tenants declared by typed, non-revoked personas. */
  tenants: string[]
  /** A typed elevated persona and a typed lower-privilege persona share a tenant. */
  crossPrivilegeReady: boolean
  /** Typed single-tenant personas sit in at least two disjoint tenants. */
  crossTenantReady: boolean
}

function accessGap(cls: PersonaPrivilegeClassification): PersonaAccessGap | null {
  if (cls.revokedStale) return 'revoked'
  if (!cls.typed) return 'untyped'
  return cls.tenants.length === 0 ? 'tenant' : null
}

/**
 * Typed access matrix over all `N` configured personas, derived from `classifyPersonaMetadata` and the same
 * `selectStratifiedCrawlPersonas` selector the Phase-0 crawl uses. Untyped personas report `gap: 'untyped'`
 * and never count toward cross-privilege / cross-tenant readiness.
 */
export function personaAccessMatrix(personas: readonly PersonaMetadataInput[]): PersonaAccessMatrix {
  const byHandle = new Map(personas.map(p => [p.handle, p]))
  const ranked = rankPersonasLowestPrivFirst(byHandle.keys(), handle => byHandle.get(handle)!)
  const crawl = new Set(selectStratifiedCrawlPersonas(ranked))
  const ready = ranked.filter(entry => accessGap(entry.cls) === null && !entry.cls.multiTenant)
  const elevated = ready.filter(entry => entry.cls.elevated)
  const lower = ready.filter(entry => isDefaultLowPrivPersona(entry.cls))
  const tenants = new Set(
    ranked.filter(entry => entry.cls.typed && !entry.cls.revokedStale).flatMap(entry => entry.cls.tenants),
  )
  return {
    personas: ranked.map(({ item, cls }) => ({
      handle: item,
      roleLabel: byHandle.get(item)!.roleLabel ?? byHandle.get(item)!.role ?? null,
      privilegeTier: cls.typed || cls.revokedStale ? cls.tier : 'untyped',
      tenantRef: byHandle.get(item)!.tenantRef ?? cls.tenants[0] ?? null,
      crawlSelected: crawl.has(item),
      gap: accessGap(cls),
    })),
    tenants: [...tenants],
    crossPrivilegeReady: elevated.some(e => lower.some(m => sharesTenant(e.cls.tenants, m.cls.tenants))),
    crossTenantReady: ready.some(a => ready.some(b => !sharesTenant(a.cls.tenants, b.cls.tenants))),
  }
}
