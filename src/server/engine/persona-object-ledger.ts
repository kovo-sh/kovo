/**
 * V10-P1 PersonaObjectLedger — run-wide, non-secret entity identifier registry across personas,
 * tenants, roles, and secondary foreign-key slots.
 *
 * Hydrates from:
 *   1. `Store.listResourceSamples(runId)` (`resource-harvest.ts`),
 *   2. Plane-1 `CapturedWireVault` frames (`ingestCapturedFrame`; status-gated, the ONE wire feed), and
 *   3. live 2xx HTTP responses (GraphQL, batched tRPC/SuperJSON, REST) at arbitrary nesting depth.
 *
 * Strict privacy invariant: never stores credentials, tokens, cookies, API keys, or secrets.
 */
import { declaredPersonaRole, rankRole } from '../core/auth/persona-rank.ts'
import type { PersonaPrivilege } from '../../domain/persona.ts'
import { isStateChangingMethod } from '../core/http/method-semantics.ts'
import * as runGraph from '../core/ports/run-graph.ts'
import { redact, type NamedSecret } from '../redact.ts'
import { isOpaqueResourceId, type ResourceSampleRow } from '../resource-harvest.ts'
import { baselineIdKeyKind, snakeKey } from '../verify/inline/live-tenancy-baseline-helpers.ts'
import type { EntityHandleScope } from './engine-types.ts'
import {
  entityKindFromKey,
  extractRedirectPathEntities,
  firstEntityKindWith,
  ingestCapturedFrameWith,
  isOpTypeWord,
  isSafeTenantHeaderValue,
  isTenantContextHeaderName,
  PersonaTenantHeaderTracker,
  singularizeEntity,
  type ObservedTenantHeader,
  type TenantHeaderSource,
} from './persona-tenant-headers.ts'
import type { GridPrincipal } from './proxy-grid.ts'

export type { ObservedTenantHeader, TenantHeaderSource }

export type PersonaObjectMintSource = 'resource_harvest' | 'browser' | 'live_create'

export type PersonaRoleKind = 'owner' | 'member' | 'admin' | 'anon' | (string & {})

export interface PersonaObjectEntry {
  readonly resourceId: string
  readonly entityKind: string
  readonly ownerPersona: string
  readonly tenant: string
  readonly role: PersonaRoleKind
  readonly fieldName: string
  readonly mintSource: PersonaObjectMintSource
  readonly origin?: string
  readonly canaryMarker?: string
  readonly sampleReadTemplate?: string
  readonly sampleMutateTemplate?: string
  /** C11: `world_seed` for Stage 0.5 seeds, `proof_plan` for proof-compiler mints (absent => harvested). */
  readonly scope?: EntityHandleScope
}

export interface PersonaHint {
  readonly id: string
  readonly tenantId?: string | null
  readonly role?: string | null
  readonly privilegeTier?: string | null
  /** Typed vault/seed privilege tier (`GridPrincipal.privilege`); absent / `null` => undeclared. */
  readonly privilege?: PersonaPrivilege | null
  /** Vault-attested platform scope (`GridPrincipal.platformScope`); absent => `false`. */
  readonly platformScope?: boolean
}

export interface DeepExtractedEntityId {
  readonly resourceId: string
  readonly fieldName: string
  readonly entityKind: string
  readonly jsonPath: string
}

export interface PersonaObjectQuery {
  readonly ownerPersona?: string
  readonly entityKind?: string
  readonly fieldName?: string
  readonly limit?: number
}

export interface LiveResponseIngestInput {
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly status: number
  readonly ownerPersona: string
  readonly bodyText?: string
  readonly responseJson?: unknown
  readonly canaryMarker?: string
  readonly secrets?: readonly NamedSecret[]
}

export interface RedirectOrPathIngestInput {
  readonly origin: string
  readonly urlOrPath: string
  readonly ownerPersona: string
  readonly status?: number
  readonly secrets?: readonly NamedSecret[]
}

/** Per persona: distinct tenant-context header names, and distinct values per header name. */
export const MAX_TENANT_HEADERS_PER_PERSONA = 32

const MAX_DEEP_DEPTH = 14
const MAX_VISITED_NODES = 512
const MAX_ARRAY_ITEMS = 24
const MAX_IDS_PER_PAYLOAD = 32
const DEFAULT_MAX_ENTRIES = 400
const MAX_PARSE_BYTES = 64 * 1024

/**
 * Residual Heuristic (Debt): correlation / session / secret id-shaped keys that the id grammar would otherwise admit.
 * Privacy floor (a `sessionId` never enters the ledger); retire only behind a structural secret-key attestation.
 */
const EXCLUDED_NON_ENTITY_ID_KEYS: Readonly<Record<string, true>> = {
  requestid: true, traceid: true, correlationid: true, spanid: true, sessionid: true, tokenid: true, nonceid: true,
  csrfid: true, xsrfid: true, clientsecret: true, webhooksecret: true, signingsecret: true,
}

const SAFE_PATH_IDENT_RE = /^[A-Za-z0-9_-]{1,64}$/
/** Route framing, never a collection: a `/vN` version mount or a canonical protocol mount token. */
const VERSION_MOUNT_SEGMENT_RE = /^v\d+$/i
const PROTOCOL_MOUNT_SEGMENT_RE = /^(?:api|rest|graphql|trpc|rpc|jsonrpc)$/i
const isMountSegment = (seg: string): boolean => VERSION_MOUNT_SEGMENT_RE.test(seg) || PROTOCOL_MOUNT_SEGMENT_RE.test(seg)

const normalizeKey = (raw: string): string => raw.toLowerCase().replace(/[_-]/g, '')

/**
 * Exact normalized operation stem: a camelCase procedure identifier minus its leading lowercase head
 * (`createInvoice` -> `invoice`, `listInvoices` -> `invoice`); a single-word identifier is its own stem.
 */
function operationStemKind(ident: string): string | null {
  return entityKindFromKey(/^[a-z][a-z0-9]*([A-Z][A-Za-z0-9]*)$/.exec(ident)?.[1] ?? ident)
}

/**
 * Body of one host-minted operation id `<protocol>:<body>` (`gql:mutation:createX`, `trpc:post.get`,
 * `ns:/chat|event:message`): the head before the first `:` is the codec's protocol tag and never names an entity,
 * for every codec alike (no protocol list); op-type words left in the body are dropped per part
 * ({@link procedureEntityKind}).
 */
function opIdBody(opId: string): string {
  const trimmed = opId.trim()
  const colon = trimmed.indexOf(':')
  return colon > 0 ? trimmed.slice(colon + 1) : trimmed
}
/**
 * Codec-minted operation body that names no procedure: a persisted-query hash (`persisted:<sha256>`, the GraphQL
 * codec's canonical opId) or an over-budget slot (`truncated...`). Read from the codec's own head tag, never by
 * guessing whether a part looks like a hash.
 */
const isUnnamedOpBody = (body: string): boolean => /^(?:persisted|truncated)\b/i.test(body.trim())
/**
 * Entity named by one procedure / operation: a namespaced procedure names its innermost router namespace
 * (`invoice.get`, `admin.users.list` -> `user`); a bare one names its operation stem (`createInvoice`,
 * `Mutation.createInvoice` -> `invoice`; GraphQL root operation types name nothing, codec-unnamed bodies are dropped
 * upstream by {@link isUnnamedOpBody}).
 */
function procedureEntityKind(proc: string): string | null {
  if (isUnnamedOpBody(proc)) return null
  const parts = proc.trim().split(/[./:]/).filter(part => part !== '' && !isOpTypeWord(part))
  const namespace = parts.length >= 2 ? parts[parts.length - 2]! : null
  if (namespace) return entityKindFromKey(namespace)
  return parts[0] === undefined ? null : operationStemKind(parts[0])
}

const isIdSegment = (seg: string): boolean => seg.startsWith(':') || isOpaqueResourceId(seg)
const segmentKind = (seg: string): string | null => seg.includes('.') ? procedureEntityKind(seg) : entityKindFromKey(seg)
/** A collection-shaped segment: a dotted procedure, or a plural noun (its singular form differs). */
const isCollectionSegment = (seg: string): boolean => seg.includes('.') || singularizeEntity(seg) !== seg.toLowerCase()

/**
 * Collection named by a URL path (protocol mounts dropped): the segment directly before the last `:param` / opaque id
 * (`/client/<id>/items` -> `client`, `/api/v1/invoices/:id` -> `invoice`); else the last collection-shaped segment
 * (`/notes/new` -> `note`, `/api/trpc/post.create` -> `post`); else the last non-id segment.
 */
function entityKindFromPath(path?: string): string | null {
  const segs = (path?.split('?')[0]?.split('#')[0] ?? '').split('/').filter(seg => seg !== '' && !isMountSegment(seg))
  const lastId = segs.findLastIndex(isIdSegment)
  const beforeId = lastId > 0 && !isIdSegment(segs[lastId - 1]!) ? segmentKind(segs[lastId - 1]!) : null
  if (beforeId) return beforeId
  const reversed = segs.filter(seg => !isIdSegment(seg)).reverse()
  return firstEntityKindWith(reversed, segmentKind, seg => !isCollectionSegment(seg))
    ?? firstEntityKindWith(reversed, segmentKind, () => false)
}

/**
 * Entity kind of every procedure an operation id names, position-preserving: `trpc:batch:post.create,user.get` ->
 * `[post, user]`, `gql:batch:[gql:mutation:createX|gql:query:y]` -> `[x, y]`; persisted / truncated ids name none.
 */
export function entityKindsFromOpId(opId?: string): string[] {
  const bare = opIdBody(opId ?? '')
  if (!bare || isUnnamedOpBody(bare)) return []
  // A bracketed batch lists full member opIds; a `|` member after the first is a nested full opId (`msg:<t>|gql:<op>`).
  const bracketed = bare.toLowerCase().startsWith('batch:[')
  const members = bare.replace(/^batch:\[?/i, '').replace(/\]?(?::overflow)?$/i, '').split('|')
  const bodies = members.map((member, i) => (bracketed || i > 0 ? opIdBody(member) : member))
  return bodies.flatMap(body => body.split(',')).map(procedureEntityKind).filter((k): k is string => k !== null)
}

/** Entity named by an operation id; a batch names one only when it carries a single procedure (`trpc:batch:post.create`). */
function entityKindFromOpId(opId?: string): string | null {
  const bare = opIdBody(opId ?? '')
  if (/^batch:/i.test(bare) && /[,|]/.test(bare)) return null
  return entityKindsFromOpId(opId)[0] ?? null
}

/**
 * Entity named by a Next.js Server Action export (`createSurveyAction` -> `survey`): its exact operation stem (React's
 * `Action` export suffix is framing).
 */
export function entityKindFromActionExport(exportName: string | undefined): string | null {
  const name = (exportName ?? '').trim().replace(/Action$/, '')
  if (!/^[A-Za-z][A-Za-z0-9]{1,63}$/.test(name)) return null
  return operationStemKind(name)
}

/** Singular entity kind (`/api/projects/42/tasks/7` -> `task`; none => `resource`); a multiplexed endpoint's `opId` wins over its path. */
export function inferEntityKindFromPath(path: string, opId?: string): string {
  return entityKindFromOpId(opId) ?? entityKindFromPath(path) ?? 'resource'
}

function isSecretKey(rawKey: string): boolean {
  const norm = normalizeKey(rawKey)
  return Object.hasOwn(EXCLUDED_NON_ENTITY_ID_KEYS, norm) || runGraph.CAPTURED_WIRE_SECRET_FIELD_KEY_RE.test(rawKey)
}

function isSafeNonSecretEntityId(raw: unknown, keyed: boolean, secrets: readonly NamedSecret[] = []): string | null {
  if (typeof raw === 'number') {
    if (!Number.isSafeInteger(raw) || raw < 0 || raw > 9_007_199_254_740_991) return null
    return String(raw)
  }
  if (typeof raw !== 'string') return null
  const val = raw.trim()
  if (!val || val.length > 128) return null
  if (val.startsWith('cap:') || val.toLowerCase().includes('[redacted')) return null
  // `isOpaqueResourceId` rejects any whitespace (`String#trim` set == `\s`) before every other id shape.
  if (!isOpaqueResourceId(val, { keyed })) return null
  // Reuse Kovo's canonical redactor to guarantee no credential/JWT/API key ever enters the ledger.
  if (redact(val, secrets) !== val) return null
  return val
}

/**
 * Replayable tenant-context header value: structural header-name custody (`isTenantContextHeaderName`: never a
 * credential / transport / framing header) plus a safe non-secret id/slug value; `null` otherwise.
 */
export function tenantContextHeaderValue(name: string, raw: unknown, secrets: readonly NamedSecret[] = []): string | null {
  if (!isTenantContextHeaderName(name) || isSecretKey(name.trim().toLowerCase())) return null
  return isSafeTenantHeaderValue(raw, isSafeNonSecretEntityId, secrets)
}

/**
 * One id-key grammar (`baselineIdKeyKind`): `self` -> `primary` (`id`, `pk`, `nanoid`, `*Identifier`, ...), `ref` ->
 * `fk` (`<stem>Id` / `<stem>_id` / `<stem>Uuid`); anything else names no id. Secret / correlation keys veto FIRST.
 */
function classifyIdField(key: string): 'primary' | 'fk' | null {
  if (!key || isSecretKey(key)) return null
  const kind = baselineIdKeyKind(key)
  return kind === 'self' ? 'primary' : kind === 'ref' ? 'fk' : null
}

const isFkShapedKey = (key: string): boolean => classifyIdField(key) === 'fk'

/** Entity stem of an FK-shaped key (`orgId` / `org_id` / `orgUuid` -> `org`): the key minus its trailing id word. */
function fkEntityKind(key: string): string | null {
  if (!isFkShapedKey(key)) return null
  const trimmed = key.trim()
  const idWordLen = snakeKey(trimmed).split('_').at(-1)?.length ?? 0
  const stem = trimmed.slice(0, trimmed.length - idWordLen)
  return singularizeEntity(stem.endsWith('_') ? stem.slice(0, -1) : stem)
}

/** How an ancestor JSON key names the entity of an id below it (structural container skipping). */
type AncestorNaming = 'relation' | 'collection' | 'envelope'

interface AncestorKey {
  readonly key: string
  readonly naming: AncestorNaming
}

const isRecord = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v)

/** A record carries scalar entity attributes: a non-secret id-grammar key (other than `except`) on a scalar leaf. */
function hasScalarEntityAttribute(obj: Record<string, unknown>, except?: string): boolean {
  for (const [k, v] of Object.entries(obj)) {
    if (k !== except && (typeof v === 'string' || typeof v === 'number') && classifyIdField(k) !== null) return true
  }
  return false
}

/** Framing array: its items are records with no scalar entity attributes of their own (`edges: [{ node: {...} }]`). */
function isFramingArray(v: unknown): boolean {
  if (!Array.isArray(v) || v.length === 0) return false
  for (let i = 0; i < Math.min(v.length, MAX_ARRAY_ITEMS); i += 1) {
    const item: unknown = v[i]
    if (!isRecord(item) || hasScalarEntityAttribute(item)) return false
  }
  return true
}

/**
 * Structural naming of key `key` (holding `value`) inside record `parent`: a `relation` when the parent is itself an
 * entity (sibling scalar entity attributes); a `collection` when the value is a non-framing array or holds a framing
 * array (a connection: `invoices: { edges: [...] }`); otherwise an attribute-less `envelope` that is skipped.
 */
function ancestorNaming(parent: Record<string, unknown>, key: string, value: unknown): AncestorNaming {
  if (hasScalarEntityAttribute(parent, key)) return 'relation'
  if (Array.isArray(value)) return isFramingArray(value) ? 'envelope' : 'collection'
  return isRecord(value) && Object.values(value).some(isFramingArray) ? 'collection' : 'envelope'
}

/**
 * Entity kind of a primary id from its ancestor keys: the innermost relation key wins; else the request path's
 * collection; else the innermost collection key (`/graphql` connections); envelopes never name an entity.
 */
function primaryEntityKind(ancestors: readonly AncestorKey[], pathHint: string | null): string | null {
  const innermost = (naming: AncestorNaming): string | null => {
    for (let i = ancestors.length - 1; i >= 0; i -= 1) {
      if (ancestors[i]!.naming === naming) return entityKindFromKey(ancestors[i]!.key)
    }
    return null
  }
  return innermost('relation') ?? pathHint ?? innermost('collection')
}

/**
 * Extract non-secret entity IDs & secondary-FK slots across arbitrary GraphQL / batched tRPC SuperJSON / REST
 * nesting depth (no legacy depth-4 blindspot).
 */
export function extractDeepEntityIds(
  payload: unknown,
  opts: { readonly path?: string; readonly secrets?: readonly NamedSecret[]; readonly maxIds?: number } = {},
): DeepExtractedEntityId[] {
  if (!payload || typeof payload !== 'object') return []
  const maxIds = Math.max(1, Math.min(opts.maxIds ?? MAX_IDS_PER_PAYLOAD, 64))
  const secrets = opts.secrets ?? []
  const pathHint = entityKindFromPath(opts.path)
  const out: DeepExtractedEntityId[] = []
  const seen = new Set<string>()
  let visited = 0

  const walk = (node: unknown, depth: number, jsonPath: string, ancestors: readonly AncestorKey[]): void => {
    if (depth > MAX_DEEP_DEPTH || visited >= MAX_VISITED_NODES || out.length >= maxIds) return
    if (node === null || node === undefined || typeof node !== 'object') return
    visited += 1

    if (Array.isArray(node)) {
      const cap = Math.min(node.length, MAX_ARRAY_ITEMS)
      for (let i = 0; i < cap && out.length < maxIds; i += 1) {
        walk(node[i], depth + 1, `${jsonPath}[${i}]`, ancestors)
      }
      return
    }

    for (const [key, val] of Object.entries(node as Record<string, unknown>)) {
      if (out.length >= maxIds || visited >= MAX_VISITED_NODES) break
      if (isSecretKey(key)) continue
      const childPath = SAFE_PATH_IDENT_RE.test(key) ? `${jsonPath}.${key}` : `${jsonPath}[${JSON.stringify(key)}]`
      const kindMeta = classifyIdField(key)
      if (kindMeta && (typeof val === 'string' || typeof val === 'number')) {
        const clean = isSafeNonSecretEntityId(val, true, secrets)
        if (clean) {
          const entityKind = (kindMeta === 'fk' ? fkEntityKind(key) : primaryEntityKind(ancestors, pathHint))
            ?? pathHint ?? 'resource'
          const dedupKey = `${entityKind}|${key}|${clean}`
          if (!seen.has(dedupKey)) {
            seen.add(dedupKey)
            out.push({
              resourceId: clean,
              fieldName: key,
              entityKind,
              jsonPath: childPath,
            })
          }
        }
        continue
      }
      if (val && typeof val === 'object') {
        const naming = ancestorNaming(node as Record<string, unknown>, key, val)
        walk(val, depth + 1, childPath, naming === 'envelope' ? ancestors : [...ancestors, { key, naming }])
      }
    }
  }

  walk(payload, 0, '$', [])
  return out
}

/** Parse conventional persona labels (`org-a:owner`, `org-a:member`, `org-b:owner`, `anon`) into `{ tenant, role }`. */
export function parsePersonaIdentity(
  handle: string,
  registered?: ReadonlyMap<string, { readonly tenant: string; readonly role: PersonaRoleKind }>,
): { readonly tenant: string; readonly role: PersonaRoleKind } {
  const raw = handle.trim()
  const lower = raw.toLowerCase()
  if (!raw || lower === 'anon' || lower === 'anonymous' || lower === 'public') {
    return { tenant: 'public', role: 'anon' }
  }
  const exact = registered?.get(lower)
  if (exact) return exact

  // Support `tenant:role` (e.g. `org-a:owner`, `org-a:member`, `org-b:owner`) and `tenant/role`.
  const sepIdx = raw.includes(':') ? raw.indexOf(':') : raw.indexOf('/')
  if (sepIdx > 0 && sepIdx < raw.length - 1) {
    const tenant = raw.slice(0, sepIdx).trim().toLowerCase()
    const role = raw.slice(sepIdx + 1).trim().toLowerCase()
    if (tenant && role) return { tenant, role }
  }

  // No name-suffix role guessing: an undeclared handle is its own opaque tenant at the default member role.
  return { tenant: lower, role: 'member' }
}

function tryParseJson(raw?: string): unknown {
  if (typeof raw !== 'string') return undefined
  const trimmed = raw.trim()
  if (!trimmed || (trimmed[0] !== '{' && trimmed[0] !== '[')) return undefined
  try { return JSON.parse(trimmed.slice(0, MAX_PARSE_BYTES)) } catch { return undefined }
}

function normalizeSampleTemplate(method: string, path: string): string {
  const cleanPath = (path.split('?')[0] ?? '/').trim() || '/'
  return `${method.toUpperCase()} ${cleanPath}`
}

export class PersonaObjectLedger {
  private readonly entries = new Map<string, PersonaObjectEntry>()
  private readonly personaMeta = new Map<string, { readonly tenant: string; readonly role: PersonaRoleKind }>()
  private readonly tenantHeaderTracker: PersonaTenantHeaderTracker
  private readonly maxEntries: number

  constructor(opts: { readonly principals?: readonly (GridPrincipal | PersonaHint)[]; readonly maxEntries?: number } = {}) {
    this.maxEntries = Math.max(16, opts.maxEntries ?? DEFAULT_MAX_ENTRIES)
    this.tenantHeaderTracker = new PersonaTenantHeaderTracker({
      maxPerPersona: MAX_TENANT_HEADERS_PER_PERSONA,
      isSecretKey,
      isSafeEntityId: isSafeNonSecretEntityId,
      resolveIdentity: persona => parsePersonaIdentity(persona, this.personaMeta),
    })
    if (opts.principals) this.registerPrincipals(opts.principals)
  }

  get size(): number {
    return this.entries.size
  }

  /** Resolved `{ tenant, role }` for a persona handle (registered principal metadata first). */
  personaIdentity(persona: string): { readonly tenant: string; readonly role: PersonaRoleKind } {
    return parsePersonaIdentity(persona, this.personaMeta)
  }

  registerPrincipals(principals: readonly (GridPrincipal | PersonaHint)[]): void {
    for (const p of principals) {
      const key = p.id.trim().toLowerCase()
      if (!key) continue
      const parsed = parsePersonaIdentity(p.id)
      const explicitTenant = typeof p.tenantId === 'string' && p.tenantId.trim() && p.tenantId.trim().toLowerCase() !== 'unresolved'
        ? p.tenantId.trim().toLowerCase()
        : undefined
      const explicitRole = typeof p.role === 'string' && p.role.trim() && p.role.trim().toLowerCase() !== 'unknown'
        ? p.role.trim().toLowerCase()
        : undefined
      // Typed vault facts (`platformScope`, then the `privilege` tier) outrank the role string (`declaredPersonaRole`).
      const typedRole =
        p.platformScope === true || p.privilege
          ? declaredPersonaRole({ role: null, privilege: p.privilege ?? null, platformScope: p.platformScope === true })
          : null
      this.personaMeta.set(key, {
        tenant: explicitTenant ?? parsed.tenant,
        role: typedRole ?? explicitRole ?? parsed.role,
      })
    }
  }

  record(entry: PersonaObjectEntry, secrets: readonly NamedSecret[] = []): boolean {
    const cleanId = isSafeNonSecretEntityId(entry.resourceId, true, secrets)
    if (!cleanId) return false
    const ownerPersona = entry.ownerPersona.trim() || 'anon'
    const resolved = parsePersonaIdentity(ownerPersona, this.personaMeta)
    const tenant = entry.tenant.trim() && entry.tenant.trim().toLowerCase() !== 'unresolved'
      ? entry.tenant.trim().toLowerCase()
      : resolved.tenant
    const role = (entry.role?.trim() || resolved.role).toLowerCase()
    const entityKind = singularizeEntity(entry.entityKind || entityKindFromKey(entry.fieldName) || 'resource')
    const fieldName = entry.fieldName.trim() || 'id'
    const key = `${ownerPersona.toLowerCase()}|${entityKind}|${fieldName.toLowerCase()}|${cleanId}`
    const prev = this.entries.get(key)
    if (prev) {
      this.entries.set(key, {
        ...prev,
        ...(entry.origin && !prev.origin ? { origin: entry.origin } : {}),
        ...(entry.canaryMarker && !prev.canaryMarker ? { canaryMarker: entry.canaryMarker } : {}),
        ...(entry.sampleReadTemplate && !prev.sampleReadTemplate ? { sampleReadTemplate: entry.sampleReadTemplate } : {}),
        ...(entry.sampleMutateTemplate && !prev.sampleMutateTemplate ? { sampleMutateTemplate: entry.sampleMutateTemplate } : {}),
        ...(entry.scope && !prev.scope ? { scope: entry.scope } : {}),
      })
      return false
    }
    if (this.entries.size >= this.maxEntries) return false
    this.entries.set(key, {
      resourceId: cleanId,
      entityKind,
      ownerPersona,
      tenant,
      role,
      fieldName,
      mintSource: entry.mintSource,
      ...(entry.origin ? { origin: entry.origin } : {}),
      ...(entry.canaryMarker ? { canaryMarker: entry.canaryMarker } : {}),
      ...(entry.sampleReadTemplate ? { sampleReadTemplate: entry.sampleReadTemplate } : {}),
      ...(entry.sampleMutateTemplate ? { sampleMutateTemplate: entry.sampleMutateTemplate } : {}),
      ...(entry.scope ? { scope: entry.scope } : {}),
    })
    return true
  }

  /** Hydrate harvested resource samples from `Store.listResourceSamples(runId)` (`src/server/resource-harvest.ts`). */
  hydrateFromResourceSamples(samples: readonly ResourceSampleRow[], secrets: readonly NamedSecret[] = []): number {
    let added = 0
    for (const row of samples) {
      const ownerPersona = row.ownerPersona?.trim() || (row.authenticated ? 'authenticated' : 'anon')
      const { tenant, role } = parsePersonaIdentity(ownerPersona, this.personaMeta)
      const rawKey = (row.resourceKey || 'id').replace(/^(?:path|href|location|json):/i, '')
      const fieldName = rawKey || 'id'
      const entityKind = entityKindFromKey(fieldName)
        ?? entityKindFromPath(row.collectionPath || row.endpoint)
        ?? 'resource'
      const method = (row.method || 'GET').toUpperCase()
      const template = normalizeSampleTemplate(method, row.endpoint || row.collectionPath || '/')
      const isMut = isStateChangingMethod(method)
      const inserted = this.record({
        resourceId: row.resourceId,
        entityKind,
        ownerPersona,
        tenant,
        role,
        fieldName,
        mintSource: 'resource_harvest',
        ...(row.origin ? { origin: row.origin.toLowerCase() } : {}),
        ...(isMut ? { sampleMutateTemplate: template } : { sampleReadTemplate: template }),
      }, secrets)
      if (inserted) added += 1
    }
    return added
  }

  /** Record allowlisted non-secret tenant-context HTTP headers per persona (max 32/persona; never auth/cookie/secret). */
  recordObservedTenantHeaders(
    personaId: string,
    headers: Readonly<Record<string, unknown>> | null | undefined,
    opts: { readonly secrets?: readonly NamedSecret[]; readonly source?: TenantHeaderSource } = {},
  ): number {
    return this.tenantHeaderTracker.recordObserved(personaId, headers, opts)
  }

  /** List tenant headers personas actually sent (wire-observed / exemplar-replayed; never entity-derived guesses). */
  listTenantHeaders(personaId?: string): ObservedTenantHeader[] {
    return this.tenantHeaderTracker.list(personaId)
  }

  /** Ingest a Plane-1 `CapturedWireFrame`: observed tenant headers + JSON/Flight/path/request entity IDs. */
  ingestCapturedFrame(
    frame: runGraph.CapturedWireFrame,
    secrets: readonly NamedSecret[] = [],
  ): { readonly entitiesAdded: number; readonly headersAdded: number } {
    return ingestCapturedFrameWith(frame, secrets, {
      recordHeaders: (p, h, s) => this.recordObservedTenantHeaders(p, h, { secrets: s, source: 'observed_header' }),
      ingestResponsePayload: (f, payload, ownerPersona, sec) =>
        this.ingestLiveResponse({ origin: f.origin, method: f.method, path: f.pathAndQuery,
          status: f.status, ownerPersona, responseJson: payload, secrets: sec }).length,
      ingestPathIds: (f, ownerPersona, sec) =>
        this.ingestRedirectOrPathIds({ origin: f.origin, urlOrPath: f.pathAndQuery,
          ownerPersona, status: f.status, secrets: sec }).length,
      ingestRequestPayload: (f, payload, ownerPersona, sec) => {
        const { tenant, role } = parsePersonaIdentity(ownerPersona, this.personaMeta)
        const tpl = normalizeSampleTemplate(f.method, f.pathAndQuery)
        let added = 0
        for (const it of extractDeepEntityIds(payload, { path: f.pathTemplate, secrets: sec })) {
          const ok = this.record({
            resourceId: it.resourceId, entityKind: it.entityKind, ownerPersona, tenant, role,
            fieldName: it.fieldName, mintSource: 'browser', origin: f.origin.toLowerCase(),
            ...(f.isMutation ? { sampleMutateTemplate: tpl } : { sampleReadTemplate: tpl }),
          }, sec)
          if (ok) added += 1
        }
        return added
      },
    })
  }

  /** Ingest entity IDs from a live 2xx HTTP response (GraphQL / batched tRPC SuperJSON / REST). */
  ingestLiveResponse(input: LiveResponseIngestInput): PersonaObjectEntry[] {
    if (input.status < 200 || input.status >= 300) return []
    const parsed = input.responseJson !== undefined ? input.responseJson : tryParseJson(input.bodyText)
    if (!parsed || typeof parsed !== 'object') return []
    const extracted = extractDeepEntityIds(parsed, { path: input.path, ...(input.secrets ? { secrets: input.secrets } : {}) })
    if (extracted.length === 0) return []
    const ownerPersona = input.ownerPersona.trim() || 'anon'
    const { tenant, role } = parsePersonaIdentity(ownerPersona, this.personaMeta)
    const method = input.method.toUpperCase()
    const isCreateOrMut = isStateChangingMethod(method) || input.status === 201
    const template = normalizeSampleTemplate(method, input.path)
    const recorded: PersonaObjectEntry[] = []
    for (const item of extracted) {
      const entry: PersonaObjectEntry = {
        resourceId: item.resourceId,
        entityKind: item.entityKind,
        ownerPersona,
        tenant,
        role,
        fieldName: item.fieldName,
        mintSource: isCreateOrMut ? 'live_create' : 'resource_harvest',
        origin: input.origin.toLowerCase(),
        ...(input.canaryMarker ? { canaryMarker: input.canaryMarker } : {}),
        ...(isCreateOrMut ? { sampleMutateTemplate: template } : { sampleReadTemplate: template }),
      }
      if (this.record(entry, input.secrets ?? [])) recorded.push(entry)
    }
    return recorded
  }

  /**
   * Harvest parent entity IDs from authenticated same-origin redirect `Location` targets or 2xx final URLs
   * (any `/<collection>/<opaqueId>` pair, e.g. `/stores/<id>/orders`, `/organizations/<id>/projects/<id>`).
   */
  ingestRedirectOrPathIds(input: RedirectOrPathIngestInput): PersonaObjectEntry[] {
    const ownerPersona = input.ownerPersona.trim()
    if (!ownerPersona) return []
    const { tenant, role } = parsePersonaIdentity(ownerPersona, this.personaMeta)
    if (role === 'anon' || tenant === 'public' || tenant === 'unresolved') return []
    const secrets = input.secrets ?? []
    const candidates = extractRedirectPathEntities({
      origin: input.origin, urlOrPath: input.urlOrPath, ...(input.status !== undefined ? { status: input.status } : {}),
      isSecretKey, isMountSegment, isSafeEntityId: isSafeNonSecretEntityId, secrets,
    })
    const recorded: PersonaObjectEntry[] = []
    for (const c of candidates) {
      const entry: PersonaObjectEntry = {
        resourceId: c.resourceId, entityKind: c.entityKind, ownerPersona, tenant, role,
        fieldName: c.fieldName, mintSource: 'resource_harvest', origin: input.origin.toLowerCase(),
      }
      if (this.record(entry, secrets)) recorded.push(entry)
    }
    return recorded
  }

  /** Query ledger entries by owner / entity kind / field; FK-shaped (`baselineIdKeyKind` `ref`) fields rank ahead of primary ids within a role rank. */
  query(filter: PersonaObjectQuery = {}): PersonaObjectEntry[] {
    const ownerLower = filter.ownerPersona?.trim().toLowerCase()
    const wantedKind = filter.entityKind ? singularizeEntity(filter.entityKind) : null
    const wantedField = filter.fieldName ? normalizeKey(filter.fieldName) : null

    const out: PersonaObjectEntry[] = []
    for (const entry of this.entries.values()) {
      if (ownerLower && entry.ownerPersona.toLowerCase() !== ownerLower) continue
      if (wantedKind) {
        const fieldStem = fkEntityKind(entry.fieldName) ?? entityKindFromKey(entry.fieldName)
        if (entry.entityKind !== wantedKind && fieldStem !== wantedKind) continue
      }
      if (wantedField && normalizeKey(entry.fieldName) !== wantedField) continue
      out.push(entry)
    }

    out.sort((a, b) =>
      rankRole(b.role) - rankRole(a.role)
      || Number(isFkShapedKey(b.fieldName)) - Number(isFkShapedKey(a.fieldName))
      || a.ownerPersona.localeCompare(b.ownerPersona)
      || a.entityKind.localeCompare(b.entityKind)
      || a.resourceId.localeCompare(b.resourceId),
    )
    return filter.limit !== undefined && filter.limit > 0 ? out.slice(0, filter.limit) : out
  }

  list(): PersonaObjectEntry[] {
    return [...this.entries.values()]
  }
}

/** Hydrate a `PersonaObjectLedger` at run start from storage `listResourceSamples(runId)` (a required storage member). */
export function hydratePersonaLedgerFromStorage(
  ledger: PersonaObjectLedger,
  storage: { readonly listResourceSamples: (runId: string) => readonly ResourceSampleRow[] },
  runId: string,
  secrets: readonly NamedSecret[] = [],
): number {
  const rows = storage.listResourceSamples(runId)
  return rows.length > 0 ? ledger.hydrateFromResourceSamples(rows, secrets) : 0
}
