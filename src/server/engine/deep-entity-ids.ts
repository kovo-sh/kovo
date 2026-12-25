/**
 * Deep entity-id extraction over one decoded wire payload (GraphQL / batched tRPC SuperJSON / REST at any nesting depth):
 * every non-secret id-grammar field with the entity kind its structure names. Read by the Plane-1 `CapturedWireVault`
 * and the Plane-2 `WireTemplateCatalog`. Pure; never yields credentials, tokens, cookies, API keys, or secrets.
 */
import * as runGraph from '../core/ports/run-graph.ts'
import { redact, type NamedSecret } from '../redact.ts'
import { isOpaqueResourceId } from '../resource-harvest.ts'
import { snakeKey } from '../kernel/support/volatile-state-keys.ts'
import { baselineIdKeyKind } from '../verify/inline/live-tenancy-baseline-helpers.ts'

export interface DeepExtractedEntityId {
  readonly resourceId: string
  readonly fieldName: string
  readonly entityKind: string
  readonly jsonPath: string
}

const MAX_DEEP_DEPTH = 14
const MAX_VISITED_NODES = 512
const MAX_ARRAY_ITEMS = 24
const MAX_IDS_PER_PAYLOAD = 32

/**
 * Residual Heuristic (Debt): correlation / session / secret id-shaped keys that the id grammar would otherwise admit.
 * Privacy floor (a `sessionId` is never an entity id); retire only behind a structural secret-key attestation.
 */
const EXCLUDED_NON_ENTITY_ID_KEYS: Readonly<Record<string, true>> = {
  requestid: true,
  traceid: true,
  correlationid: true,
  spanid: true,
  sessionid: true,
  tokenid: true,
  nonceid: true,
  csrfid: true,
  xsrfid: true,
  clientsecret: true,
  webhooksecret: true,
  signingsecret: true,
}

const SAFE_PATH_IDENT_RE = /^[A-Za-z0-9_-]{1,64}$/
/** Route framing, never a collection: a `/vN` version mount or a canonical protocol mount token. */
const VERSION_MOUNT_SEGMENT_RE = /^v\d+$/i
const PROTOCOL_MOUNT_SEGMENT_RE = /^(?:api|rest|graphql|trpc|rpc|jsonrpc)$/i
const isMountSegment = (seg: string): boolean =>
  VERSION_MOUNT_SEGMENT_RE.test(seg) || PROTOCOL_MOUNT_SEGMENT_RE.test(seg)

const normalizeKey = (raw: string): string => raw.toLowerCase().replace(/[_-]/g, '')

const OP_TYPE_WORDS: ReadonlySet<string> = new Set(
  'query mutation subscription batch persisted truncated anonymous'.split(' '),
)

function singularizeEntity(raw: string): string {
  const s = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, '')
  if (!s) return 'resource'
  if (s.endsWith('ies') && s.length > 4) return `${s.slice(0, -3)}y`
  if (s.endsWith('ses') && s.length > 4) return s.slice(0, -2)
  if (s.endsWith('s') && !s.endsWith('ss') && s.length > 3) return s.slice(0, -1)
  return s
}

/** Exact normalized entity kind of one key (`project_id` / `projectId` -> `project`, `invoices` -> `invoice`). */
function entityKindFromKey(key: string): string | null {
  const trimmed = key.trim()
  if (!trimmed) return null
  if (trimmed.toLowerCase().endsWith('_id') && trimmed.length > 3)
    return singularizeEntity(trimmed.slice(0, -3))
  if (trimmed.endsWith('Id') && trimmed.length > 2) return singularizeEntity(trimmed.slice(0, -2))
  if (/^[a-zA-Z][a-zA-Z0-9_-]{1,36}$/.test(trimmed)) return singularizeEntity(trimmed)
  return null
}

function firstEntityKindWith(
  parts: readonly string[],
  toKind: (part: string) => string | null,
  skip: (part: string) => boolean,
): string | null {
  for (const part of parts) {
    if (!part || skip(part)) continue
    const fromKey = toKind(part)
    if (fromKey) return fromKey
  }
  return null
}

function isOpTypeWord(part: string): boolean {
  return OP_TYPE_WORDS.has(part.toLowerCase())
}

/**
 * Exact normalized operation stem: a camelCase procedure identifier minus its leading lowercase head
 * (`createInvoice` -> `invoice`, `listInvoices` -> `invoice`); a single-word identifier is its own stem.
 */
function operationStemKind(ident: string): string | null {
  return entityKindFromKey(/^[a-z][a-z0-9]*([A-Z][A-Za-z0-9]*)$/.exec(ident)?.[1] ?? ident)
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
  const parts = proc
    .trim()
    .split(/[./:]/)
    .filter(part => part !== '' && !isOpTypeWord(part))
  const namespace = parts.length >= 2 ? parts[parts.length - 2]! : null
  if (namespace) return entityKindFromKey(namespace)
  return parts[0] === undefined ? null : operationStemKind(parts[0])
}

const isIdSegment = (seg: string): boolean => seg.startsWith(':') || isOpaqueResourceId(seg)
const segmentKind = (seg: string): string | null =>
  seg.includes('.') ? procedureEntityKind(seg) : entityKindFromKey(seg)
/** A collection-shaped segment: a dotted procedure, or a plural noun (its singular form differs). */
const isCollectionSegment = (seg: string): boolean =>
  seg.includes('.') || singularizeEntity(seg) !== seg.toLowerCase()

/**
 * Collection named by a URL path (protocol mounts dropped): the segment directly before the last `:param` / opaque id
 * (`/client/<id>/items` -> `client`, `/api/v1/invoices/:id` -> `invoice`); else the last collection-shaped segment
 * (`/notes/new` -> `note`, `/api/trpc/post.create` -> `post`); else the last non-id segment.
 */
function entityKindFromPath(path?: string): string | null {
  const segs = (path?.split('?')[0]?.split('#')[0] ?? '')
    .split('/')
    .filter(seg => seg !== '' && !isMountSegment(seg))
  const lastId = segs.findLastIndex(isIdSegment)
  const beforeId =
    lastId > 0 && !isIdSegment(segs[lastId - 1]!) ? segmentKind(segs[lastId - 1]!) : null
  if (beforeId) return beforeId
  const reversed = segs.filter(seg => !isIdSegment(seg)).reverse()
  return (
    firstEntityKindWith(reversed, segmentKind, seg => !isCollectionSegment(seg)) ??
    firstEntityKindWith(reversed, segmentKind, () => false)
  )
}

function isSecretKey(rawKey: string): boolean {
  const norm = normalizeKey(rawKey)
  return (
    Object.hasOwn(EXCLUDED_NON_ENTITY_ID_KEYS, norm) ||
    runGraph.CAPTURED_WIRE_SECRET_FIELD_KEY_RE.test(rawKey)
  )
}

function isSafeNonSecretEntityId(
  raw: unknown,
  keyed: boolean,
  secrets: readonly NamedSecret[] = [],
): string | null {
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
  // Reuse Kovo's canonical redactor to guarantee no credential/JWT/API key is ever extracted.
  if (redact(val, secrets) !== val) return null
  return val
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

const isRecord = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

/** A record carries scalar entity attributes: a non-secret id-grammar key (other than `except`) on a scalar leaf. */
function hasScalarEntityAttribute(obj: Record<string, unknown>, except?: string): boolean {
  for (const [k, v] of Object.entries(obj)) {
    if (
      k !== except &&
      (typeof v === 'string' || typeof v === 'number') &&
      classifyIdField(k) !== null
    )
      return true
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
function ancestorNaming(
  parent: Record<string, unknown>,
  key: string,
  value: unknown,
): AncestorNaming {
  if (hasScalarEntityAttribute(parent, key)) return 'relation'
  if (Array.isArray(value)) return isFramingArray(value) ? 'envelope' : 'collection'
  return isRecord(value) && Object.values(value).some(isFramingArray) ? 'collection' : 'envelope'
}

/**
 * Entity kind of a primary id from its ancestor keys: the innermost relation key wins; else the request path's
 * collection; else the innermost collection key (`/graphql` connections); envelopes never name an entity.
 */
function primaryEntityKind(
  ancestors: readonly AncestorKey[],
  pathHint: string | null,
): string | null {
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
  opts: {
    readonly path?: string
    readonly secrets?: readonly NamedSecret[]
    readonly maxIds?: number
  } = {},
): DeepExtractedEntityId[] {
  if (!payload || typeof payload !== 'object') return []
  const maxIds = Math.max(1, Math.min(opts.maxIds ?? MAX_IDS_PER_PAYLOAD, 64))
  const secrets = opts.secrets ?? []
  const pathHint = entityKindFromPath(opts.path)
  const out: DeepExtractedEntityId[] = []
  const seen = new Set<string>()
  let visited = 0

  const walk = (
    node: unknown,
    depth: number,
    jsonPath: string,
    ancestors: readonly AncestorKey[],
  ): void => {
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
      const childPath = SAFE_PATH_IDENT_RE.test(key)
        ? `${jsonPath}.${key}`
        : `${jsonPath}[${JSON.stringify(key)}]`
      const kindMeta = classifyIdField(key)
      if (kindMeta && (typeof val === 'string' || typeof val === 'number')) {
        const clean = isSafeNonSecretEntityId(val, true, secrets)
        if (clean) {
          const entityKind =
            (kindMeta === 'fk' ? fkEntityKind(key) : primaryEntityKind(ancestors, pathHint)) ??
            pathHint ??
            'resource'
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
        walk(
          val,
          depth + 1,
          childPath,
          naming === 'envelope' ? ancestors : [...ancestors, { key, naming }],
        )
      }
    }
  }

  walk(payload, 0, '$', [])
  return out
}
