/**
 * Protocol-Agnostic `EntitySlot` Resolver & Envelope Entity-ID Extractor (`layer: core`, non-kernel).
 * Pure, synchronous, zero I/O, static regexes. Priority: explicit -> ledger -> template -> attested -> object-id value
 * shape (a field NAME never makes a slot an entity slot).
 */
import { normalizeRouteTemplate, placeholderName } from '../core/url/route-template.ts'
import { decodeProtocolRequest } from './operation-ir.ts'
import { isRfcImmutableHeader, normalizeHeaderNameSet } from './slot-codec-framings.ts'
import {
  decodeWireEnvelope,
  type SlotLocation,
  type SlotNode,
  type SlotTree,
  type WireEnvelopeInput,
} from './slot-codec.ts'

export type EntitySlotResolutionSource =
  | 'explicit_slot_path'
  | 'ledger_value_match'
  | 'template_param'
  | 'attested_reflection'
  | 'object_id_value'

export interface EntitySlot {
  readonly slotPath: string
  readonly fieldName: string
  readonly location: SlotLocation
  readonly value: string
  readonly source: EntitySlotResolutionSource
  readonly priority: 1 | 2 | 3 | 4 | 5
  readonly pathSegmentIndex?: number
  readonly batchIndex?: number
  readonly superjson?: boolean
  /** Caller-declared tenant-selector key: never swept by `patchAllMatches` unless its `fieldName` is requested. */
  readonly tenantSelector?: boolean
}

export interface ResolveEntitySlotsContext {
  readonly explicitSlotPath?: string
  readonly ledgerValues?: Iterable<string>
  readonly originalValue?: string
  readonly attestedValues?: Iterable<string>
  readonly fieldName?: string
  readonly preferredLocation?: SlotLocation
  readonly batchIndex?: number
  /** Caller-declared credential header names excluded from attested header value matching. */
  readonly credentialHeaders?: ReadonlySet<string>
  /**
   * Caller-declared tenant-selector field names (from the program / schema model, never a hardcoded vocabulary):
   * matching slots rank below entity IDs within the value-shape tier and are flagged `tenantSelector`.
   */
  readonly tenantSelectorKeys?: Iterable<string>
}

export interface EnvelopeEntityIdInput extends WireEnvelopeInput {
  readonly explicitEntityId?: string
}

/** Probe-template entity macro (`{{id}}`, substituted by the request compiler). */
const ENTITY_ID_MACRO = '{{id}}'
// kovo-cap: physical:ENTITY_ID_SEGMENT_GUARD — one route segment: longer values are never object ids / are clipped.
const MAX_ENTITY_ID_CHARS = 256
const ID_CHARSET_RE = /^[A-Za-z0-9_.~-]+$/
const FORM_BODY_RE = /^[A-Za-z0-9_%.+-]+=[^&]*(?:&[A-Za-z0-9_%.+-]+=[^&]*)*$/
const GQL_RAW_PREFIX_RE = /^(?:#[^\n]*\n|\s)*(?:query|mutation|subscription|\{)/i

const normKey = (raw: string): string => raw.trim().toLowerCase().replace(/[_-]/g, '')
const isPatchableLeaf = (n: SlotNode | undefined): n is SlotNode =>
  Boolean(
    n?.mutable &&
    n.kind === 'scalar' &&
    !n.meta?.protocolControl &&
    !n.meta?.flightSentinel &&
    !n.meta?.flightControlPart,
  )
const leafName = (l: SlotNode): string =>
  (typeof l.meta?.logicalFieldName === 'string' && l.meta.logicalFieldName) ||
  (typeof l.meta?.paramName === 'string' && l.meta.paramName) ||
  l.name
const scalarText = (v: SlotNode['value']): string | null =>
  typeof v === 'string' ? v : typeof v === 'number' && Number.isFinite(v) ? String(v) : null
/**
 * Concrete object id by VALUE shape alone: the canonical route normalizer folds it to `:id` (UUID / ULID / CUID /
 * numeric / hex / prefixed opaque tokens). Field names never decide. Bounded to one `MAX_ENTITY_ID_CHARS` segment first.
 */
const isObjectIdValue = (val: string): boolean =>
  val.length <= MAX_ENTITY_ID_CHARS &&
  ID_CHARSET_RE.test(val) &&
  normalizeRouteTemplate(`/${val}`) === '/:id'
const isTenantSelector = (l: SlotNode, keys: ReadonlySet<string>): boolean =>
  keys.size > 0 && (keys.has(normKey(l.name)) || keys.has(normKey(leafName(l))))
const isRpcFmt = (fmt: SlotTree['format']): boolean =>
  fmt === 'graphql-json' ||
  fmt === 'graphql-raw' ||
  fmt === 'jsonrpc' ||
  fmt.startsWith('trpc-') ||
  fmt.startsWith('next-flight-')

function leafOrderScore(l: SlotNode, tree: SlotTree, pref?: SlotLocation): number {
  const b = pref && l.location === pref ? -50 : 0
  if (tree.format === 'graphql-json' || tree.format === 'graphql-raw') {
    return b + (l.meta?.graphqlVariable ? 1 : l.meta?.graphqlInlineArg ? 2 : 20)
  }
  if (tree.format.startsWith('trpc-')) {
    return b + (l.meta?.trpc && l.location === (tree.method === 'GET' ? 'query' : 'body') ? 1 : 20)
  }
  if (tree.format === 'jsonrpc') return b + (l.meta?.jsonrpc && l.location === 'body' ? 1 : 20)
  if (tree.format.startsWith('next-flight-')) return b + (l.location === 'body' ? 1 : 20)
  const rank =
    l.location === 'path' ? 1 : l.location === 'query' ? 2 : l.location === 'body' ? 3 : 4
  return b + rank
}

function toEntitySlot(
  l: SlotNode,
  tree: SlotTree,
  source: EntitySlotResolutionSource,
  priority: 1 | 2 | 3 | 4 | 5,
  tenantKeys: ReadonlySet<string>,
): EntitySlot {
  const pathIdx = typeof l.meta?.pathSegmentIndex === 'number' ? l.meta.pathSegmentIndex : undefined
  const rb = l.meta?.batchIndex
  const batchIdx =
    typeof rb === 'number'
      ? rb
      : typeof rb === 'string' && /^\d+$/.test(rb)
        ? Number(rb)
        : undefined
  return {
    slotPath: l.path,
    fieldName: leafName(l),
    location: l.location,
    value: scalarText(l.value) ?? '',
    source,
    priority,
    ...(pathIdx !== undefined ? { pathSegmentIndex: pathIdx } : {}),
    ...(batchIdx !== undefined ? { batchIndex: batchIdx } : {}),
    ...(tree.format.startsWith('trpc-')
      ? { superjson: Boolean(l.meta?.superjson || tree.framing.trpc?.superjson) }
      : {}),
    ...(isTenantSelector(l, tenantKeys) ? { tenantSelector: true } : {}),
  }
}

function toValueSet(values: Iterable<string> | undefined, extra?: string): Set<string> {
  const out = new Set<string>()
  if (extra?.trim()) out.add(extra.trim())
  if (values) for (const v of values) if (v.trim()) out.add(v.trim())
  return out
}

function dynamicPathIndices(tree: SlotTree): Set<number> {
  const out = new Set<number>()
  if (isRpcFmt(tree.format)) return out
  const norm = decodeProtocolRequest({ method: tree.method, path: tree.path })
    .key.pathTemplate.split('/')
    .filter(Boolean)
  if (norm.length === tree.framing.pathSegments.length) {
    norm.forEach((s, i) => {
      if (placeholderName(s) !== undefined) out.add(i)
    })
  }
  return out
}

/**
 * Resolve entity-carrying `EntitySlot`s from `tree` in strict deterministic priority:
 * `explicit_slot_path` -> `ledger_value_match` -> `template_param` -> `attested_reflection` -> `object_id_value` (a
 * scalar whose VALUE is a concrete object id per the canonical route normalizer). Field names never decide; immutable
 * protocol-control nodes are never emitted, and an envelope with no such slot resolves to `[]` (callers fail closed).
 */
export function resolveEntitySlots(tree: SlotTree, ctx?: ResolveEntitySlotsContext): EntitySlot[] {
  const out: EntitySlot[] = []
  const seen = new Set<string>()
  const tenantKeys = new Set([...(ctx?.tenantSelectorKeys ?? [])].map(normKey).filter(Boolean))
  const push = (l: SlotNode, src: EntitySlotResolutionSource, prio: 1 | 2 | 3 | 4 | 5): void => {
    if (seen.has(l.path)) return
    seen.add(l.path)
    out.push(toEntitySlot(l, tree, src, prio, tenantKeys))
  }

  if (ctx?.explicitSlotPath) {
    const node = tree.nodes.get(ctx.explicitSlotPath)
    if (isPatchableLeaf(node)) push(node, 'explicit_slot_path', 1)
  }

  const patchable = tree.leaves.filter(
    l =>
      isPatchableLeaf(l) &&
      (ctx?.batchIndex === undefined ||
        l.meta?.batchIndex === undefined ||
        Number(l.meta.batchIndex) === ctx.batchIndex),
  )
  const ordered = [
    ...patchable.filter(l => l.location === 'path').reverse(),
    ...patchable.filter(l => l.location !== 'path'),
  ].sort(
    (a, b) =>
      leafOrderScore(a, tree, ctx?.preferredLocation) -
      leafOrderScore(b, tree, ctx?.preferredLocation),
  )

  const credSet = normalizeHeaderNameSet([
    ...(tree.framing.credentialHeaders ?? []),
    ...(ctx?.credentialHeaders ?? []),
  ])
  const attestableHeaders = [...tree.nodes.values()].filter(
    n =>
      n.location === 'header' &&
      n.kind === 'scalar' &&
      !n.mutable &&
      n.meta?.protocolControl !== true &&
      !isRfcImmutableHeader(n.name) &&
      !credSet?.has(n.name.toLowerCase()),
  )
  const exactPool = [...ordered, ...attestableHeaders]
  const pushExact = (vals: Set<string>, src: EntitySlotResolutionSource, p: 2 | 4): void => {
    if (vals.size === 0) return
    for (const l of exactPool) {
      const s = scalarText(l.value)
      if (s !== null && vals.has(s)) push(l, src, p)
    }
  }
  pushExact(toValueSet(ctx?.ledgerValues, ctx?.originalValue), 'ledger_value_match', 2)

  const wantNorm = ctx?.fieldName ? normKey(ctx.fieldName) : ''
  const tplLeaves = ordered.filter(l => {
    const s = scalarText(l.value)
    const tok = s?.trim()
    return (
      l.meta?.isTemplateParam === true ||
      (tok !== undefined && (tok === ENTITY_ID_MACRO || placeholderName(tok) !== undefined))
    )
  })
  if (wantNorm)
    for (const l of tplLeaves) if (normKey(leafName(l)) === wantNorm) push(l, 'template_param', 3)
  for (const l of tplLeaves) push(l, 'template_param', 3)
  // Dynamic REST path segments are template params (priority 3): they rank above every priority-4/5 slot.
  const dynIdxs = dynamicPathIndices(tree)
  for (const l of ordered) {
    const idx = l.meta?.pathSegmentIndex
    if (l.location === 'path' && typeof idx === 'number' && dynIdxs.has(idx))
      push(l, 'template_param', 3)
  }

  pushExact(toValueSet(ctx?.attestedValues), 'attested_reflection', 4)

  // Value shape (priority 5): RPC paths are transport endpoints, headers are never entity carriers. Entity ids first,
  // then caller-declared tenant selectors: a tenant key is never the default target.
  const shapeLeaves = ordered.filter(l => {
    const s = scalarText(l.value)
    if (l.location === 'header' || (l.location === 'path' && isRpcFmt(tree.format))) return false
    return s !== null && isObjectIdValue(s.trim())
  })
  for (const l of shapeLeaves) if (!isTenantSelector(l, tenantKeys)) push(l, 'object_id_value', 5)
  for (const l of shapeLeaves) push(l, 'object_id_value', 5)

  // Stable: push order within a priority is preserved; output is always sorted by priority.
  return out.sort((a, b) => a.priority - b.priority)
}

function decodeForExtraction(req: WireEnvelopeInput): SlotTree {
  const tree = decodeWireEnvelope(req)
  const trimmed = req.body?.trim() ?? ''
  if (tree.format !== 'empty' || !trimmed) return tree
  const ct = FORM_BODY_RE.test(trimmed)
    ? 'application/x-www-form-urlencoded'
    : GQL_RAW_PREFIX_RE.test(trimmed) && trimmed.includes('(')
      ? 'application/graphql'
      : ''
  return ct
    ? decodeWireEnvelope({ ...req, headers: { ...(req.headers ?? {}), 'content-type': ct } })
    : tree
}

/**
 * Extract entity IDs carried across path, query-JSON, GraphQL vars/inline args/raw, tRPC
 * SuperJSON/batch, JSON-RPC `params.*`, form-urlencoded, multipart, and Next-Flight: the explicit entity id, every
 * scalar whose VALUE is a concrete object id per the canonical route normalizer, and the tRPC scalar `input`.
 */
export function extractEnvelopeEntityIds(req: EnvelopeEntityIdInput): string[] {
  const ids = new Set<string>()
  const addId = (raw: string): void => {
    if (raw.trim()) ids.add(raw.trim().slice(0, MAX_ENTITY_ID_CHARS))
  }
  if (req.explicitEntityId) addId(req.explicitEntityId)
  const tree = decodeForExtraction(req)
  const isTrpc = tree.format.startsWith('trpc-')
  for (const l of tree.leaves) {
    if (!isPatchableLeaf(l)) continue
    const val = scalarText(l.value)
    if (val === null || !val.trim()) continue
    if (l.location === 'path') {
      if (!isTrpc && isObjectIdValue(val)) addId(val)
      continue
    }
    if (l.location === 'header') continue
    // Protocol-structural primaries (tRPC scalar `input`) or a concrete object-id value; key names never decide.
    if ((l.meta?.trpc === true && l.name === 'input') || isObjectIdValue(val)) addId(val)
  }
  return [...ids]
}
