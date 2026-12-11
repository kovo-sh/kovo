/**
 * Protocol-Agnostic Envelope Entity-ID Extractor (`layer: core`, non-kernel). Pure, synchronous, zero I/O, static
 * regexes. An entity id is decided by VALUE shape (a field NAME never makes a slot an entity slot); an untyped raw
 * body only takes the GraphQL path when the single spec parser accepts it as an executable document.
 */
import { normalizeRouteTemplate } from '../core/url/route-template.ts'
import {
  decodeWireEnvelope,
  type SlotNode,
  type SlotTree,
  type WireEnvelopeInput,
} from './slot-codec.ts'
import { isGraphqlDocument } from './slot-codec-graphql.ts'

export interface EnvelopeEntityIdInput extends WireEnvelopeInput {
  readonly explicitEntityId?: string
}

// kovo-cap: physical:ENTITY_ID_SEGMENT_GUARD — one route segment: longer values are never object ids / are clipped.
const MAX_ENTITY_ID_CHARS = 256
const ID_CHARSET_RE = /^[A-Za-z0-9_.~-]+$/
const FORM_BODY_RE = /^[A-Za-z0-9_%.+-]+=[^&]*(?:&[A-Za-z0-9_%.+-]+=[^&]*)*$/

const isPatchableLeaf = (n: SlotNode | undefined): n is SlotNode =>
  Boolean(
    n?.mutable &&
    n.kind === 'scalar' &&
    !n.meta?.protocolControl &&
    !n.meta?.flightSentinel &&
    !n.meta?.flightControlPart,
  )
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

function decodeForExtraction(req: WireEnvelopeInput): SlotTree {
  const tree = decodeWireEnvelope(req)
  const trimmed = req.body?.trim() ?? ''
  if (tree.format !== 'empty' || !trimmed) return tree
  const ct = FORM_BODY_RE.test(trimmed)
    ? 'application/x-www-form-urlencoded'
    : isGraphqlDocument(trimmed)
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
