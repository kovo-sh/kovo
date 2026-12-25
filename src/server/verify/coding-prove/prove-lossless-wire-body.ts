/**
 * Lossless request-body grammars for prove-host custody (`layer: verify`): JSON decoded by the RFC 8259 grammar keeping
 * every repeated object key in wire order (never `JSON.parse` last-wins), and the named parts of a header-declared
 * `multipart/form-data` envelope in order. The body view that picks a grammar by the declared media type is
 * `requestBodyViewOf` (`prove-csrf-token-carrier.ts`).
 */
import {
  orderedJsonReading,
  parseWireJsonText,
  type WireJson,
  type WireJsonNode,
} from '../../core/json/wire-json.ts'
import { decodeMultipartEnvelope } from '../../protocol/operation-ir.ts'
import { foldWirePairs } from '../wire-key-fold.ts'

export const isPlainRecord = (v: unknown): v is Readonly<Record<string, unknown>> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

/** Lossless JSON value: an object keeps EVERY member in wire order, a repeated key included (never last-wins). */
export type JsonNode = WireJsonNode
export type JsonObjectNode = Extract<WireJsonNode, { readonly members: unknown }>

export const isObjectNode = (v: JsonNode): v is JsonObjectNode =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

/**
 * Every member occurrence of a wire JSON reading. The host's own JSON gate applies: only a document that is an object,
 * array or string is JSON. Any other text is `undefined` (undecoded).
 */
export function wireJsonNodeOf(wj: WireJson): JsonNode | undefined {
  if (wj.kind === 'invalid_or_truncated') return undefined
  const node = orderedJsonReading(wj)
  return typeof node === 'string' || (typeof node === 'object' && node !== null) ? node : undefined
}

/** {@link wireJsonNodeOf} of raw wire text. */
export const losslessJsonOf = (text: string): JsonNode | undefined =>
  wireJsonNodeOf(parseWireJsonText(text))

/** A host-encoded JSON value (no wire text to read) as a node: a JS object cannot hold a repeated key. */
export function jsonNodeOf(v: unknown): JsonNode {
  if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') return v
  if (Array.isArray(v)) return v.map(jsonNodeOf)
  if (isPlainRecord(v)) return { members: Object.entries(v).map(([k, x]) => [k, jsonNodeOf(x)]) }
  return null
}

/** Named `multipart/form-data` parts of the boundary `contentType` declares, in order (file parts keep raw text), else `null`. */
export function multipartPairsOf(
  contentType: string | undefined,
  body: string,
): readonly (readonly [string, string])[] | null {
  const env = decodeMultipartEnvelope(contentType, body)
  if (env === null || env.boundarySource !== 'header') return null
  return env.parts.flatMap(p => (p.name === null ? [] : [[p.name, p.rawBody] as const]))
}

/** Ordered fields folded into one record: a field sent more than once keeps every value, in order. */
export function foldPairs(
  pairs: readonly (readonly [string, string])[],
): Record<string, string | string[]> {
  return foldWirePairs(pairs)
}
