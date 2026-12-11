/**
 * Structured request document of a `ctx.prove` arm, the one view every arm param lookup / rewrite shares:
 *   - `armRequestDocumentOf` decodes a normalized arm through `decodeProtocolRequest` (via `protocolRequestOfArm`):
 *     a JSON body, urlencoded / multipart fields, a text body, or a GET-carried document (tRPC `input`, GraphQL
 *     `query` / `variables` / `operationName`) that reads as the same `body:` leaves its POST twin exposes.
 */
import { protocolRequestOfArm } from '../../protocol/investigator-status.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import { safeJsonParse } from '../../core/ports/store-primitives.ts'
import { formRecordOf } from '../../protocol/request-body-encoder.ts'
import { asRecord } from '../../verify-claims.ts'

export type ArmDocumentCarrier =
  | 'json'
  | 'form'
  | 'multipart'
  | 'text'
  | 'query_input'
  | 'query_envelope'

export interface ArmRequestDocument {
  readonly carrier: ArmDocumentCarrier
  /** JSON value, field record, raw text (`text`), or the GET-carried document. */
  readonly document: unknown
  /** URL query keys the document is carried in (GET carriers only). */
  readonly queryKeys: readonly string[]
}

/** Top-level fields of a GraphQL-over-HTTP request document. */
const GRAPHQL_DOCUMENT_KEYS: readonly string[] = Object.freeze([
  'query',
  'variables',
  'operationName',
])
const parseJsonText = (text: string): unknown => safeJsonParse<unknown>(text, undefined)
const MULTIPART_RE = /^\s*multipart\/form-data\b/i

function contentTypeOf(headers: unknown): string {
  const rec = asRecord(headers) ?? {}
  const key = Object.keys(rec).find(k => k.toLowerCase() === 'content-type')
  return key !== undefined && typeof rec[key] === 'string' ? (rec[key] as string) : ''
}

function querySplit(path: string): { readonly base: string; readonly params: URLSearchParams } {
  const q = path.indexOf('?')
  if (q < 0) return { base: path, params: new URLSearchParams() }
  const hash = path.indexOf('#', q)
  return {
    base: path.slice(0, q),
    params: new URLSearchParams(path.slice(q + 1, hash < 0 ? undefined : hash)),
  }
}

/** The arm's structured request document, decoded through the shared protocol codecs; `null` when bodiless. */
export function armRequestDocumentOf(
  arm: Readonly<Record<string, unknown>>,
): ArmRequestDocument | null {
  const req = protocolRequestOfArm(arm)
  const body = typeof req.body === 'string' ? req.body : ''
  if (body.trim()) {
    const parsed = parseJsonText(body)
    if (parsed !== null && typeof parsed === 'object')
      return { carrier: 'json', document: parsed, queryKeys: [] }
    if (MULTIPART_RE.test(contentTypeOf(req.headers))) {
      const decoded = decodeProtocolRequest(req)
      const fields: Record<string, unknown> = {}
      for (const s of decoded.argSlots)
        if (s.location === 'body') fields[s.name] = decoded.args[s.name]
      if (Object.keys(fields).length > 0)
        return { carrier: 'multipart', document: fields, queryKeys: [] }
    }
    if (body.includes('=')) return { carrier: 'form', document: formRecordOf(body), queryKeys: [] }
    return { carrier: 'text', document: body, queryKeys: [] }
  }
  if ((req.method ?? 'GET').toUpperCase() !== 'GET') return null
  const { transport } = decodeProtocolRequest(req)
  const { params } = querySplit(req.path)
  if (transport === 'trpc') {
    const input = params.get('input')
    const doc = input === null ? undefined : parseJsonText(input)
    return doc === undefined
      ? null
      : { carrier: 'query_input', document: doc, queryKeys: ['input'] }
  }
  if (transport !== 'graphql') return null
  const envelope: Record<string, unknown> = {}
  for (const k of GRAPHQL_DOCUMENT_KEYS) {
    const raw = params.get(k)
    if (raw === null) continue
    const parsed = k === 'query' ? undefined : parseJsonText(raw)
    envelope[k] = parsed !== null && typeof parsed === 'object' ? parsed : raw
  }
  const queryKeys = Object.keys(envelope)
  return queryKeys.length > 0 ? { carrier: 'query_envelope', document: envelope, queryKeys } : null
}
