/**
 * Structured request document of a `ctx.prove` arm, the one view every arm param lookup / rewrite shares:
 *   - `armRequestDocumentOf` decodes a normalized arm through `decodeProtocolRequest` (via `protocolRequestOfArm`):
 *     a JSON body, urlencoded / multipart fields, a text body, or a GET-carried document (tRPC `input`, GraphQL
 *     `query` / `variables` / `operationName`) that reads as the same `body:` leaves its POST twin exposes;
 *   - `withArmDocumentLeaf` rewrites one leaf at the structured-field level and hands the arm back as a structured
 *     carrier (`json` / `form` / `query` object), so the shared encoder URL-encodes reserved characters exactly once;
 *   - `liftTemplateCarriers` moves placeholder-bearing URL query strings / urlencoded text bodies into structured
 *     `query` / `form` objects BEFORE placeholders render (a rendered `+ & % # =` never re-splits the wire shape).
 */
import { protocolRequestOfArm } from '../../protocol/investigator-status.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import { safeJsonParse } from '../../core/ports/store-primitives.ts'
import { formRecordOf } from '../../protocol/request-body-encoder.ts'
import { asRecord } from '../../verify-claims.ts'
import { GRAPHQL_DOCUMENT_KEYS } from './request-document-shaping.ts'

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

const TEMPLATE_MARK = '{{'
const parseJsonText = (text: string): unknown => safeJsonParse<unknown>(text, undefined)
const PATH_KEYS: readonly string[] = ['path', 'url', 'pathAndQuery', 'endpoint', 'route']
const MULTIPART_RE = /^\s*multipart\/form-data\b/i
const URLENCODED_RE = /^\s*application\/x-www-form-urlencoded\b/i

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

/** Path segments that address an object's prototype chain instead of a document field. */
const PROTOTYPE_SEGMENTS: readonly string[] = ['__proto__', 'constructor', 'prototype']

/**
 * Set one `a.b[0]` leaf in a cloned document; `null` when the path does not address an existing container.
 * Traversal follows OWN properties only, and a prototype-chain segment throws (fail closed): a caller-supplied
 * `body:__proto__.x` / `body:constructor.prototype.x` can never reach and mutate `Object.prototype`.
 */
function setLeaf(document: unknown, field: string, value: string): unknown {
  const segs = field
    .replace(/\[(\d+)\]/g, '.$1')
    .split('.')
    .filter(Boolean)
  const forbidden = segs.find(s => PROTOTYPE_SEGMENTS.includes(s))
  if (forbidden !== undefined) {
    throw new Error(`body field "${field}" addresses prototype segment "${forbidden}"; refusing.`)
  }
  if (segs.length === 0 || document === null || typeof document !== 'object') return null
  const clone = structuredClone(document) as Record<string, unknown>
  let cur: unknown = clone
  for (const seg of segs.slice(0, -1)) {
    cur =
      cur !== null && typeof cur === 'object' && Object.hasOwn(cur, seg)
        ? (cur as Record<string, unknown>)[seg]
        : null
  }
  if (cur === null || typeof cur !== 'object') return null
  ;(cur as Record<string, unknown>)[segs.at(-1)!] = value
  return clone
}

/**
 * `body:<field>` rewrite at the structured-field level: the arm returns as a `json` / `form` / URL `query` carrier
 * (encoded once by the shared encoder). `null` when the arm carries no addressable document (callers fall back to a
 * raw text body). A multipart part cannot be rebuilt from its decoded value, so it fails closed.
 */
export function withArmDocumentLeaf(
  arm: Readonly<Record<string, unknown>>,
  field: string,
  value: string,
): Record<string, unknown> | null {
  const doc = armRequestDocumentOf(arm)
  if (!doc || doc.carrier === 'text') return null
  if (doc.carrier === 'multipart') {
    throw new Error(
      `multipart field "${field}" cannot be rewritten in place; pass the arm as multipart parts.`,
    )
  }
  const next = setLeaf(doc.document, field, value)
  if (next === null) return null
  const { body: _b, json: _j, jsonBody: _jb, textBody: _tb, form: _f, ...rest } = arm
  if (doc.carrier === 'json') return { ...rest, json: next }
  if (doc.carrier === 'form') return { ...rest, form: next }
  const { base, params } = querySplit(String(arm.path ?? '/'))
  const query: Record<string, unknown> = {}
  for (const [k, v] of params) {
    if (doc.queryKeys.includes(k)) continue
    const cur = query[k]
    query[k] = cur === undefined ? v : Array.isArray(cur) ? [...cur, v] : [cur, v]
  }
  const carried =
    doc.carrier === 'query_input' ? { input: next } : (next as Record<string, unknown>)
  return { ...rest, path: base, query: { ...query, ...carried } }
}

/** Lift only when every placeholder sits in a value: rendering never rewrites a field name. */
function valueOnlyTemplate(text: string): Record<string, string | string[]> | null {
  const fields = formRecordOf(text)
  return Object.keys(fields).some(k => k.includes(TEMPLATE_MARK)) ? null : fields
}

/** Placeholder-bearing urlencoded text body -> `form` record (JSON / multipart / non-form text stay as they are). */
function liftFormBody(rec: Record<string, unknown>): Record<string, unknown> {
  const key =
    typeof rec.body === 'string' ? 'body' : typeof rec.textBody === 'string' ? 'textBody' : null
  if (key === null) return rec
  const text = rec[key] as string
  const ct = contentTypeOf(rec.headers)
  if (!text.includes(TEMPLATE_MARK) || !text.includes('=') || parseJsonText(text) !== undefined)
    return rec
  if (ct ? !URLENCODED_RE.test(ct) : /[\s"{}<>]/.test(text.replaceAll(/\{\{[^{}]*\}\}/g, '')))
    return rec
  const form = valueOnlyTemplate(text)
  if (!form) return rec
  const { [key]: _drop, ...rest } = rec
  return { ...rest, form }
}

/** Placeholder-bearing URL query string -> structured `query` object (an explicit `query` object wins per key). */
function liftPathQuery(rec: Record<string, unknown>): Record<string, unknown> {
  const pk = PATH_KEYS.find(k => typeof rec[k] === 'string')
  const raw = pk === undefined ? '' : (rec[pk] as string)
  const q = raw.indexOf('?')
  if (q < 0 || !raw.slice(q).includes(TEMPLATE_MARK) || raw.includes('#', q)) return rec
  const explicit = asRecord(rec.query)
  if (rec.query !== undefined && !explicit) return rec
  const lifted = valueOnlyTemplate(raw.slice(q + 1))
  if (!lifted) return rec
  return { ...rec, [pk!]: raw.slice(0, q), query: { ...lifted, ...(explicit ?? {}) } }
}

/** `control` / `variant` / `baseline` arms with template placeholders carried as structured fields. */
export function liftTemplateCarriers(args: Record<string, unknown>): Record<string, unknown> {
  let out = args
  for (const armKey of ['control', 'variant', 'baseline']) {
    const raw = args[armKey]
    const rec = typeof raw === 'string' ? { path: raw } : asRecord(raw)
    if (!rec) continue
    const lifted = liftPathQuery(liftFormBody(rec))
    if (lifted !== rec) out = { ...out, [armKey]: lifted }
  }
  return out
}
