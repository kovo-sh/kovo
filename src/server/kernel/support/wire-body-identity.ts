/**
 * Wire-first request body identity (QA `lossy-duplicate-key`, structural close of the `x.json ?? x.text` class): two
 * sealed request bodies are the same request body only when their raw wire text binds one value. The parsed JSON view
 * is a last-wins fold, so it is never the identity on its own:
 *   - a raw text that repeats a key inside one object (`{"role":"member","role":"admin"}`) names no single value (a
 *     first-wins server reads `member`, the codec reads `admin`): `unbound`;
 *   - a number lexeme the decode does not round-trip (`1e400` -> `null`, `-0` -> `0`, `1.0`, an integer past 2^53)
 *     folds distinct wire values into one canonical form: `unbound`;
 *   - a body the codec does not decode as JSON keys on its exact wire text, in a tag no JSON canonical form can take
 *     (a leading `\u0000`, which canonical JSON always escapes), so `null` / `abc` never equal `"null"` / `"abc"`;
 *   - a body kept only pre-parsed, cut, unobservable, or past the bounded walk ceiling is `unbound`.
 * An `unbound` identity never equals any identity, itself included ({@link sameWireBody}). The text rules live in
 * `wire-text-identity.ts` (shared with the pre-seal `canonicalBodyText`).
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { parseDecodedFormUrlEncodedPlane } from '../../core/http/decoded-param-plane.ts'
import { decodeMultipartEnvelope } from '../../protocol/multipart-envelope.ts'
import type { SealedRequestBody } from '../evidence-view/custody-view.ts'
import { asJson } from './json-leaves.ts'
import { NO_BODY_KEY, type WireBodyIdentity, wireTextIdentity } from './wire-text-identity.ts'
import { walkJsonLeaves } from '../wire-leaves.ts'

/** The wire-first identity of one sealed request body (never the parsed view alone). */
export function wireBodyIdentity(body: SealedRequestBody): WireBodyIdentity {
  switch (body.kind) {
    case 'none':
      return { kind: 'bound', key: NO_BODY_KEY }
    case 'lossy':
      return { kind: 'unbound', reason: 'pre_parsed_lossy' }
    case 'unobserved':
      return { kind: 'unbound', reason: 'unobserved' }
    case 'wire':
      // The sealed view decodes `json` from this very `text` (undefined: not JSON, or past the decode ceiling).
      return wireTextIdentity(body.text, body.json)
    default:
      return assertNeverBody(body)
  }
}

/** One wire body value on both sides; an `unbound` side never matches (fail closed). */
export function sameWireBody(a: WireBodyIdentity, b: WireBodyIdentity): boolean {
  return a.kind === 'bound' && b.kind === 'bound' && a.key === b.key
}

function assertNeverBody(body: never): never {
  throw new Error(`wire-body-identity: unhandled sealed body ${JSON.stringify(body)}`)
}

/** One decoded body leaf: its slot path and its exact text. */
interface BodyLeaf {
  readonly path: string
  readonly value: string
}

/** A parsed JSON body with every scalar folded to its type: keys, nesting, array arity, `null` slots and scalar types. */
const jsonShape = (node: unknown): unknown =>
  Array.isArray(node)
    ? node.map(jsonShape)
    : node !== null && typeof node === 'object'
      ? Object.fromEntries(Object.entries(node).map(([k, v]) => [k, jsonShape(v)]))
      : node === null
        ? null
        : typeof node

/**
 * The body plane as leaves: a JSON body (any transport: a GraphQL document and its variables, a JSON-RPC method and
 * params) is every scalar leaf plus its `body#shape` (the null / empty-container structure and scalar types no
 * `String(value)` leaf carries), bound to its wire text (`wireTextIdentity`: a repeated key is `contradicted`, a number
 * lexeme the decode folds — `1.0`, an integer past 2^53 — is `truncated`); an `application/x-www-form-urlencoded` body
 * is its own lossless pairs (`form:` leaves; a repeated key or malformed escape is `contradicted`, as the query's); a
 * `multipart/*` body is `multipartLeaves`; any other body (opaque text / XML) is one whole-text `body:` leaf. `truncated`
 * past the walk bound.
 */
export function requestBodyLeaves(
  contentType: string | undefined,
  body: string | undefined,
): readonly BodyLeaf[] | 'contradicted' | 'truncated' {
  if (body === undefined || body === '') return []
  const json = asJson(body)
  if (json !== undefined) {
    const id = wireTextIdentity(body, json)
    if (id.kind === 'unbound')
      return id.reason === 'duplicate_json_key' ? 'contradicted' : 'truncated'
    const w = walkJsonLeaves(json, { onOverflow: 'fail', prefix: 'body:' })
    if (!w.ok) return 'truncated'
    return [
      ...w.leaves.map(l => ({ path: l.path, value: l.value })),
      { path: 'body#shape', value: JSON.stringify(jsonShape(json)) },
    ]
  }
  const mediaType = (contentType ?? '').split(';', 1)[0]!.trim().toLowerCase()
  if (mediaType === 'application/x-www-form-urlencoded') {
    // As the query string's: a repeated key has two readings, a malformed escape none.
    const form = parseDecodedFormUrlEncodedPlane(body)
    if (form.kind !== 'unique') return 'contradicted'
    return form.entries.map(([k, value]) => ({ path: `form:${k}`, value }))
  }
  if (mediaType.startsWith('multipart/')) return multipartLeaves(contentType, body)
  return [{ path: 'body:', value: body }]
}

/**
 * A `multipart/*` body as one leaf per part content (`multipart:<i>`, the slot a part value carries), one per raw part
 * header block (`multipart:<i>#head`: name, filename, part content-type and separator bytes) and one `multipart#frame`
 * (boundary, EOL, preamble, epilogue). The leaves bind only when they re-encode the wire text byte for byte: an
 * envelope the shared RFC 2046 decoder rejects (ambiguous boundary, disposition or delimiter) is `contradicted`, and
 * one it decodes but cannot re-encode exactly (transport padding, mixed EOLs) is `truncated` — never a byte unbound.
 */
function multipartLeaves(
  contentType: string | undefined,
  body: string,
): readonly BodyLeaf[] | 'contradicted' | 'truncated' {
  const env = decodeMultipartEnvelope(contentType, body)
  if (env === null) return 'contradicted'
  const marker = `--${env.boundary}`
  const encoded =
    env.preamble +
    marker +
    env.parts
      .map(p => `${env.eol}${p.rawHeaders}${p.headerSeparator}${p.rawBody}${env.eol}${marker}`)
      .join('') +
    `--${env.epilogue}`
  if (encoded !== body) return 'truncated'
  return [
    {
      path: 'multipart#frame',
      value: JSON.stringify([env.boundary, env.eol, env.preamble, env.epilogue]),
    },
    ...env.parts.flatMap((p, k) => [
      { path: `multipart:${k}#head`, value: `${p.rawHeaders}${p.headerSeparator}` },
      { path: `multipart:${k}`, value: p.rawBody },
    ]),
  ]
}
