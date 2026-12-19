/**
 * Host-custody CSRF placeholder rehydration (the egress inverse of `broker-csrf-attestation.ts`).
 *
 * The broker scrubs every anti-forgery token it takes into jar custody to its digest-attested registry placeholder
 * (`[redacted:csrf:<session>:<name>#sha256-<hex>]`) BEFORE the script sees the response, so a script that copies the
 * rendered page token into its own write (a JSON key, a url-encoded field, a `FormData` / structured multipart text
 * part, a request header) can only echo that placeholder. On a CSRF-bound, same-origin hop the binder swaps such an
 * echoed placeholder back to the live value ONLY when its digest names a token THIS hop's own jar holds for the hop's
 * origin: the placeholder is a custody handle, never a credential, and one principal's jar never fills another
 * principal's placeholder with that principal's value. A FOREIGN placeholder (a digest this jar does not hold: another
 * persona's page, a rotated render) in the form carrier field of a body the binder binds is that field left absent: it
 * carries this jar's own carrier token, exactly what this principal's browser would submit. Anything else (a foreign
 * placeholder in any other field / JSON key / header, a literal tamper value, a file or raw multipart part, a
 * non-string body) stays verbatim — fail closed to the pre-existing wire; a `csrf: 'omit'` hop never reaches here. The
 * live value is a registered run secret, so the recorded exchange redacts back to a placeholder.
 */
import type { SessionJar } from './broker-jar.ts'
import type { CsrfCarrierHop, FormHiddenInput } from './broker-jar-csrf.ts'
import type { BrokerMultipartPart } from './broker-types.ts'
import { encodeMultipartParts } from './broker-helpers.ts'
import { headerCI, type HeaderBag } from '../../core/http/header-read.ts'
import {
  attestedCsrfDigestOf,
  csrfTokenDigest,
  type CsrfCarrierPresentation,
} from './broker-csrf-attestation.ts'

/** Digest -> live value of every token `jar` (each worker sub-map included) holds in custody for `url`'s origin. */
function jarCsrfCustodyByDigest(jar: SessionJar, url: URL): ReadonlyMap<string, string> {
  const { origin } = url
  const out = new Map<string, string>()
  for (const map of [jar.csrfTokens, ...(jar.csrfWorkers?.values() ?? [])])
    for (const [key, token] of map)
      if (key.startsWith(`${origin}\0`)) out.set(csrfTokenDigest(token.value), token.value)
  return out
}

/** The live value an exactly-placeholder `text` stands for in `custody`, else `null`. */
const liveValueOf = (custody: ReadonlyMap<string, string>, text: string): string | null => {
  const digest = attestedCsrfDigestOf(text)
  return digest === null ? null : (custody.get(digest) ?? null)
}

/**
 * Live value of form field `name` = `value`: its own custody token, else (an exact placeholder this jar does not hold,
 * in the binder's own carrier field) the carrier's token; `null` keeps the field verbatim.
 */
function formFieldLiveValue(
  custody: ReadonlyMap<string, string>,
  ownField: FormHiddenInput | null,
  name: string,
  value: string,
): string | null {
  const live = liveValueOf(custody, value)
  if (live !== null) return live
  const foreign =
    ownField !== null && name === ownField.name && attestedCsrfDigestOf(value) !== null
  return foreign ? ownField.value : null
}

/**
 * Re-encode `parts` (deterministic boundary) as the hop's multipart body and swap its content type into the wire bag.
 * Shared by placeholder rehydration and the binder's field / companion parts.
 */
export function reencodeMultipartBody(
  { outboundHeaders }: Pick<CsrfCarrierHop, 'outboundHeaders'>,
  parts: readonly BrokerMultipartPart[],
): string | Buffer {
  const encoded = encodeMultipartParts(parts)
  for (const key of Object.keys(outboundHeaders))
    if (key.toLowerCase() === 'content-type') delete outboundHeaders[key]
  outboundHeaders['content-type'] = encoded.contentType
  return encoded.body
}

const JSON_PLACEHOLDER_OPEN = '"[redacted:csrf:'

/** Every JSON string literal that is exactly a custody placeholder, re-serialized as its live value (bytes elsewhere kept). */
function rehydrateJson(
  body: string,
  custody: ReadonlyMap<string, string>,
  presented: CsrfCarrierPresentation[],
): string {
  let out = ''
  let cursor = 0
  for (;;) {
    const open = body.indexOf(JSON_PLACEHOLDER_OPEN, cursor)
    if (open < 0) break
    const close = body.indexOf('"', open + 1)
    if (close < 0) break
    const live = liveValueOf(custody, body.slice(open + 1, close))
    if (live !== null) {
      out += body.slice(cursor, open) + JSON.stringify(live)
      presented.push({ name: 'json', value: live })
    } else out += body.slice(cursor, close + 1)
    cursor = close + 1
  }
  return cursor === 0 ? body : out + body.slice(cursor)
}

/** The hop's body and caller headers after rehydration, plus every live value it put on the wire. */
export interface CsrfPlaceholderRehydration {
  readonly body: string | Buffer | undefined
  /** Structured multipart parts with rehydrated text parts (`body` is their re-encoding when any changed). */
  readonly multipartParts: readonly BrokerMultipartPart[] | undefined
  readonly callerHeaders: HeaderBag
  /** Lower-cased header names whose exact-placeholder value was swapped for the live token. */
  readonly headerNames: readonly string[]
  readonly presented: readonly CsrfCarrierPresentation[]
}

/** `bag` with every exact custody placeholder value swapped for its live token (same reference when unchanged). */
function rehydrateHeaders<T extends Readonly<Record<string, string>>>(
  bag: T,
  custody: ReadonlyMap<string, string>,
  names: Set<string>,
  presented: CsrfCarrierPresentation[],
): T {
  let out: Record<string, string> | null = null
  for (const [name, value] of Object.entries(bag)) {
    const live = liveValueOf(custody, value)
    if (live === null) continue
    out ??= { ...bag }
    out[name] = live
    names.add(name.toLowerCase())
    presented.push({ name, value: live })
  }
  return (out ?? bag) as T
}

/**
 * Rehydrate every exact custody placeholder the script echoed on one CSRF-bound, same-origin hop: JSON string
 * literals, url-encoded field values, structured multipart text parts and request header values. `ownField` is the
 * binder's form carrier when it binds this hop's body (`null` otherwise): a foreign placeholder in exactly that field
 * carries its token. `outboundHeaders` is rewritten in place (the binder's wire bag, incl. a re-encoded multipart
 * `content-type`); body, parts and caller headers are returned (the same references when nothing changed). A raw
 * multipart envelope and file parts are never rewritten (left verbatim).
 */
export function rehydrateCsrfPlaceholders(
  hop: Pick<
    CsrfCarrierHop,
    'url' | 'body' | 'callerHeaders' | 'outboundHeaders' | 'multipartParts'
  > & {
    readonly jar: SessionJar
  },
  ownField: FormHiddenInput | null,
): CsrfPlaceholderRehydration {
  const { jar, url, body, callerHeaders, outboundHeaders, multipartParts } = hop
  const custody = jarCsrfCustodyByDigest(jar, url)
  const presented: CsrfCarrierPresentation[] = []
  const names = new Set<string>()
  const unchanged = { body, multipartParts, callerHeaders, headerNames: [], presented }
  if (custody.size === 0 && ownField === null) return unchanged
  Object.assign(outboundHeaders, rehydrateHeaders(outboundHeaders, custody, names, presented))
  const nextCaller = callerHeaders
    ? rehydrateHeaders(callerHeaders, custody, names, presented)
    : callerHeaders
  const ct = (
    headerCI(outboundHeaders, 'content-type') || headerCI(callerHeaders, 'content-type')
  ).toLowerCase()
  const fieldLive = (name: string, value: string): string | null => {
    const live = formFieldLiveValue(custody, ownField, name, value)
    if (live !== null) presented.push({ name, value: live })
    return live
  }
  let nextBody = body
  let nextParts = multipartParts
  if (multipartParts?.length && ct.includes('multipart/form-data')) {
    let changed = false
    const parts = multipartParts.map((part): BrokerMultipartPart => {
      if (part.filename !== undefined || part.content === undefined) return part
      const live = fieldLive(part.name, part.content)
      if (live === null) return part
      changed = true
      return { ...part, content: live }
    })
    if (changed) {
      nextParts = parts
      nextBody = reencodeMultipartBody(hop, parts)
    }
  } else if (typeof body === 'string' && ct.includes('application/json'))
    nextBody = rehydrateJson(body, custody, presented)
  else if (typeof body === 'string' && ct.includes('application/x-www-form-urlencoded')) {
    let changed = false
    const pairs = [...new URLSearchParams(body)].map(([name, value]): [string, string] => {
      const live = fieldLive(name, value)
      if (live === null) return [name, value]
      changed = true
      return [name, live]
    })
    if (changed) nextBody = new URLSearchParams(pairs).toString()
  }
  return {
    ...{ body: nextBody, multipartParts: nextParts, callerHeaders: nextCaller },
    ...{ headerNames: [...names], presented },
  }
}
