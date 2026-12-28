/**
 * Proof Kernel — owner binding of a cross-tenant read on an object-ID-free (self-scoped) request (R3-05).
 *
 * A request that addresses no object (no identifier in path, query or body, and no victim-only value named) is scoped
 * by the caller's own session: two principals in different tenants each read THEIR OWN view of the route. A value both
 * views carry (a member of both organizations, a seeded default row, a shared identity) is therefore never evidence that
 * the probe read the victim's record. On such a read the victim binds ONLY through:
 *   - a host-minted canary registered to the victim tenant (`isVictimCanary`, supplied by the caller), or
 *   - victim write provenance: values the victim principal itself wrote through a successful mutating exchange recorded
 *     before the probe, fresh at write time (absent from every earlier exchange), never carried by a non-victim exchange
 *     other than the probe, and co-located in ONE probe record (at least two distinct values), so a single coincident
 *     label/enum the probe's own rows also hold can never bind.
 */

import { decodeRecordedBody } from '../core/http/body-observation.ts'
import {
  parseDecodedFormUrlEncodedPlane,
  parseDecodedQueryPlane,
} from '../core/http/decoded-param-plane.ts'
import { headerCI, type HeaderBag } from '../core/http/header-read.ts'
import { decodeHtmlCharRefs } from '../core/http/html-char-refs.ts'
import { htmlWireValues } from '../core/http/html-wire-codec.ts'
import { carriesBrokerCutMark, isNdjsonMediaType } from '../core/http/stream-horizon.ts'
import { stepRequestBody } from '../core/receipts/recorded-request-body.ts'
import {
  assessEnvelopeCompleteness,
  declaredBodyBytes,
  decodeRawWireJson,
  frameResponseWireBody,
} from '../kernel/evidence-view/wire-completeness.ts'
import { hasSubstantiveJson } from '../kernel/fact-graph/predicates.ts'
import { namesToken } from '../kernel/support/response-leaves.ts'
import { htmlVetoText } from '../kernel/wire-html-leaves.ts'
import {
  decodeComponentOrNull,
  extractWireLeafSet,
  MAX_WIRE_BODY_CHARS,
} from '../kernel/wire-leaves.ts'
import { decodeMultipartEnvelope } from '../protocol/multipart-envelope.ts'
import type { ActorIdentity, ImpactStep } from '../kernel/ir/oracle-invariants-types.ts'
import {
  leafVisitor,
  walkJsonBounded,
  walkJsonLeavesBounded,
} from '../kernel/support/bounded-json-walk.ts'
import {
  isStepReadOp,
  isSuccessStatus,
  sameOperationSteps,
} from '../kernel/support/non-public-wire-stage.ts'
import { flattenJson } from '../kernel/support/origin-and-body-primitives.ts'

/** Scalar wire leaves that never bind an owner: the empty string, `0`, and the JSON / JS literal names. */
// @syntactic-regex: wire-grammar RFC 8259 §3 literal names (`null` / `true` / `false`) plus `''`, `0`, `undefined`
export const TRIVIAL_VALUES: ReadonlySet<string> = new Set([
  '',
  '0',
  'null',
  'true',
  'false',
  'undefined',
])

export function deRedactIdentityValue(value: string): string {
  return value.replace(/\[persona:([a-z0-9_.-]+):secret\]/gi, '$1').toLowerCase()
}

/** Not trivial and not a bare denial token (whitespace-insensitive). */
export const isContentValue = (v: string): boolean =>
  !TRIVIAL_VALUES.has(v) && hasSubstantiveJson(v.replace(/\s+/g, ''))
export const normVal = (v: string | null | undefined): string =>
  deRedactIdentityValue((v ?? '').trim())

/**
 * De-redacted scalar leaves of a JSON payload (`[[indexFreePath, value]]`), every copy of a repeated path kept. A leaf in
 * `seen` is on the wire whatever the `kind`; only a `complete` reading proves a value absent. A veto therefore reads
 * `exhausted` (a walk past the registered budget) as "the unseen remainder may carry the counter-evidence".
 */
export interface LeafReading {
  readonly kind: 'complete' | 'exhausted'
  readonly seen: readonly (readonly [path: string, value: string])[]
}
export const NO_LEAVES: LeafReading = { kind: 'complete', seen: [] }
export function leaves(json: unknown): LeafReading {
  if (!json || typeof json !== 'object') return NO_LEAVES
  const seen: [string, string][] = []
  const walk = walkJsonLeavesBounded(json, leaf => {
    seen.push([leaf.path.replace(/\[\d+\]/g, '[]'), normVal(String(leaf.value))])
    return false
  })
  return { kind: walk.kind === 'exhausted' ? 'exhausted' : 'complete', seen }
}

/** Raw target / form text at every delimiter: the undecoded spellings, always beside a decoded reading. */
const rawTokens = (text: string): string[] => text.split(/[/?&=#;]/)

/**
 * What an exchange carried on the wire, normalized: `exact` holds whole decoded values, `textHaystacks` the texts with no
 * value boundaries (plain text, rendered markup), where a value counts when it stands as a delimited token.
 */
interface CarriedValues {
  readonly exact: Set<string>
  readonly textHaystacks: Set<string>
}
const noValues = (): CarriedValues => ({ exact: new Set(), textHaystacks: new Set() })
const carries = (c: CarriedValues, v: string): boolean =>
  c.exact.has(v) || [...c.textHaystacks].some(h => h.includes(v) && namesToken(h, v))

// Every reader below adds what it decoded to `out` and returns false when the text may carry a value it could not read.

/**
 * A text, what markup in it renders as, and its text runs one space apart: `htmlVetoText` joins the runs of adjacent
 * cells or paragraphs into one word (`7731</p><p>Kestrel`), where no value stands as a token.
 */
const addRendered = (out: CarriedValues, text: string): void => {
  const runs = text.includes('<')
    ? htmlWireValues(text).values.flatMap(v => (v.kind === 'text' ? [v.raw] : []))
    : []
  // @syntactic-regex: wire-grammar WHATWG inter-element white space, rendered as one space
  const spaced = decodeHtmlCharRefs(runs.join(' '), 'text').replace(/\s+/g, ' ')
  for (const t of [text, htmlVetoText(text), spaced]) out.textHaystacks.add(normVal(t))
}

/**
 * A text as sent, and with each delimited run percent-decoded (`+` kept, and as a space): the parts of a URL inside it
 * are encoded once more.
 */
const addText = (out: CarriedValues, text: string): true => {
  addRendered(out, text)
  if (text.includes('%') || text.includes('+'))
    for (const reading of new Set([text, text.replaceAll('+', ' ')]))
      addRendered(
        out,
        rawTokens(reading)
          .map(t => decodeComponentOrNull(t) ?? t)
          .join('\n'),
      )
  return true
}

const decodeJsonText = (text: string) =>
  decodeRawWireJson({
    kind: 'raw_wire',
    text,
    wireBytes: Buffer.byteLength(text, 'utf8'),
    declaredBytes: null,
    captureTruncated: false,
  })

/** Every key and leaf of a JSON document; a string leaf is a field, so a list, a URL or a document inside it counts. */
function addJson(out: CarriedValues, json: unknown): boolean {
  let whole = true
  const walk = walkJsonBounded(
    json,
    leafVisitor(
      value => {
        if (typeof value !== 'string') out.exact.add(normVal(String(value)))
        else if (!addField(out, value)) whole = false
      },
      {
        onEntry: key => {
          out.exact.add(normVal(key))
          return 'descend'
        },
      },
    ),
  )
  return whole && walk.kind === 'complete'
}

/**
 * One decoded field value: whole, as a text (a value may stand inside a list or a URL), and as the JSON document it may
 * hold (tRPC / GraphQL over GET, a JSON form field).
 */
function addField(out: CarriedValues, value: string): boolean {
  out.exact.add(normVal(value))
  addText(out, value)
  const lead = value.trimStart()[0]
  if (lead !== '{' && lead !== '[' && lead !== '"') return true
  const decoded = decodeJsonText(value)
  if (decoded.ok) return addJson(out, decoded.value)
  // Text that only looks like JSON (`[draft] plan`) is prose; a repeated key or a ceiling hides a value.
  return decoded.reason === 'json_malformed'
}

/** `k=v` pairs of a query or form: servers disagree on `+` and on `;` as a separator, so every reading counts. */
function addParams(out: CarriedValues, raw: string): boolean {
  for (const token of rawTokens(raw)) out.exact.add(normVal(token))
  for (const text of raw.includes(';') ? [raw, raw.replaceAll(';', '&')] : [raw])
    for (const plane of [parseDecodedFormUrlEncodedPlane(text), parseDecodedQueryPlane(text)]) {
      if (plane.kind === 'malformed_percent_encoding') return false
      for (const [key, value] of plane.entries) {
        out.exact.add(normVal(key))
        if (!addField(out, value)) return false
      }
    }
  return true
}

function addTarget(out: CarriedValues, target: string): boolean {
  const hashAt = target.indexOf('#'),
    base = hashAt < 0 ? target : target.slice(0, hashAt),
    queryAt = base.indexOf('?'),
    path = queryAt < 0 ? base : base.slice(0, queryAt),
    query = queryAt < 0 ? '' : base.slice(queryAt + 1)
  if (query.includes('?')) return false // two readings of where the query starts
  for (const token of rawTokens(target)) out.exact.add(normVal(token))
  const fragment = hashAt < 0 ? '' : target.slice(hashAt + 1)
  // Whole segments, then their matrix parameters (`/a;title=x`).
  for (const raw of [...path.split('/'), ...rawTokens(path), fragment]) {
    const decoded = decodeComponentOrNull(raw)
    if (decoded === null) return false
    out.exact.add(normVal(raw)).add(normVal(decoded))
    addText(out, decoded)
  }
  return addParams(out, query)
}

function addMultipart(out: CarriedValues, text: string, contentType: string): boolean {
  const envelope = decodeMultipartEnvelope(contentType, text)
  if (envelope === null) return false
  // The whole text holds the part headers; markup in a part may swallow the epilogue, so both ends also stand alone.
  for (const t of [text, envelope.preamble, envelope.epilogue]) addText(out, t)
  return envelope.parts.every(part => {
    for (const v of [part.name ?? '', ...part.headerValues]) out.exact.add(normVal(v))
    // RFC 7578 4.4: a part that declares no type is a plain text field.
    if (!addField(out, part.rawBody)) return false
    const type = part.partContentType
    return type === undefined || addBody(out, part.rawBody, type, 'part')
  })
}

function addHtml(out: CarriedValues, text: string): boolean {
  const { values, truncated } = htmlWireValues(text)
  // An HTML reader leaves a DTD-declared entity unexpanded; an XML one would not.
  if (truncated || text.includes('<!ENTITY')) return false
  addText(out, text)
  return values.every(
    v =>
      v.kind === 'markup' || // comments and dropped attributes: the text above holds their source
      (addField(out, decodeHtmlCharRefs(v.raw, 'attribute')) &&
        addField(out, decodeHtmlCharRefs(v.raw, 'text'))),
  )
}

/**
 * XML, NDJSON, Flight and SSE through the shared wire-leaf codec. `sniffed` (no declared type): text no strict grammar
 * claims is plain text; under a declared type it is unread.
 */
function addWireLeaves(out: CarriedValues, body: string, contentType: string): boolean {
  const set = extractWireLeafSet({ body, contentType }),
    sniffed = contentType === ''
  if (set.truncated) return false
  for (const leaf of set.leaves) {
    out.exact.add(normVal(leaf.key))
    if (!addField(out, leaf.value)) return false
  }
  switch (set.bodyFormat) {
    case 'xml':
      return addText(out, body)
    case 'ndjson':
    case 'flight':
    case 'sse':
      return !sniffed || addText(out, body)
    default:
      return sniffed && addText(out, body)
  }
}

const mediaTypeOf = (contentType: string): string =>
  (contentType.split(';', 1)[0] ?? '').trim().toLowerCase()
const isJsonType = (type: string): boolean =>
  type === 'application/json' || type === 'text/json' || type.endsWith('+json')
/** The media types {@link addWireLeaves} reads (RFC 7303 XML, NDJSON, WHATWG event streams, RSC Flight). */
const isLeafCodecType = (type: string): boolean =>
  type === 'application/xml' ||
  type === 'text/xml' ||
  type.endsWith('+xml') ||
  type === 'text/event-stream' ||
  type === 'text/x-component' ||
  isNdjsonMediaType(type)
const startsJson = (trimmed: string): boolean => trimmed[0] === '{' || trimmed[0] === '['

/** One message body under its declared type (`''`: read by its shape). Binary and unknown types are unread. */
function addBody(
  out: CarriedValues,
  text: string,
  contentType: string,
  level: 'message' | 'part',
): boolean {
  const t = text.trim(),
    type = mediaTypeOf(contentType)
  if (t === '') return true
  if (text.length > MAX_WIRE_BODY_CHARS) return false
  if (type === 'text/html' || type === 'application/xhtml+xml') return addHtml(out, text)
  if (isLeafCodecType(type)) return addWireLeaves(out, text, contentType)
  const isForm = type === 'application/x-www-form-urlencoded'
  if (isJsonType(type) || startsJson(t)) {
    const decoded = decodeJsonText(text)
    if (decoded.ok) return addJson(out, decoded.value)
    // A declared form may open with a bracketed key (`[0][title]=x`) or a redaction mark, which is no JSON array.
    if (!isForm || t[0] !== '[' || decoded.reason !== 'json_malformed') return false
  }
  if (isForm) return addText(out, text) && addParams(out, text)
  if (type.startsWith('multipart/') || (type === '' && t.startsWith('--')))
    return level === 'message' && addMultipart(out, text, contentType)
  if (type !== '') return type.startsWith('text/') && addText(out, text)
  if (t.startsWith('<')) return addHtml(out, text)
  if (t.includes('=') && !t.includes('\n')) return addText(out, text) && addParams(out, text)
  return addWireLeaves(out, text, '')
}

/**
 * C60: the request body as the wire carried it (`stepRequestBody`: raw text always wins over a pre-parsed record), or
 * `null` when it is not whole and readable: a lossy record, a digest stand-in, a cut mark, a content coding, or a
 * declared length the recorded bytes do not match.
 */
function wholeRequestBody(step: ImpactStep): string | null {
  const text = stepRequestBody({ step }),
    headers: HeaderBag = step.requestHeaders
  if (text === null || text.length > MAX_WIRE_BODY_CHARS || carriesBrokerCutMark(headers))
    return null
  const codings = headerCI(headers, 'content-encoding').toLowerCase().split(',')
  if (codings.some(c => c.trim() !== '' && c.trim() !== 'identity')) return null
  const declared = declaredBodyBytes(Object.entries(headers ?? {}))
  if (declared !== null && declared !== Buffer.byteLength(text, 'utf8')) {
    // A decoded JSON record is re-rendered, so its length is not the sent one; a cut document would not have parsed.
    const type = mediaTypeOf(headerCI(headers, 'content-type'))
    const rendered = startsJson(text) && !isLeafCodecType(type) && decodeJsonText(text).ok
    if (declared <= 0 || !rendered) return null
  }
  return decodeRecordedBody(text).kind === 'text' ? text : null
}

/** The JSON document a request sent, the only body that earns write credit; `undefined` for any other body. */
function requestJsonValue(step: ImpactStep): unknown {
  const text = wholeRequestBody(step)
  const decoded = text === null ? null : decodeJsonText(text)
  return decoded?.ok ? decoded.value : undefined
}

function addResponse(out: CarriedValues, step: ImpactStep): boolean {
  if (carriesBrokerCutMark(step.responseHeaders)) return false
  if (step.body !== undefined) {
    if (step.status !== null) {
      const framed = frameResponseWireBody(
        step.body,
        undefined,
        {
          method: step.method.toUpperCase(),
          status: step.status,
          target: step.pathAndQuery ?? step.route ?? '/',
          requestHeaders: Object.entries(step.requestHeaders ?? {}),
          responseHeaders: Object.entries(step.responseHeaders ?? {}),
        },
        false,
      )
      if (assessEnvelopeCompleteness(framed).kind !== 'complete') return false
    }
    if (decodeRecordedBody(step.body).kind !== 'text') return false
  }
  if (step.json !== undefined && step.json !== null) return addJson(out, step.json)
  return addBody(out, step.body ?? '', headerCI(step.responseHeaders, 'content-type'), 'message')
}

/**
 * Every value an exchange carried on the wire (decoded request target and body, response body); `null` when any of them
 * has no single whole reading (`isUnread`: a cut or repeated-key response) or runs past the walk budget, so it may have
 * carried anything (fail closed).
 */
function carried(step: ImpactStep, isUnread: (step: ImpactStep) => boolean): CarriedValues | null {
  const request = wholeRequestBody(step),
    out = noValues()
  if (request === null || isUnread(step)) return null
  const whole =
    addTarget(out, step.pathAndQuery ?? step.route ?? '') &&
    addBody(out, request, headerCI(step.requestHeaders, 'content-type'), 'message') &&
    addResponse(out, step)
  return whole ? out : null
}

/** A served control read of the probe's own operation and target: what the publicness veto compares the probe with. */
const isOwnerReference = (step: ImpactStep, probe: ImpactStep): boolean =>
  step.arm === 'control' &&
  isSuccessStatus(step.status) &&
  isStepReadOp(step) &&
  (step.pathAndQuery === undefined ||
    probe.pathAndQuery === undefined ||
    step.pathAndQuery === probe.pathAndQuery) &&
  sameOperationSteps(step, probe)

/**
 * Fresh victim-written values: content values a victim principal wrote (JSON request body) through a successful mutating
 * exchange recorded before the probe that no earlier exchange carried, minus anything a non-victim exchange (other than
 * the probe) carried anywhere in the transcript. C60: bodies are wire text (`wholeRequestBody`). A victim exchange with
 * no single reading stops the collection: it and every later write bind nothing, earlier writes keep their values. A
 * non-victim one, or an owner reference of the probe (`isOwnerReference`: the publicness veto cannot read it, so the record
 * may be served to everyone), empties the set wherever it was recorded (only a victim-tenant canary can still bind).
 */
export function victimWrittenValues(args: {
  probe: ImpactStep
  steps: readonly ImpactStep[]
  isVictim: (actor: ActorIdentity) => boolean
  isWrite: (step: ImpactStep) => boolean
  isUnread: (step: ImpactStep) => boolean
}): Set<string> {
  const { probe, steps, isVictim, isWrite, isUnread } = args
  const probeAt = steps.indexOf(probe),
    prior = noValues(),
    out = new Set<string>()
  for (const [i, st] of steps.entries()) {
    if (probeAt >= 0 && i >= probeAt) break
    const seen = carried(st, isUnread)
    // C60: an unreadable body proves no value written from here on fresh; values already collected had a full `prior`.
    if (!seen) break
    if (st !== probe && isVictim(st.actor) && isWrite(st))
      for (const [, v] of leaves(requestJsonValue(st)).seen)
        if (isContentValue(v) && !carries(prior, v)) out.add(v)
    for (const v of seen.exact) prior.exact.add(v)
    for (const h of seen.textHaystacks) prior.textHaystacks.add(h)
  }
  for (const st of steps) {
    if (st === probe) continue
    const victim = isVictim(st.actor)
    if (victim && !isOwnerReference(st, probe)) continue
    const seen = carried(st, isUnread)
    if (!seen) return new Set() // C60: an unreadable non-victim body or owner reference may carry any value
    if (victim) continue
    for (const v of out) if (carries(seen, v)) out.delete(v)
  }
  return out
}

/** Record key of a flattened JSON path: everything up to its innermost array index (`''` = the whole document). */
const recordOf = (path: string): string => /^(.*\[\d+\])/.exec(path)?.[1] ?? ''

/**
 * Object-ID-free read binding: the probe's served payload carries a victim-tenant canary, or one record carrying at
 * least two distinct fresh victim-written values. `excluded` drops request echoes and protocol-structure leaves.
 */
export function objectFreeReadBindsVictim(args: {
  probe: ImpactStep
  written: ReadonlySet<string>
  isVictimCanary: (value: string) => boolean
  excluded: (path: string, value: string) => boolean
}): boolean {
  const { probe, written, isVictimCanary, excluded } = args
  if (!probe.json || typeof probe.json !== 'object') return isVictimCanary(normVal(probe.body))
  const perRecord = new Map<string, Set<string>>()
  for (const [path, raw] of flattenJson(probe.json)) {
    const v = normVal(raw)
    if (!isContentValue(v) || excluded(path, v)) continue
    if (isVictimCanary(v)) return true
    if (!written.has(v)) continue
    const rec = recordOf(path),
      seen = perRecord.get(rec) ?? new Set<string>()
    perRecord.set(rec, seen.add(v))
    if (seen.size > 1) return true
  }
  return false
}
