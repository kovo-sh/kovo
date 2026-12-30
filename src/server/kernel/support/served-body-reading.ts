/**
 * What one step's response body served, and whether that reading proves a value absent.
 */

import { headerCI } from '../../core/http/header-read.ts'
import { decodeHtmlWireCharRefs, htmlWireValues } from '../../core/http/html-wire-codec.ts'
import {
  orderedJsonReading,
  parseWireJsonText,
  readSpelledLeaf,
  spelledJsonReading,
} from '../../core/json/wire-json.ts'
import { decodeRawWireJson, frameResponseWireBody } from '../evidence-view/wire-completeness.ts'
import { isSuccessStatus } from './non-public-wire-stage.ts'
import type { ImpactStep } from '../ir/oracle-invariants-types.ts'
import { htmlVetoText } from '../wire-html-leaves.ts'
import { namesToken } from './response-leaves.ts'
import {
  deRedactIdentityValue,
  type LeafReading,
  leaves,
  NO_LEAVES,
  normVal,
} from '../../proof-kernel/owner-binding.ts'

/** RFC 9110 15.3.7: a `206 Partial Content` slice never proves a value absent from the whole representation. */
const HTTP_PARTIAL_CONTENT = 206
const isPartialControl = (step: ImpactStep): boolean =>
  step.status !== null && Math.floor(step.status) === HTTP_PARTIAL_CONTENT

/**
 * RFC 9110 14.1.1 / 14.4: a `206` carrying a `bytes` range (or no / folded `Content-Range`) slices a representation by
 * raw bytes, so even a slice that happens to parse as JSON (such as line 1 of an NDJSON export) never proves absence.
 */
const isByteOrMissingRange = (step: ImpactStep): boolean => {
  const range = headerCI(step.responseHeaders, 'content-range').trim().toLowerCase()
  if (range === '' || range.includes(',')) return true
  return range.startsWith('bytes') && (range.length === 5 || ' \t=/'.includes(range[5]!))
}

/**
 * Decode raw wire JSON from `step.body` framed exactly as the host seals `step.json` (`frameResponseWireBody` over the
 * step's own method / status / target / header planes): a broker cut mark, a declared-length mismatch, interim or
 * bodiless framing all read as a cut envelope; an unread status is never a complete body.
 */
export function decodeStepBodyJson(step: ImpactStep) {
  if (typeof step.body !== 'string') return null
  const trimmed = step.body.trim()
  if (trimmed.length === 0) return null
  // An unread status frames under no RFC 9110 rule: the capture flag dominates, so it never reads as complete.
  const framed =
    step.status === null
      ? frameResponseWireBody(step.body, undefined, stepResponseFrame(step, 0), true)
      : frameResponseWireBody(step.body, undefined, stepResponseFrame(step, step.status), false)
  return { trimmed, decoded: decodeRawWireJson(framed) }
}

/** The step's final-hop frame, read with the host's own plane mapping (`HostFactLog.toImpactStep` drops empty planes). */
const stepResponseFrame = (step: ImpactStep, status: number) => ({
  method: step.method.toUpperCase(),
  status,
  target: step.pathAndQuery ?? step.route ?? '/',
  requestHeaders: Object.entries(step.requestHeaders ?? {}),
  responseHeaders: Object.entries(step.responseHeaders ?? {}),
})

/** QA-05ED S6a: a body repeating a key (two readings) or not completely framed has no single reading, whatever `json` says. */
export function stepBodyAmbiguous(step: ImpactStep): boolean {
  const raw = decodeStepBodyJson(step)
  return (
    raw !== null &&
    !raw.decoded.ok &&
    (raw.decoded.reason === 'json_duplicate_key' || raw.decoded.reason === 'envelope_truncated')
  )
}

/** A served body with no single reading (cut, or repeating a key) proves no value absent, like a walk past the budget. */
export const servedLeaves = (st: ImpactStep): LeafReading => {
  if (!isSuccessStatus(st.status)) return NO_LEAVES
  const reading = leaves(st.json)
  return stepBodyAmbiguous(st) ? { kind: 'exhausted', seen: reading.seen } : reading
}
export const valuesOf = (reading: LeafReading): string[] => reading.seen.map(([, v]) => v)

/**
 * Every value carried by a complete, unique-key wire JSON text: scalar leaves (both verbatim wire numerals such as
 * 64-bit IDs or fixed-scale decimals and their JS number readings), object keys, and any JSON document embedded in a
 * string leaf. An embedded document that repeats a key is still one string of a unique-key body: every copy is walked
 * like any other document, and its text stays beside them for the numerals the copies respell. It is `unread` (fail
 * closed) when such a document sits in a body past the walk budget (`pastBudget`) or is itself past a registered
 * ceiling. The stack is explicit, so neither size nor depth hides a value.
 */
function wholeWireJsonReading(text: string, pastBudget: boolean): ControlReading {
  const root = parseWireJsonText(text)
  if (root.kind !== 'unique') return UNREAD
  const out = new Set<string>(),
    texts: string[] = [],
    stack: unknown[] = [spelledJsonReading(root)]
  while (stack.length > 0) {
    const node = stack.pop()
    if (node === null || node === undefined) continue
    if (typeof node === 'boolean') {
      out.add(node ? 'true' : 'false')
      continue
    }
    if (typeof node === 'string') {
      const leaf = readSpelledLeaf(node)
      if (leaf === null) return UNREAD
      const { valueType, spelling } = leaf
      out.add(normVal(spelling))
      if (valueType === 'json_number') {
        out.add(normVal(String(Number(spelling))))
        continue
      }
      const trimmed = spelling.trim()
      const lead = trimmed[0]
      if (lead === '{' || lead === '[' || lead === '"') {
        const inner = parseWireJsonText(trimmed)
        if (inner.kind === 'unique') stack.push(spelledJsonReading(inner))
        else if (inner.kind === 'duplicate_key') {
          const ordered = orderedJsonReading(inner)
          if (pastBudget || leaves(ordered).kind === 'exhausted') return UNREAD
          const copies = parseWireJsonText(JSON.stringify(ordered))
          if (copies.kind !== 'unique') return UNREAD
          stack.push(spelledJsonReading(copies))
          texts.push(deRedactIdentityValue(trimmed))
        } else if (inner.reason === 'budget_exceeded') return UNREAD
      } else if (
        (lead === '-' || (lead !== undefined && lead >= '0' && lead <= '9')) &&
        (trimmed.includes('.') || trimmed.includes('e') || trimmed.includes('E'))
      ) {
        // A fixed-scale decimal or exponent string ("120.50") also matches its lossless JSON number ("120.5");
        // lossy numerals ("9007199254740993") have exactNumerals.size > 0 and stay exact so neighbors never collide.
        const inner = parseWireJsonText(trimmed)
        if (
          inner.kind === 'unique' &&
          typeof inner.value === 'number' &&
          inner.exactNumerals.size === 0
        )
          out.add(normVal(String(inner.value)))
      }
      continue
    }
    if (Array.isArray(node)) {
      for (const item of node) stack.push(item)
    } else if (typeof node === 'object') {
      for (const [key, child] of Object.entries(node)) {
        out.add(normVal(key))
        stack.push(child)
      }
    }
  }
  return whole(out, texts)
}

/**
 * What a control was served: every value it holds (`whole`; `texts` have no value boundaries, such as a page or a CSV
 * export), or a body that may hold any value beside the ones read (`unread`).
 */
export type ControlReading =
  | {
      readonly kind: 'whole'
      readonly values: ReadonlySet<string>
      readonly texts: readonly string[]
    }
  | { readonly kind: 'unread' }

const UNREAD: ControlReading = Object.freeze({ kind: 'unread' })
const whole = (values: Iterable<string>, texts: readonly string[] = []): ControlReading => ({
  kind: 'whole',
  values: new Set(values),
  texts,
})

/** Whether the control may have been served `v` (normalized). In a text a value counts where it stands as a token. */
export function controlServes(got: ControlReading, v: string): boolean {
  if (got.kind === 'unread' || got.values.has(v)) return true
  if (v === '' || got.texts.length === 0) return false
  // @syntactic-regex: wire-grammar WHATWG white space, rendered as one space
  const spellings = new Set([v, v.replace(/\s+/g, ' ')])
  return got.texts.some(t => [...spellings].some(s => t.includes(s) && namesToken(t, s)))
}

/** One level of JSON / script string escapes read in place (`\u0040`, `\/`, `\"`). */
const unescaped = (text: string): string =>
  text.replace(
    // @syntactic-regex: wire-grammar RFC 8259 §7 string escapes
    /\\(?:u([\da-f]{4})|(["\\/])|[bfnrt])/gi,
    (_, hex: string | undefined, char: string | undefined) =>
      hex === undefined ? (char ?? ' ') : String.fromCharCode(Number.parseInt(hex, 16)),
  )

/** The decimals a text spells, as the number a JSON leaf reads: a page or an export keeps a fixed scale (`120.50`). */
const decimalsIn = (text: string): string[] =>
  // @syntactic-regex: wire-grammar RFC 8259 §6 number with a fraction
  [...text.matchAll(/(?<![\p{L}\p{N}.])\d+\.\d+(?![\p{L}\p{N}]|\.\d)/gu)].flatMap(m => {
    const number = String(Number(m[0]))
    return text[m.index - 1] === '-' ? [number, `-${number}`] : [number]
  })

/**
 * A complete body that is no JSON, as sent and as it reads: string escapes undone (a script may hold JSON inside a
 * string literal, so twice), doubled CSV quotes folded, markup rendered with its text runs joined and one space apart.
 * A page cut inside a tag and a JSON document cut before its end stay `unread`. An image, a font or a script bundle a
 * page loads is ordinary traffic: it takes away only the values it spells, whatever bytes or words surround them.
 */
function textReading(st: ImpactStep, text: string): ControlReading {
  const media = (headerCI(st.responseHeaders, 'content-type').split(';', 1)[0] ?? '')
    .trim()
    .toLowerCase()
  const page = htmlWireValues(text)
  if (
    page.truncated &&
    (media === 'text/html' || (media === '' && text.startsWith('<'))) &&
    !text.includes('<![CDATA[')
  )
    return UNREAD
  if (text.startsWith('{') || text.startsWith('[')) {
    const json = parseWireJsonText(text)
    if (json.kind === 'invalid_or_truncated' && json.reason !== 'malformed') return UNREAD
  }
  const host = leaves(st.json)
  if (host.kind === 'exhausted') return UNREAD
  const once = unescaped(text)
  const runs = page.values.flatMap(v => (v.kind === 'text' ? [v.raw] : [])).join(' ')
  // @syntactic-regex: wire-grammar WHATWG inter-element white space, rendered as one space
  const spaced = decodeHtmlWireCharRefs(runs).replace(/\s+/g, ' ')
  const spelled = [text, once, unescaped(once), text.replaceAll('""', '"'), spaced]
  const texts = new Set([...spelled, htmlVetoText(text)].map(deRedactIdentityValue))
  return whole([...valuesOf(host), ...[...texts].flatMap(decimalsIn)], [...texts])
}

/**
 * Counter-evidence reading of a control. A listing past the leaf-walk budget is still complete on the wire, so its raw
 * body is read to the end: a record in its tail counts as served, and a listing that lacks a value proves it absent, on
 * whatever route. A route comparison could do neither: a search or a dashboard serves the records of other collections.
 * A partial (`206`) JSON listing within the walk budget takes away the values it holds, as any small page does; past it,
 * or as text cut at a byte range, it is `unread`. So is a cut or repeated-key body, or an over-budget record with no
 * whole raw body behind it (fail closed).
 */
export function controlReading(st: ImpactStep): ControlReading {
  if (!isSuccessStatus(st.status)) return whole([])
  const raw = decodeStepBodyJson(st)
  if (raw !== null) {
    if (raw.decoded.ok) {
      const pastBudget = leaves(raw.decoded.value).kind === 'exhausted'
      if (isPartialControl(st) && (pastBudget || isByteOrMissingRange(st))) return UNREAD
      return wholeWireJsonReading(raw.trimmed, pastBudget)
    }
    switch (raw.decoded.reason) {
      case 'json_duplicate_key':
      case 'envelope_truncated':
        return UNREAD
      case 'json_malformed':
        return isPartialControl(st) ? UNREAD : textReading(st, raw.trimmed)
      default: // a bodiless response: the host's own reading below is all there is
    }
  }
  const bounded = leaves(st.json)
  return !isPartialControl(st) && bounded.kind === 'complete' ? whole(valuesOf(bounded)) : UNREAD
}
