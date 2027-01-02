/**
 * Page excerpts a model may read (`layer: core`): the one redaction of a whole page before any excerpt is cut, and the
 * windows of a rendered or served page around an armed browser nonce.
 */
import { SPAN_CLAIM_EXCERPT_CONTEXT_CHARS } from '../budgets/run-safety-budgets-llm.ts'
import { isSensitiveCredentialKey, redact, redactExactValues } from '../../redact.ts'
import { assertNever } from '../../run-status.ts'
import { classifyAntiForgeryFormField } from './credential-headers.ts'
import {
  decodeHtmlWireCharRefs,
  htmlAttributeOf,
  htmlTokens,
  htmlWireValues,
  type HtmlWireValue,
} from './html-wire-codec.ts'

const SHOWN_REDACTED = '[redacted]'
export const SHOWN_NONCE = '<nonce>'

/** `name: "value"` / `name="value"` in markup, script or (escaped) JSON text; the name is judged by the shared classifiers. */
// @syntactic-regex: redaction `redactExcerptSecrets` — quoted key/value pair; a false hit only over-redacts
const QUOTED_PAIR_RE = /([\w$.-]{1,64})\\*["']?\s*[:=]\s*\\*["']([^"'\\<>]+)/g

const isSecretField = (name: string, value: string): boolean =>
  classifyAntiForgeryFormField(name, value) !== null || isSensitiveCredentialKey(name)

/** Values of anti-forgery inputs / metas, and of credential-named pairs in `text`. */
function namedSecretValuesOf(text: string): Set<string> {
  const values = new Set<string>()
  for (const token of htmlTokens(text)) {
    const name = htmlAttributeOf(token, 'name')
    const value = htmlAttributeOf(token, 'value') ?? htmlAttributeOf(token, 'content')
    if (name === undefined || value === undefined) continue
    if (!isSecretField(decodeHtmlWireCharRefs(name), value)) continue
    values.add(value)
    values.add(decodeHtmlWireCharRefs(value))
  }
  // JSON in an attribute is entity-encoded: its keys are only readable decoded.
  for (const spelled of new Set([text, decodeHtmlWireCharRefs(text)]))
    // @syntactic-regex: redaction `QUOTED_PAIR_RE` — a false hit only over-redacts
    for (const [, name, value] of spelled.matchAll(QUOTED_PAIR_RE))
      if (isSecretField(name!, value!)) values.add(value!)
  return values
}

/**
 * `text` (a whole page, before any excerpt is cut) without its secrets: bearer / basic tokens, JWTs, API keys, cookie
 * and credential headers, credential-named fields and anti-forgery tokens.
 */
export function redactExcerptSecrets(text: string): string {
  const named = [...namedSecretValuesOf(text)].map(value => ({
    value,
    placeholder: SHOWN_REDACTED,
  }))
  return redact(redactExactValues(text, named))
}

/** Stands for the nonce while a page is read: a plain word, so it never opens a tag or ends an unquoted attribute. */
const NONCE_LABEL = 'kovoarmednonce'
/** What ends a word of page text: a cut that would split a word drops its shown half, which could be half a secret. */
// @syntactic-regex: redaction `WORD_END_RE` — markup / query delimiters; a miss only shortens the excerpt
const WORD_END_RE = /[\s<>"'`=&;,]/

function placeOf(value: HtmlWireValue): string {
  switch (value.kind) {
    case 'attribute':
      return `attribute ${value.name} of <${value.element}>`
    case 'text':
      return 'escaped or plain text'
    case 'rawText':
      return `body of <${value.element}>`
    case 'markup':
      return 'comment or dropped markup'
    default:
      return assertNever(value, 'HtmlWireValue')
  }
}

/** `text` around `[start, end)`, on one line; `…` marks each side that was cut. */
function windowAround(text: string, start: number, end: number): string {
  let from = Math.max(0, start - SPAN_CLAIM_EXCERPT_CONTEXT_CHARS)
  let to = Math.min(text.length, end + SPAN_CLAIM_EXCERPT_CONTEXT_CHARS)
  // @syntactic-regex: redaction `WORD_END_RE` — markup / query delimiters
  if (from > 0) while (from < start && !WORD_END_RE.test(text[from]!)) from += 1
  // @syntactic-regex: redaction `WORD_END_RE` — markup / query delimiters
  if (to < text.length) while (to > end && !WORD_END_RE.test(text[to - 1]!)) to -= 1
  const shown = text.slice(from, to).split(NONCE_LABEL).join(SHOWN_NONCE)
  // The excerpt stays on its hint line.
  const line = shown
    .split('\n')
    .map(l => l.trim())
    .filter(l => l !== '')
    .join(' ')
  return `${from > 0 ? '…' : ''}${line}${to < text.length ? '…' : ''}`
}

/** `text` with the nonce labelled, or `null` when it holds none. A parsed tag or attribute name is lower-cased. */
function labelled(text: string, nonce: string): string | null {
  if (nonce === '') return null
  const spelled = [nonce, nonce.toLowerCase()].filter(n => text.includes(n))
  if (spelled.length === 0) return null
  return spelled.reduce((out, n) => out.split(n).join(NONCE_LABEL), text)
}

const excerptOf = (redacted: string, at: number): string =>
  at < 0 ? SHOWN_REDACTED : windowAround(redacted, at, at + NONCE_LABEL.length)

/**
 * Where a whole HTML page holds `nonce`: one redacted excerpt per distinct place (`attribute value of <input>`, text, a
 * script body), so an escaped copy never hides another. `null` = the page holds none. `scrub` removes the caller's exact
 * secrets; every secret goes before anything is cut.
 */
export function nonceHtmlExcerpt(
  html: string,
  nonce: string,
  scrub: (text: string) => string,
): string | null {
  const page = labelled(html, nonce)
  if (page === null) return null
  const redacted = redactExcerptSecrets(scrub(page))
  const places = new Map<string, string>()
  // Values come in document order; a dropped repeated attribute shows its whole tag again, so its place is last.
  let at = -1
  for (const value of htmlWireValues(redacted).values) {
    if (!value.raw.includes(NONCE_LABEL)) continue
    const start = redacted.indexOf(value.raw, Math.max(0, at))
    const place = placeOf(value)
    if (start >= 0) at = redacted.indexOf(NONCE_LABEL, start)
    if (!places.has(place)) places.set(place, excerptOf(redacted, at))
    if (at >= 0) at += NONCE_LABEL.length
  }
  if (places.size === 0) return `markup: \`${excerptOf(redacted, redacted.indexOf(NONCE_LABEL))}\``
  return [...places].map(([place, excerpt]) => `${place}: \`${excerpt}\``).join(' | ')
}

/** One decoded request value around `nonce`, redacted like a page; `null` = it holds none. */
export function nonceValueExcerpt(
  value: string,
  nonce: string,
  scrub: (text: string) => string,
): string | null {
  const text = labelled(value, nonce)
  if (text === null) return null
  const redacted = redactExcerptSecrets(scrub(text))
  return excerptOf(redacted, redacted.indexOf(NONCE_LABEL))
}
