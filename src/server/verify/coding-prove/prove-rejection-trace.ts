/**
 * Per-exchange `trace` lines of a rejected `--prove` round (`layer: verify`), extracted from
 * `prove-rejection-diagnostics.ts`: `#1 persona [roleTag] METHOD path -> status subtype | sent:[keys] host:[broker-added
 * header names] seen:[keys] ct:"…" loc:"…" body:…`, each scrubbed by the round's exact-value mint scrub then
 * credential-shape redaction, plus the console line clipper and the markup-free text projection shared with
 * `prove-rejection-detail.ts`. Markup is dropped through the shared `scanMarkup` tokenizer (comments and raw-text
 * element content never render); a markup walk past its physical node ceiling is marked, never silently cut.
 */
import { scanMarkup } from '../../kernel/support/response-leaves.ts'
import { redact } from '../../redact.ts'
import { walkJsonBfs } from '../inline/live-tenancy-baseline-helpers.ts'
import { clipUtf8, PROVE_SCRIPT_IO_BUDGETS } from './prove-io-budgets.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { sentKeysOf } from './prove-sent-keys.ts'
import { headerOf, scriptPathOf } from './prove-wire-diff.ts'

export type Clip = (text: string) => string

export function clipperOf(onCounter: ((name: string) => void) | undefined): Clip {
  return text => {
    const c = clipUtf8(text, PROVE_SCRIPT_IO_BUDGETS.consoleLineBytes)
    if (c.clippedBytes === 0) return c.text
    onCounter?.('coding_prove.diagnostics_line_clipped')
    return `${c.text}… [+${c.clippedBytes} bytes]`
  }
}

/** Marker appended when the markup walk hit its physical node ceiling (the remaining text is not rendered). */
const MARKUP_WALK_EXHAUSTED = ' …markup_walk_exhausted'

/**
 * Response text with every markup tag replaced by a space (comment / `script` / `style` content dropped), via the shared
 * linear `scanMarkup` tokenizer; a walk past the node ceiling ends with {@link MARKUP_WALK_EXHAUSTED}.
 */
export function markupTextOf(body: string): string {
  const parts: string[] = []
  const complete = scanMarkup(body, {
    text: raw => void parts.push(raw),
    tag: () => void parts.push(' '),
    opaque: () => void parts.push(' '),
  })
  return complete ? parts.join('') : `${parts.join('')}${MARKUP_WALK_EXHAUSTED}`
}

/** Top-level key shape of a parsed JSON value: object keys, `[n]` for arrays, `[]` otherwise. */
function keyShapeOf(value: unknown): string {
  if (Array.isArray(value)) return `[${value.length}]`
  if (value !== null && typeof value === 'object') return `[${Object.keys(value).join(',')}]`
  return '[]'
}

/** Media subtype of the response `content-type` (`json`, `html`, `x-component`), `-` when absent. */
function mediaTypeOf(headers: Readonly<Record<string, string>>): string {
  const media = (headerOf(headers, 'content-type') ?? '').split(';')[0]!.trim()
  if (!media) return '-'
  const sub = media.split('/')[1] ?? media
  return sub.split('+').at(-1) ?? sub
}

const isJsonScalar = (v: unknown): boolean =>
  v === null || typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean'

const formatScalar = (v: unknown): string => (typeof v === 'string' ? JSON.stringify(v) : String(v))

/**
 * Scalar leaves of a JSON response body as `path=value` in breadth-first order (top-level code / message first,
 * nested paths after), stopping once the console line budget is filled (the trace line clip then counts it).
 */
function jsonLeavesOf(root: object): string {
  const budget = PROVE_SCRIPT_IO_BUDGETS.consoleLineBytes
  const paths = new WeakMap<object, string>([[root, '']])
  const leaves: string[] = []
  let bytes = 0
  const walk = walkJsonBfs(root, node => {
    const base = paths.get(node) ?? ''
    for (const [key, value] of Object.entries(node)) {
      const path = base ? `${base}.${key}` : key
      if (value !== null && typeof value === 'object') {
        if (!paths.has(value)) paths.set(value, path)
        continue
      }
      if (!isJsonScalar(value)) continue
      const leaf = `${path}=${formatScalar(value)}`
      leaves.push(leaf)
      bytes += leaf.length + 2
      if (bytes >= budget) return true
    }
    return false
  })
  return `{${leaves.join(', ')}${walk.exhausted ? ', …walk_exhausted' : ''}}`
}

/** Collapsed response text; markup media drops tags first ({@link markupTextOf}). */
function plainTextOf(ex: RecordedProveExchange): string {
  const media = mediaTypeOf(ex.responseHeaders)
  const text = media === 'html' || media === 'xml' ? markupTextOf(ex.responseBody) : ex.responseBody
  const collapsed = text.replace(/\s+/g, ' ').trim()
  return collapsed ? JSON.stringify(collapsed) : ''
}

/** Response excerpt of any status: JSON scalar leaves, a JSON scalar, else the collapsed text (empty when none). */
function bodyExcerptOf(ex: RecordedProveExchange): string {
  const json = ex.responseJson
  if (json !== null && typeof json === 'object') {
    const leaves = jsonLeavesOf(json)
    return leaves === '{}' ? '' : leaves
  }
  return isJsonScalar(json) ? formatScalar(json) : plainTextOf(ex)
}

/**
 * Raw-wire tags of one exchange (` ct:"…" loc:"…" body:…`, each only when present), every value passed through
 * `wire` (the round's exact-value mint scrub, then credential-shape redaction) before the line clip.
 */
function wireTagsOf(ex: RecordedProveExchange, wire: (text: string) => string): string {
  const contentType = headerOf(ex.responseHeaders, 'content-type')?.trim()
  const location = headerOf(ex.responseHeaders, 'location')?.trim()
  const body = bodyExcerptOf(ex)
  return [
    contentType ? ` ct:${wire(JSON.stringify(contentType))}` : '',
    location ? ` loc:${wire(JSON.stringify(location))}` : '',
    body ? ` body:${wire(body)}` : '',
  ].join('')
}

/**
 * One compact line per exchange of a round. `scrub` is that round's exact-value mint scrub (minted plaintext ->
 * handle; the same scrubber as the round's console buffer and script-facing response frames), applied per exchange.
 */
export function traceOf(
  exchanges: readonly RecordedProveExchange[],
  clip: Clip,
  scrub: (text: string) => string,
): string[] {
  const wire = (text: string): string => redact(scrub(text))
  return exchanges.map((ex, i) => {
    const sentKeys = sentKeysOf(ex)
    const host = ex.wireRequest ? `host:[${ex.wireRequest.hostAddedHeaders.join(',')}] ` : ''
    const line =
      `#${i + 1} ${ex.actorPersona} [${ex.roleTag ?? '-'}] ${ex.method} ${scriptPathOf(ex)} -> ` +
      `${ex.status} ${mediaTypeOf(ex.responseHeaders)} | sent:[${sentKeys.join(',')}] ${host}` +
      `seen:${keyShapeOf(ex.responseJson)}${wireTagsOf(ex, wire)}`
    return clip(line)
  })
}

/** ASCII digit `0-9` (charset syntax, never semantics). */
export const isDigitCode = (c: number): boolean => c >= 48 && c <= 57
/** ASCII hex digit `0-9a-fA-F`. */
export const isHexCode = (c: number): boolean =>
  isDigitCode(c) || ((c | 32) >= 97 && (c | 32) <= 102)
/** The base64url / `\w` + `-` alphabet `A-Za-z0-9_-`. */
export const isUrlTokenCode = (c: number): boolean =>
  isDigitCode(c) || ((c | 32) >= 97 && (c | 32) <= 122) || c === 95 || c === 45
/** Every UTF-16 code unit of `value` satisfies `pred` (`true` for the empty string). */
export function everyCode(value: string, pred: (c: number) => boolean): boolean {
  for (let i = 0; i < value.length; i++) if (!pred(value.charCodeAt(i))) return false
  return true
}
/** Some UTF-16 code unit of `value` satisfies `pred`. */
export const someCode = (value: string, pred: (c: number) => boolean): boolean =>
  !everyCode(value, c => !pred(c))
