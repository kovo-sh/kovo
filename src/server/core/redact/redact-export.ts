import {
  type JsonLeafScrub,
  type JsonSubtreeAction,
  MAX_REDACT_INPUT_BYTES,
  redactForExport,
  redactJsonTree,
  redactSignedUrlQueryParams,
  secretJsonScrub,
} from './redact-heuristic.ts'
import { redactPii, zdrJsonScrub } from './redact-pii.ts'
import type { NamedSecret } from './redact-types.ts'

/**
 * Export redaction policy: the single explicit input every user-facing export (Markdown, SARIF, advisory bundles)
 * redacts under. `zdr` adds PII scrubbing; `secrets` is the fail-closed keyring (personas + model keys + extras).
 */
export interface RedactionPolicy {
  readonly zdr: boolean
  readonly secrets: readonly NamedSecret[]
}

const PEM_BEGIN = '-----BEGIN'
const PEM_END = '-----END'

function isSplitWhitespace(code: number): boolean {
  return code === 0x20 || code === 0x09 || code === 0x0d
}

/** End offset (exclusive) of the chunk starting at `start`: a line boundary, else whitespace, else the hard ceiling. */
function chunkEnd(text: string, start: number, maxChars: number): number {
  const hardEnd = start + maxChars
  if (hardEnd >= text.length) return text.length
  let cut = text.lastIndexOf('\n', hardEnd - 1) + 1
  if (cut <= start) {
    cut = hardEnd
    for (let i = hardEnd - 1; i > start; i--) {
      if (isSplitWhitespace(text.charCodeAt(i))) {
        cut = i + 1
        break
      }
    }
  }
  // Never split a PEM block (multi-line secret) across chunks: move the cut before its BEGIN line.
  const open = text.lastIndexOf(PEM_BEGIN, cut - 1)
  if (open >= start) {
    const close = text.indexOf(PEM_END, open)
    if (close === -1 || close >= cut) {
      const lineStart = text.lastIndexOf('\n', open) + 1
      if (lineStart > start) cut = lineStart
    }
  }
  return cut
}

/**
 * Split text into contiguous chunks no longer than the registered redaction input ceiling
 * (`MAX_REDACT_INPUT_BYTES`), preferring line boundaries. `chunks.join('') === text` always holds.
 */
export function splitForRedaction(
  text: string,
  maxChars: number = MAX_REDACT_INPUT_BYTES,
): string[] {
  if (text.length <= maxChars) return [text]
  const chunks: string[] = []
  let start = 0
  while (start < text.length) {
    const end = chunkEnd(text, start, maxChars)
    chunks.push(text.slice(start, end))
    start = end
  }
  return chunks
}

function redactExportChunk(chunk: string, policy: RedactionPolicy): string {
  return policy.zdr
    ? redactSignedUrlQueryParams(redactPii(chunk, { secrets: policy.secrets }))
    : redactForExport(chunk, policy.secrets)
}

/**
 * Export-grade text redaction that never truncates: text above the per-call redaction ceiling is redacted chunk by
 * chunk (line-aligned) instead of being cut at `MAX_REDACT_INPUT_BYTES` with a `…[truncated]` marker.
 */
export function redactExportText(text: string, policy: RedactionPolicy): string {
  if (!text) return text
  const plain = splitForRedaction(text)
    .map(chunk => redactExportChunk(chunk, policy))
    .join('')
  return plain.includes('%') ? redactEncodedRuns(plain, policy) : plain
}

// @syntactic-regex: rfc RFC 3986 §2 — one run of unreserved and percent-encoded characters (and `+`)
const URL_RUN = /[\w.~+%-]+/g

// @syntactic-regex: redaction `[redacted:<kind>]` / `[persona:<handle>:secret]` / `[pii:<kind>]` — the host's own placeholders
const PLACEHOLDERS = /(\[(?:redacted|persona|pii)(?::[^\]\n]*)?\])/

/** The value of a query or form pair as text. It never throws: a broken escape stays as it is. */
export const decodeUrlValue = (value: string): string =>
  new URLSearchParams(`v=${value}`).get('v') ?? value

/** `text` as the value of a query or form pair, its placeholders left readable. */
export const encodeAroundPlaceholders = (text: string): string =>
  text
    .split(PLACEHOLDERS)
    .map((part, i) =>
      i % 2 === 1 ? part : new URLSearchParams({ v: part }).toString().slice('v='.length),
    )
    .join('')

/** `owner%40example.com` is an e-mail address too: an encoded run is redacted as the text it stands for. */
function redactEncodedRuns(text: string, policy: RedactionPolicy): string {
  return text.replace(URL_RUN, run => {
    // Outside of a form value a `+` is a plus.
    const decoded = run.includes('%') ? decodeUrlValue(run.replaceAll('+', '%2B')) : run
    if (decoded === run) return run
    const shown = redactExportText(decoded, policy)
    return shown === decoded ? run : encodeAroundPlaceholders(shown)
  })
}

/**
 * Structural export redaction of a JSON tree under `policy` (one `redactJsonTree` walk): string leaves and keys get
 * chunked `redactExportText`; number / boolean literals get exact-secret (ZDR: + PII) scrub; credential-named keys
 * scrub whole; ZDR adds PII-named keys. `subtree` lets a caller keep pre-scrubbed verified code verbatim.
 */
export function redactExportJson<T>(
  value: T,
  policy: RedactionPolicy,
  subtree: ((key: string, value: unknown) => JsonSubtreeAction) | null,
): T {
  const base: JsonLeafScrub = policy.zdr
    ? zdrJsonScrub({ secrets: policy.secrets })
    : secretJsonScrub(policy.secrets, true)
  return redactJsonTree(value, { ...base, text: text => redactExportText(text, policy), subtree })
}
