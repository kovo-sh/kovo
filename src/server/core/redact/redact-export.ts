import { SENSITIVE_HTTP_HEADER_RE } from '../../../secret-redaction.ts'
import {
  MAX_REDACT_INPUT_BYTES,
  redactForExport,
  redactSignedUrlQueryParams,
} from './redact-heuristic.ts'
import { redactHost } from './redact-host.ts'
import { redactPii } from './redact-pii.ts'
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
  const chunks = splitForRedaction(text)
  if (chunks.length === 1) return redactExportChunk(text, policy)
  return chunks.map(chunk => redactExportChunk(chunk, policy)).join('')
}

/** True for object keys whose whole value subtree is credential material (shared host key grammar + HTTP headers). */
export function isSensitiveExportKey(key: string): boolean {
  return redactHost().sensitiveCredentialKeyPattern.test(key) || SENSITIVE_HTTP_HEADER_RE.test(key)
}
