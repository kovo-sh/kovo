/**
 * Physical byte bounds for `CodingProveHost` script I/O (`layer: verify`): the buffered sandbox `console`, explore
 * response previews / return values, the on-disk explore exchange archive and `kovo.state` file, and in-memory
 * `kovo.http` request bodies (`multipart` / `bodyBase64`).
 *
 * Never silent: a clipped console line, a dropped console line, a clipped preview, or a clipped return value is
 * counted (`coding_prove.console_*` / `coding_prove.explore_*`) and marked in the returned text; an oversized
 * request body fails closed before any wire write (`request_body_too_large`); an archived body past
 * `archiveBodyBytes` is written clipped and marked `bodyTruncated` (`coding_prove.explore_archive_body_clipped`); an
 * oversized `kovo.state` write fails closed (`state_too_large`).
 */
import { REQUEST_BODY_MAX_BYTES } from '../../run-safety-budgets.ts'

// kovo-cap: physical:PROVE_SCRIPT_IO_BUDGETS (per-round byte bounds; clipped / dropped bytes counted and marked)
export const PROVE_SCRIPT_IO_BUDGETS = Object.freeze({
  /** Total UTF-8 bytes one round's `console.*` buffer retains. */
  consoleBytes: 16 * 1024,
  /** UTF-8 bytes kept per formatted `console.*` line. */
  consoleLineBytes: 2 * 1024,
  /** UTF-8 bytes of one explore exchange's response preview. */
  previewBytes: 1024,
  /** UTF-8 bytes of scrubbed context kept on EACH side of a full-body foreign-canary hit (`foreign-canary-hit`). */
  canaryHitContextBytes: 48,
  /** Bytes of one exact-scrubbed explore response body (UTF-8 text, or raw binary custody bytes) in `*.body`. */
  archiveBodyBytes: 4 * 1024 * 1024,
  /** UTF-8 bytes of the explore-only `kovo.state` file (`<scratch>/state.json`). */
  stateBytes: 1024 * 1024,
  /** UTF-8 bytes of an explore script's JSON-projected return value. */
  returnValueBytes: 16 * 1024,
  /** Bytes of one decoded in-memory request body (`multipart` / `bodyBase64`). */
  requestBodyBytes: REQUEST_BODY_MAX_BYTES,
} as const)

/** Clip `text` to at most `maxBytes` UTF-8 bytes on a code-point boundary. */
export function clipUtf8(
  text: string,
  maxBytes: number,
): { readonly text: string; readonly clippedBytes: number } {
  const total = Buffer.byteLength(text, 'utf8')
  if (total <= maxBytes) return { text, clippedBytes: 0 }
  let kept = 0
  let end = 0
  for (const ch of text) {
    const size = Buffer.byteLength(ch, 'utf8')
    if (kept + size > maxBytes) break
    kept += size
    end += ch.length
  }
  return { text: text.substring(0, end), clippedBytes: total - kept }
}

/** Keep at most the LAST `maxBytes` UTF-8 bytes of `text`, cut on a code-point boundary. */
export function clipUtf8Tail(text: string, maxBytes: number): string {
  const chars = [...text]
  let kept = 0
  let start = chars.length
  while (start > 0) {
    const size = Buffer.byteLength(chars[start - 1]!, 'utf8')
    if (kept + size > maxBytes) break
    kept += size
    start -= 1
  }
  return chars.slice(start).join('')
}
