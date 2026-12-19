/**
 * Portable ProofReceipt export — shared hashing, redaction, and record-digest primitives.
 */
import { createHash } from 'node:crypto'
import { redactExportText, redactHeaders } from '../../redact.ts'
import type { NamedSecret } from '../../redact.ts'
import { canonicalJson } from '../../core/scope/policy.ts'
import type { brokerExchanges } from '../../storage/schema.ts'
import type {
  PortableCompositeReceiptRecord,
  PortableReceiptRecord,
  PortableTranscriptSlice,
} from './receipt-export-types.ts'

export function sha256Hex(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('hex')
}

/** Export-grade scrub: secrets + credential heuristics + signed-URL query params (ZDR adds PII), never truncated. */
export function scrubText(value: string, secrets: readonly NamedSecret[], zdr: boolean): string {
  return redactExportText(value, { zdr, secrets })
}

function scrubHeaders(
  headers: Record<string, string>,
  secrets: readonly NamedSecret[],
  zdr: boolean,
): Record<string, string> {
  const out = redactHeaders(headers, secrets)
  for (const key of Object.keys(out)) out[key] = scrubText(out[key]!, secrets, zdr)
  return out
}

// kovo-cap: render:redacted-body-preview-in-transcript-slice
const TRANSCRIPT_PREVIEW_CHARS = 2048

/**
 * Redact-then-clip: export redaction runs over the full stored preview before the render clip, so an export-keyring
 * value straddling the clip boundary is matched whole instead of shipping its leading fragment.
 */
function scrubPreview(value: string, secrets: readonly NamedSecret[], zdr: boolean): string {
  return scrubText(value, secrets, zdr).slice(0, TRANSCRIPT_PREVIEW_CHARS)
}

/** The one redacted projection of a broker-recorded exchange every export surface (receipts, report appendix) ships. */
export function scrubTranscriptSlice(
  ex: typeof brokerExchanges.$inferSelect,
  secrets: readonly NamedSecret[],
  zdr: boolean,
): PortableTranscriptSlice {
  return {
    exchangeId: ex.id,
    origin: ex.origin,
    finalOrigin: ex.finalOrigin,
    method: ex.method,
    pathAndQuery: scrubText(ex.pathAndQuery, secrets, zdr),
    personaHandle: ex.personaHandle ? scrubText(ex.personaHandle, secrets, zdr) : null,
    status: ex.status,
    mediaType: ex.mediaType,
    reqHeaders: scrubHeaders(ex.reqHeaders, secrets, zdr),
    respHeaders: scrubHeaders(ex.respHeaders, secrets, zdr),
    bodyPreview: scrubPreview(ex.bodyPreview, secrets, zdr),
    bodySha256: ex.bodySha256,
    durationMs: ex.durationMs,
    capturedAt: new Date(ex.createdAt).toISOString(),
  }
}

export function recordDigest(record: Omit<PortableReceiptRecord, 'recordSha256'>): string {
  return sha256Hex(`kovo.receipt-record.v1\n${canonicalJson(record)}`)
}

export function compositeRecordDigest(
  record: Omit<PortableCompositeReceiptRecord, 'recordSha256'>,
): string {
  return sha256Hex(`kovo.composite-receipt-record.v1\n${canonicalJson(record)}`)
}
