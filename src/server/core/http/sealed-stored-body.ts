/**
 * C105 W0 sealed stored body: the ONE resolver from a stored broker exchange row to its body text.
 *
 * The store keeps an 8 KiB `bodyPreview` column plus the full redacted body as a content-addressed blob
 * (`bodyArtifactId`) whose digest is `bodySha256`. A body is `complete` ONLY when the blob read succeeds and
 * `sha256(blob) === bodySha256` (over the stored bytes, so a binary body verifies too; `text` is then its lossy decoding) (a bodyless row is complete as `''` only when its digest is the empty digest). Every
 * other outcome is `truncated` with a typed reason and a `ClippedBodyPreview`: an opaque wrapper (not a `string`
 * subtype) so a clipped preview can never be passed where a verification body string is expected without an explicit,
 * greppable `.clippedText` read.
 */
import { createHash } from 'node:crypto'

declare const clippedBodyPreviewBrand: unique symbol

/** The stored 8 KiB preview of a body whose sealed blob could not be verified. Display/telemetry only. */
export interface ClippedBodyPreview {
  readonly [clippedBodyPreviewBrand]: true
  readonly clippedText: string
}

export type SealedBodyTruncationReason =
  /** The row carries no blob, yet its digest is not the empty-body digest. */
  | 'blob_missing'
  /** The blob read threw (deleted, pruned, tenant mismatch, I/O). */
  | 'blob_unreadable'
  /** The blob text does not hash to the row's `bodySha256`. */
  | 'sha256_mismatch'

export type SealedStoredBody =
  | { readonly kind: 'complete'; readonly text: string }
  | {
      readonly kind: 'truncated'
      readonly reason: SealedBodyTruncationReason
      readonly preview: ClippedBodyPreview
    }

/** Stored-row fields the resolver reads (a `BrokerExchange` row satisfies it). */
export interface SealedStoredBodyRow {
  readonly bodyPreview: string
  readonly bodyArtifactId: string | null
  readonly bodySha256: string
}

const sha256Hex = (blob: string | Uint8Array): string =>
  createHash('sha256').update(blob).digest('hex')
/** UTF-8 with a leading BOM kept, as the text was stored. */
const BLOB_TEXT = new TextDecoder('utf-8', { ignoreBOM: true })
const EMPTY_BODY_SHA256 = sha256Hex('')

const truncated = (
  reason: SealedBodyTruncationReason,
  row: SealedStoredBodyRow,
): SealedStoredBody => ({
  kind: 'truncated',
  reason,
  preview: { clippedText: row.bodyPreview } as ClippedBodyPreview,
})

/** Hash-verified lossless body hydration of one stored exchange row (fail closed; never a silent preview). */
export function resolveSealedStoredBody(
  row: SealedStoredBodyRow,
  readExchangeBlob: (blobId: string) => string | Uint8Array,
): SealedStoredBody {
  if (!row.bodyArtifactId) {
    return row.bodySha256 === EMPTY_BODY_SHA256
      ? { kind: 'complete', text: '' }
      : truncated('blob_missing', row)
  }
  let blob: string | Uint8Array
  try {
    blob = readExchangeBlob(row.bodyArtifactId)
  } catch {
    return truncated('blob_unreadable', row)
  }
  return sha256Hex(blob) === row.bodySha256
    ? { kind: 'complete', text: typeof blob === 'string' ? blob : BLOB_TEXT.decode(blob) }
    : truncated('sha256_mismatch', row)
}

/**
 * The verified body text of a sealed body, or `null` when it is `truncated` (fail closed: a clipped preview is never
 * returned as a body string; display surfaces read `.preview.clippedText` explicitly and mark it as clipped).
 */
export function sealedBodyCompleteText(sealed: SealedStoredBody): string | null {
  return sealed.kind === 'complete' ? sealed.text : null
}
