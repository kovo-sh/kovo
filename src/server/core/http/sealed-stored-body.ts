/**
 * C105 W0 sealed stored body: the ONE resolver from a stored broker exchange row to its body text.
 *
 * The store keeps an 8 KiB `bodyPreview` column plus the full redacted body as a content-addressed blob
 * (`bodyArtifactId`) whose digest is `bodySha256`. The digest covers what was KEPT, so it cannot tell a cut response from
 * a whole one: the row's `extent` does. A body is `complete` ONLY when the row is `whole`, the blob read succeeds and
 * `sha256(blob) === bodySha256` (over the stored bytes, so a binary body verifies too; `text` is then its lossy decoding) (a bodyless row is complete as `''` only when its digest is the empty digest). Every
 * other outcome is `truncated` with a typed reason and a `ClippedBodyPreview`: an opaque wrapper (not a `string`
 * subtype) so a clipped preview can never be passed where a verification body string is expected without an explicit,
 * greppable `.clippedText` read.
 */
import { createHash } from 'node:crypto'

/**
 * How much of the response a stored exchange row holds, as the host that captured it knew it. `whole`: every byte the
 * app sent, but for masked secrets. `cut`: part of it is missing. `unrecorded`: the row predates the field (store v17).
 */
export type ResponseExtent = 'whole' | 'cut' | 'unrecorded'

/** What the writer of a new row says: it always knows, so it never records `unrecorded`. */
export type CapturedResponseExtent = Exclude<ResponseExtent, 'unrecorded'>

declare const wholeTextBrand: unique symbol

/** The verified text of a response stored whole. Made only by {@link resolveSealedStoredBody}. */
export type WholeText = string & { readonly [wholeTextBrand]: true }

declare const clippedBodyPreviewBrand: unique symbol

/** The stored 8 KiB preview of a body that is not known to be whole. Display/telemetry only. */
export interface ClippedBodyPreview {
  readonly [clippedBodyPreviewBrand]: true
  readonly clippedText: string
}

export type SealedBodyTruncationReason =
  /** The host did not keep the whole response. */
  | 'wire_cut'
  /** The row does not say whether the host kept the whole response. */
  | 'wire_unrecorded'
  /** The row carries no blob, yet its digest is not the empty-body digest. */
  | 'blob_missing'
  /** The blob read threw (deleted, pruned, tenant mismatch, I/O). */
  | 'blob_unreadable'
  /** The blob text does not hash to the row's `bodySha256`. */
  | 'sha256_mismatch'

export type SealedStoredBody =
  | { readonly kind: 'complete'; readonly text: WholeText }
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
  readonly extent: ResponseExtent
}

const sha256Hex = (blob: string | Uint8Array): string =>
  createHash('sha256').update(blob).digest('hex')
/** UTF-8 with a leading BOM kept, as the text was stored. */
const BLOB_TEXT = new TextDecoder('utf-8', { ignoreBOM: true })
const EMPTY_BODY_SHA256 = sha256Hex('')

/** The one place a {@link WholeText} is made. */
const complete = (text: string): SealedStoredBody => ({ kind: 'complete', text: text as WholeText })

const truncated = (
  reason: SealedBodyTruncationReason,
  row: SealedStoredBodyRow,
): SealedStoredBody => ({
  kind: 'truncated',
  reason,
  preview: { clippedText: row.bodyPreview } as ClippedBodyPreview,
})

/** Lossless, hash-verified body hydration of one stored exchange row (fail closed; never a silent preview). */
export function resolveSealedStoredBody(
  row: SealedStoredBodyRow,
  readExchangeBlob: (blobId: string) => string | Uint8Array,
): SealedStoredBody {
  if (row.extent !== 'whole') return truncated(`wire_${row.extent}`, row)
  if (!row.bodyArtifactId) {
    return row.bodySha256 === EMPTY_BODY_SHA256 ? complete('') : truncated('blob_missing', row)
  }
  let blob: string | Uint8Array
  try {
    blob = readExchangeBlob(row.bodyArtifactId)
  } catch {
    return truncated('blob_unreadable', row)
  }
  return sha256Hex(blob) === row.bodySha256
    ? complete(typeof blob === 'string' ? blob : BLOB_TEXT.decode(blob))
    : truncated('sha256_mismatch', row)
}

/**
 * The verified body text of a sealed body, or `null` when it is `truncated` (fail closed: a clipped preview is never
 * returned as a body string; display surfaces read `.preview.clippedText` explicitly and mark it as clipped).
 */
export function sealedBodyCompleteText(sealed: SealedStoredBody): WholeText | null {
  return sealed.kind === 'complete' ? sealed.text : null
}
