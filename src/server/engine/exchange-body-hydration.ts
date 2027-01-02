/**
 * C105 W0 (Edge E6): lossless WorldState backfill bodies.
 *
 * The seam-build backfill used to feed the catalog each stored exchange's 8 KiB `bodyPreview`. It now hydrates the
 * full redacted body from the row's content-addressed blob through the one sealed resolver
 * (`resolveSealedStoredBody`: complete only when the row is `whole` and `sha256(blob) === bodySha256`). Any other is fed
 * as its clipped preview ONLY under the reserved `x-kovo-truncated: 1` response mark (so the vault frame and every
 * custody plane downstream treat it as cut), and counted in `v9.worldstate.backfill_body_truncated`; verified blobs are
 * counted in `v9.worldstate.sealed_blob_hydrated`. Only the store's redacted blob plane is read: never raw
 * `HostFactLog` bodies.
 */
import {
  resolveSealedStoredBody,
  type SealedBodyTruncationReason,
  type SealedStoredBodyRow,
} from '../core/http/sealed-stored-body.ts'
import { hiddenText, type HiddenText } from '../core/redact/hidden-text.ts'
import { BROKER_CUT_MARK_HEADER } from '../core/http/stream-horizon.ts'

/** One backfill row's catalog body input: the body text plus the response headers it rides with. */
export interface BackfillBodyInput {
  readonly responseBody: string
  readonly responseHeaders: Readonly<Record<string, string>>
}

/** Per-backfill hydration tally; `emit` reports it as secret-free run events (counts and reasons only). */
export class BackfillBodyHydration {
  private hydrated = 0
  private hydratedChars = 0
  private readonly truncated = new Map<SealedBodyTruncationReason, number>()

  private readonly readExchangeBlob: (blobId: string) => string | Uint8Array

  constructor(readExchangeBlob: (blobId: string) => string | Uint8Array) {
    this.readExchangeBlob = readExchangeBlob
  }

  /** Resolve one row's sealed body; a truncated body carries the reserved cut mark on its headers. */
  resolve(
    row: SealedStoredBodyRow,
    responseHeaders: Readonly<Record<string, string>>,
  ): BackfillBodyInput {
    const sealed = resolveSealedStoredBody(row, this.readExchangeBlob)
    if (sealed.kind === 'complete') {
      this.hydrated += 1
      this.hydratedChars += sealed.text.length
      return { responseBody: sealed.text, responseHeaders }
    }
    this.truncated.set(sealed.reason, (this.truncated.get(sealed.reason) ?? 0) + 1)
    return {
      responseBody: sealed.preview.clippedText,
      responseHeaders: { ...responseHeaders, [BROKER_CUT_MARK_HEADER]: '1' },
    }
  }

  emit(event: (kind: string, message: HiddenText, detail: Record<string, unknown>) => void): void {
    if (this.hydrated > 0) {
      event(
        'v9.worldstate.sealed_blob_hydrated',
        hiddenText`Backfill hydrated ${this.hydrated} hash-verified stored body blob(s).`,
        { rows: this.hydrated, chars: this.hydratedChars },
      )
    }
    if (this.truncated.size > 0) {
      const reasons = Object.fromEntries(this.truncated)
      const rows = [...this.truncated.values()].reduce((a, b) => a + b, 0)
      event(
        'v9.worldstate.backfill_body_truncated',
        hiddenText`Backfill fed ${rows} stored body preview(s) marked ${BROKER_CUT_MARK_HEADER}: no verified whole body stored.`,
        { rows, reasons },
      )
    }
  }
}
