/**
 * Run-scoped OOB custody records for inline verification (split from `exec-verify.ts`): the request-side carrier an
 * OOB canary rode on and the K4 custody attestation a verify-RPC session forwards for it.
 */
import type { HeaderBag } from '../../core/http/header-read.ts'
import type { OobReceiptCustodyBoundary } from '../../kernel/receipts/proof-receipt-10.ts'

/**
 * H-20: Run-scoped request-side carrier recorded for an OOB canary token. Its header bags are read-only `HeaderBag`
 * planes; an absent bag carries no header-borne canary and receipts record it as no headers.
 */
export interface OobCarrierRecord {
  exchangeId: string
  origin: string
  method: string
  pathAndQuery: string
  status: number
  personaHandle: string | null
  assignmentId: string | null
  reqHeaders: HeaderBag
  respHeaders: HeaderBag
  requestBody: string
  responseBody: string
}

/**
 * SL2-01: a K4-confirmed OOB custody boundary forwarded by a verify-RPC session (`oobCustodySink`), carrying the exact
 * request-side exchange the kernel witnessed so `carrier.exchangeId === boundary.probeExchangeId` by construction.
 */
export interface OobCustodyAttestation {
  readonly token: string
  readonly boundary: OobReceiptCustodyBoundary
  readonly carrier: OobCarrierRecord
}
