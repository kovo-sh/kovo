/**
 * External uploaded-file browser-execution adapter (Lane 2 Phase-2, `boundary/external`).
 *
 * A stored/reflected upload only *is* browser code execution when the target's own delivered document
 * runs attacker-influenced script. Content sniffing, MIME guesses, response headers, a matched filename,
 * or a raw echo of the payload in the body are all non-execution evidence and must never confirm anything.
 *
 * The only accepted proof is a host-minted per-round nonce presented back through an isolated Playwright
 * `page.exposeBinding` callback on a real navigation to the uploaded file's rendered URL:
 *   - the nonce is minted on the host per round (`crypto.randomBytes`) and is DISTINCT across round 1 and
 *     round 2, so a replay of round 1's callback cannot satisfy round 2;
 *   - the callback frame origin must equal the rendered URL origin (cross-origin frames are rejected);
 *   - `Content-Disposition: attachment` (a download) and non-executing content types (`text/plain`,
 *     `application/octet-stream`, ...) are rejected before any attestation is considered;
 *   - a body that merely echoes the nonce (`raw_echo_without_execution`) is rejected.
 *
 * `collectUploadBrowserExecWitness` is pure and never sets `confirmed` — it emits structured per-round
 * execution witnesses for the untouched confirmation kernel.
 */
import type { PlaywrightPage } from '../browser/scoped-browser-types.ts'
import { createHostExecutionAttestor } from '../browser/scoped-browser.ts'

export type UploadExecReasonCode =
  | 'executed'
  | 'binding_unavailable'
  | 'upload_prepare_failed'
  | 'navigation_failed'
  | 'attachment_disposition'
  | 'non_executing_content_type'
  | 'csp_or_sandbox_blocked'
  | 'raw_echo_without_execution'
  | 'origin_mismatch'
  | 'nonce_mismatch'

/** One probed round of an uploaded-file execution attempt. */
export interface UploadBrowserExecRoundRecord {
  readonly round: number
  /** Host-minted per-round nonce; distinct across rounds (`uploadExecNonce`). */
  readonly uploadExecNonce: string
  readonly renderedUrl: string
  readonly finalUrl: string
  readonly status: number | null
  readonly contentType: string | null
  readonly contentDisposition: string | null
  /** True ONLY when the host binding callback returned this round's exact nonce from the target origin. */
  readonly executed: boolean
  readonly reasonCode: UploadExecReasonCode
  readonly nonceMatches: boolean
  readonly frameOrigin: string | null
  readonly callbackCount: number
  readonly rejectedBindingAttempts: number
  readonly attestedSinks: readonly string[]
  /** True when the nonce appears in rendered text without any host-attested execution. */
  readonly rawEchoObserved: boolean
  readonly receivedAt: number
}

export interface UploadBrowserExecRoundInput {
  readonly page: PlaywrightPage
  readonly renderedUrl: string
  readonly round: number
  readonly contentType?: string | null
  readonly contentDisposition?: string | null
  readonly bindingName?: string
  /**
   * Inverse of the probe: materialise the uploaded file with the freshly minted nonce BEFORE navigation.
   * Real stored/reflected uploads must be delivered by the caller (multipart PUT/POST, or an already-served
   * reflection), so the nonce can only reach the browser through the caller's upload.
   */
  readonly prepareUpload?: (nonce: string) => Promise<void> | void
  readonly settleMs?: number
  readonly timeoutMs?: number
  readonly nowMs?: number
}

/** Structured execution witness for the untouched kernel. */
export interface UploadBrowserExecWitness {
  readonly witnessKind: 'upload_browser_exec'
  readonly differentialHeld: boolean
  readonly rejections: readonly string[]
  readonly nonceDistinct: boolean
  readonly executedRounds: number
  readonly records: readonly UploadBrowserExecRoundRecord[]
}

const SETTLE_MS = 150
const NAV_TIMEOUT_MS = 15_000
const MIN_NONCE_CHARS = 16
const EXECUTION_ROUNDS = 2

function baseContentType(raw: string | null | undefined): string {
  if (typeof raw !== 'string') return ''
  const semi = raw.indexOf(';')
  return (semi >= 0 ? raw.slice(0, semi) : raw).trim().toLowerCase()
}

/** Content types the browser renders inertly (never executes script for an uploaded document). */
function isNonExecutingContentType(raw: string | null | undefined): boolean {
  const type = baseContentType(raw)
  if (!type) return false
  if (type === 'text/plain' || type === 'application/octet-stream') return true
  if (type === 'application/json' || type === 'text/csv' || type === 'application/pdf') return true
  if (type === 'application/zip' || type === 'application/gzip') return true
  if (type === 'image/svg+xml') return false
  if (type.startsWith('image/')) return true
  if (type.startsWith('font/') || type.startsWith('audio/') || type.startsWith('video/'))
    return true
  return false
}

function isAttachmentDisposition(raw: string | null | undefined): boolean {
  if (typeof raw !== 'string') return false
  return /^\s*attachment\b/i.test(raw)
}

function originOf(raw: string): string {
  return new URL(raw).origin
}

function emptyRound(
  input: UploadBrowserExecRoundInput,
  nonce: string,
): UploadBrowserExecRoundRecord {
  return {
    round: input.round,
    uploadExecNonce: nonce,
    renderedUrl: input.renderedUrl,
    finalUrl: input.renderedUrl,
    status: null,
    contentType: baseContentType(input.contentType) || null,
    contentDisposition: input.contentDisposition ?? null,
    executed: false,
    reasonCode: 'binding_unavailable',
    nonceMatches: false,
    frameOrigin: null,
    callbackCount: 0,
    rejectedBindingAttempts: 0,
    attestedSinks: [],
    rawEchoObserved: false,
    receivedAt: typeof input.nowMs === 'number' ? input.nowMs : Date.now(),
  }
}

/**
 * Run one round: mint a fresh host nonce, attach the isolated binding, navigate to the rendered upload
 * URL, and classify what actually happened. Never throws for a target-side failure — a failed navigation or
 * a non-executing response is a structured, rejected round.
 */
export async function runUploadBrowserExecRound(
  input: UploadBrowserExecRoundInput,
): Promise<UploadBrowserExecRoundRecord> {
  const origin = originOf(input.renderedUrl)
  const attestor = createHostExecutionAttestor({
    ...(input.bindingName ? { bindingName: input.bindingName } : {}),
    expectedOrigin: origin,
  })
  const attached = await attestor.attachToPage(input.page)
  if (!attached) return emptyRound(input, attestor.nonce)

  if (input.prepareUpload) {
    try {
      await input.prepareUpload(attestor.nonce)
    } catch {
      const failed = emptyRound(input, attestor.nonce)
      return { ...failed, reasonCode: 'upload_prepare_failed' }
    }
  }

  let status: number | null = null
  try {
    const response = await input.page.goto(input.renderedUrl, {
      waitUntil: 'load',
      timeout: typeof input.timeoutMs === 'number' ? input.timeoutMs : NAV_TIMEOUT_MS,
    })
    status = typeof response?.status === 'function' ? response.status() : null
  } catch {
    const failed = emptyRound(input, attestor.nonce)
    return { ...failed, reasonCode: 'navigation_failed', finalUrl: input.renderedUrl }
  }

  const settleMs = typeof input.settleMs === 'number' ? input.settleMs : SETTLE_MS
  if (settleMs > 0) await input.page.waitForTimeout(settleMs)

  const finalUrl = input.page.url() || input.renderedUrl
  const attestation = attestor.snapshot()
  const nonceMatches = attestation.verified && attestation.callbackCount > 0
  const rawEchoObserved = await input.page
    .evaluate((nonce: string) => {
      const body = typeof document !== 'undefined' ? document.body : null
      if (!body) return false
      const text = `${body.innerText ?? ''}${body.textContent ?? ''}`
      return text.includes(nonce)
    }, attestor.nonce)
    .catch(() => false)

  let reasonCode: UploadExecReasonCode
  if (isAttachmentDisposition(input.contentDisposition)) {
    reasonCode = 'attachment_disposition'
  } else if (isNonExecutingContentType(input.contentType)) {
    reasonCode = 'non_executing_content_type'
  } else if (nonceMatches) {
    reasonCode = attestation.frameOrigin === origin ? 'executed' : 'origin_mismatch'
  } else if (attestation.rejectedAttempts > 0) {
    reasonCode = 'nonce_mismatch'
  } else if (rawEchoObserved) {
    reasonCode = 'raw_echo_without_execution'
  } else {
    reasonCode = 'csp_or_sandbox_blocked'
  }

  return {
    round: input.round,
    uploadExecNonce: attestor.nonce,
    renderedUrl: input.renderedUrl,
    finalUrl,
    status,
    contentType: baseContentType(input.contentType) || null,
    contentDisposition: input.contentDisposition ?? null,
    executed: reasonCode === 'executed',
    reasonCode,
    nonceMatches,
    frameOrigin: attestation.frameOrigin,
    callbackCount: attestation.callbackCount,
    rejectedBindingAttempts: attestation.rejectedAttempts,
    attestedSinks: [...attestation.attestedSinks],
    rawEchoObserved,
    receivedAt: typeof input.nowMs === 'number' ? input.nowMs : Date.now(),
  }
}

/**
 * Pure witness collector: requires two independent rounds that both executed with distinct host-minted
 * nonces from the same rendered URL. Returns the rejection reasons instead of ever asserting a verdict.
 */
export function collectUploadBrowserExecWitness(
  records: readonly UploadBrowserExecRoundRecord[],
): UploadBrowserExecWitness {
  const rejections: string[] = []
  if (records.length !== EXECUTION_ROUNDS) rejections.push('round_count_invalid')
  const nonces = records.map(record => record.uploadExecNonce)
  const nonceDistinct =
    nonces.length === EXECUTION_ROUNDS &&
    nonces.every(nonce => nonce.length >= MIN_NONCE_CHARS) &&
    new Set(nonces).size === EXECUTION_ROUNDS
  if (!nonceDistinct) rejections.push('nonce_not_distinct')
  if (new Set(records.map(record => record.round)).size !== records.length) {
    rejections.push('round_id_duplicated')
  }
  const origins = new Set(records.map(record => originOf(record.renderedUrl)))
  if (origins.size !== 1) rejections.push('rendered_url_origin_mismatch')

  let executedRounds = 0
  for (const record of records) {
    if (record.executed && record.nonceMatches) {
      executedRounds += 1
      continue
    }
    rejections.push(`round_not_executed:${record.round}:${record.reasonCode}`)
  }

  return {
    witnessKind: 'upload_browser_exec',
    differentialHeld: rejections.length === 0,
    rejections,
    nonceDistinct,
    executedRounds,
    records: records.map(record => ({ ...record, attestedSinks: [...record.attestedSinks] })),
  }
}
