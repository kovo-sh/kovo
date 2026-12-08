/**
 * External-HTTPS/DNS canary broker adapter (Lane 2 Phase-2, `boundary/external`).
 *
 * The in-process `CanaryBroker` mints callback URLs from a listener it binds itself (`127.0.0.1`, a
 * docker gateway host, or an operator TLS listener). External staging/production targets cannot reach
 * those listeners, so this adapter mints callbacks against an operator-configured external HTTPS base
 * (`KOVO_EXTERNAL_OOB_BASE_URL`) that an out-of-process relay terminates and forwards back to Kovo.
 *
 * Contract:
 *   - Fail closed: no base URL / non-HTTPS base URL / missing or weak signing key reports
 *     `{ configured: false, reason }` — it never silently falls back to a loopback address.
 *   - Per-round tokens are HMAC-signed over `runId + round + token + inertToken + validity window`, so a
 *     receipt is verifiable without trusting the receipt body (no inbound state is authoritative).
 *   - Every live round mints a *paired inert URL* signed exactly like the live one. A receipt that
 *     correlates to an inert token is an injection/replay, not a hit, and poisons the differential.
 *   - Pure data: this module opens no sockets, reads no ambient env, and never marks a finding
 *     confirmed — it only mints and correlates.
 */
import { createHmac, randomBytes } from 'node:crypto'
import { constantTimeStringEqual } from '../../safety-primitives.ts'

/** Closed set of configuration refusals (safe as telemetry counters). */
export type ExternalCanaryConfigReason =
  | 'external_oob_base_url_unset'
  | 'external_oob_base_url_not_https'
  | 'external_oob_hmac_key_unset'
  | 'external_oob_hmac_key_weak'

/** Operator-supplied configuration; env keys are resolved by the caller, never read ambiently here. */
export interface ExternalCanaryBrokerConfig {
  /** External HTTPS callback base, e.g. `https://oob.example.net` (`KOVO_EXTERNAL_OOB_BASE_URL`). */
  readonly baseUrl?: string
  /** Optional DNS callback zone (`KOVO_EXTERNAL_OOB_DNS_DOMAIN`). */
  readonly dnsDomain?: string
  /** HMAC signing key (`KOVO_EXTERNAL_OOB_HMAC_KEY`), >= 32 characters of operator entropy. */
  readonly hmacKey?: string
}

/** Resolved, secret-free status of the external callback plane. */
export interface ExternalCanaryBrokerStatus {
  readonly configured: boolean
  readonly reason: ExternalCanaryConfigReason | null
  readonly baseUrl: string | null
  readonly dnsDomain: string | null
}

/** A minted live round plus its paired inert control URL. */
export interface ExternalCanaryRound {
  readonly round: number
  readonly runId: string
  /** Live callback token carried in `url`. */
  readonly token: string
  /** Structurally identical but never-issued control token carried in `inertUrl`. */
  readonly inertToken: string
  readonly url: string
  readonly inertUrl: string
  readonly dnsHost: string | null
  readonly signature: string
  readonly inertSignature: string
  readonly issuedAt: number
  readonly expiresAt: number
}

/** An inbound callback observation, whether from polling a relay or a pushed webhook. */
export interface ExternalCanaryReceipt {
  readonly url: string
  readonly method?: string
  readonly receivedAt?: number
  readonly remoteIp?: string
}

export type ExternalCanaryReceiptReasonCode =
  | 'verified'
  | 'no_receipt'
  | 'not_configured'
  | 'unparseable_url'
  | 'token_mismatch'
  | 'round_mismatch'
  | 'signature_mismatch'
  | 'expired'
  | 'inert_control_hit'

export interface ExternalCanaryRoundVerdict {
  readonly round: number
  readonly verified: boolean
  readonly reasonCode: ExternalCanaryReceiptReasonCode
  readonly matchedReceiptIndex: number | null
}

/** Correlated outcome for a whole run: live rounds verified, inert control untouched. */
export interface ExternalCanaryCorrelation {
  readonly configured: boolean
  readonly reason: ExternalCanaryConfigReason | null
  readonly rounds: readonly ExternalCanaryRoundVerdict[]
  readonly inertControlHits: number
  readonly verifiedRounds: number
  readonly differentialHeld: boolean
}

const SIGNING_DOMAIN = 'kovo-ext-oob1'
const MIN_SIGNING_KEY_CHARS = 32
const TOKEN_BYTES = 24
const RECEIPT_TOLERANCE_MS = 15 * 60 * 1000
const RUN_ID_RE = /^[A-Za-z0-9_.:-]{1,128}$/
const DNS_DOMAIN_RE = /^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251})[A-Za-z0-9]$/
const TOKEN_RE = /^kovo-(?:ext|inert)-[0-9a-f]{48}$/

type BaseUrlResolution =
  | { readonly ok: true; readonly baseUrl: string }
  | { readonly ok: false; readonly reason: ExternalCanaryConfigReason }

function normalizeBaseUrl(raw: string | undefined): BaseUrlResolution {
  const trimmed = typeof raw === 'string' ? raw.trim() : ''
  if (!trimmed) return { ok: false, reason: 'external_oob_base_url_unset' }
  let parsed: URL
  try {
    parsed = new URL(trimmed)
  } catch {
    return { ok: false, reason: 'external_oob_base_url_not_https' }
  }
  if (parsed.protocol !== 'https:') return { ok: false, reason: 'external_oob_base_url_not_https' }
  return { ok: true, baseUrl: `${parsed.origin}${parsed.pathname.replace(/\/+$/, '')}` }
}

function normalizeDnsDomain(raw: string | undefined): string | null {
  const trimmed = typeof raw === 'string' ? raw.trim().toLowerCase() : ''
  if (!trimmed || !DNS_DOMAIN_RE.test(trimmed)) return null
  return trimmed
}

/**
 * Resolve operator env/config into a fail-closed status. `env` is injected by the caller (the verify /
 * orchestration layer) so this boundary module never reads ambient process state and never defaults to a
 * loopback address for an external target.
 */
export function resolveExternalCanaryBrokerConfig(
  config: ExternalCanaryBrokerConfig = {},
  env: Readonly<Record<string, string | undefined>> = {},
): ExternalCanaryBrokerStatus {
  const base = normalizeBaseUrl(config.baseUrl ?? env.KOVO_EXTERNAL_OOB_BASE_URL)
  const dnsDomain = normalizeDnsDomain(config.dnsDomain ?? env.KOVO_EXTERNAL_OOB_DNS_DOMAIN)
  if (!base.ok) {
    return { configured: false, reason: base.reason, baseUrl: null, dnsDomain: null }
  }
  const signingKey = (config.hmacKey ?? env.KOVO_EXTERNAL_OOB_HMAC_KEY ?? '').trim()
  if (!signingKey) {
    return { configured: false, reason: 'external_oob_hmac_key_unset', baseUrl: null, dnsDomain }
  }
  if (signingKey.length < MIN_SIGNING_KEY_CHARS) {
    return { configured: false, reason: 'external_oob_hmac_key_weak', baseUrl: null, dnsDomain }
  }
  return { configured: true, reason: null, baseUrl: base.baseUrl, dnsDomain }
}

function signRound(signingKey: string, fields: readonly string[]): string {
  return createHmac('sha256', signingKey)
    .update([SIGNING_DOMAIN, ...fields].join('\u0000'), 'utf8')
    .digest('base64url')
}

function roundSignatureFields(
  runId: string,
  round: number,
  token: string,
  inertToken: string,
  issuedAt: number,
  expiresAt: number,
): string[] {
  return [runId, String(round), token, inertToken, String(issuedAt), String(expiresAt)]
}

function buildCallbackUrl(
  baseUrl: string,
  token: string,
  round: number,
  signature: string,
): string {
  return `${baseUrl}/c/${token}?r=${round}&sig=${encodeURIComponent(signature)}`
}

/**
 * Mint one live external callback round plus its paired inert control URL. Throws on an unconfigured
 * status, a malformed run id / round, or a short signing key — never degrades into a synthetic or
 * loopback URL.
 */
export function mintExternalCanaryRound(input: {
  readonly status: ExternalCanaryBrokerStatus
  readonly signingKey: string
  readonly runId: string
  readonly round: number
  readonly nowMs?: number
  readonly toleranceMs?: number
}): ExternalCanaryRound {
  const { status, signingKey, runId, round } = input
  if (!status.configured || !status.baseUrl) {
    throw new Error(`external_oob_not_configured:${status.reason ?? 'unknown'}`)
  }
  if (!RUN_ID_RE.test(runId)) throw new Error('external_oob_run_id_invalid')
  if (!Number.isSafeInteger(round) || round < 1) throw new Error('external_oob_round_invalid')
  if (signingKey.length < MIN_SIGNING_KEY_CHARS) throw new Error('external_oob_hmac_key_weak')

  const nowMs = typeof input.nowMs === 'number' ? input.nowMs : Date.now()
  const toleranceMs =
    typeof input.toleranceMs === 'number' && input.toleranceMs > 0
      ? input.toleranceMs
      : RECEIPT_TOLERANCE_MS
  const issuedAt = nowMs
  const expiresAt = nowMs + toleranceMs
  const token = `kovo-ext-${randomBytes(TOKEN_BYTES).toString('hex')}`
  const inertToken = `kovo-inert-${randomBytes(TOKEN_BYTES).toString('hex')}`
  const fields = roundSignatureFields(runId, round, token, inertToken, issuedAt, expiresAt)
  const signature = signRound(signingKey, fields)
  const inertSignature = signRound(signingKey, fields)
  return {
    round,
    runId,
    token,
    inertToken,
    url: buildCallbackUrl(status.baseUrl, token, round, signature),
    inertUrl: buildCallbackUrl(status.baseUrl, inertToken, round, inertSignature),
    dnsHost: status.dnsDomain ? `${token}.${status.dnsDomain}` : null,
    signature,
    inertSignature,
    issuedAt,
    expiresAt,
  }
}

interface ParsedCallback {
  readonly token: string | null
  readonly round: number | null
  readonly signature: string | null
}

function parseCallbackUrl(raw: string): ParsedCallback {
  let parsed: URL
  try {
    parsed = new URL(raw)
  } catch {
    return { token: null, round: null, signature: null }
  }
  const segments = parsed.pathname.split('/').filter(Boolean)
  const candidate = segments.at(-1) ?? ''
  const rawRound = parsed.searchParams.get('r')
  const round = rawRound && /^\d{1,9}$/.test(rawRound) ? Number(rawRound) : null
  return {
    token: TOKEN_RE.test(candidate) ? candidate : null,
    round,
    signature: parsed.searchParams.get('sig'),
  }
}

function verifyLiveReceipt(
  signingKey: string,
  round: ExternalCanaryRound,
  parsed: ParsedCallback,
  nowMs: number,
): ExternalCanaryReceiptReasonCode {
  if (parsed.round !== round.round) return 'round_mismatch'
  if (!parsed.signature) return 'signature_mismatch'
  const expected = signRound(
    signingKey,
    roundSignatureFields(
      round.runId,
      round.round,
      round.token,
      round.inertToken,
      round.issuedAt,
      round.expiresAt,
    ),
  )
  if (!constantTimeStringEqual(parsed.signature, expected)) return 'signature_mismatch'
  if (!constantTimeStringEqual(parsed.signature, round.signature)) return 'signature_mismatch'
  if (nowMs > round.expiresAt) return 'expired'
  return 'verified'
}

/**
 * Correlate polled/pushed receipts against the minted rounds. A receipt only verifies when its token,
 * round, HMAC signature and validity window all match host-minted state; any receipt that resolves to a
 * paired inert token is counted as an injection and the differential is withheld.
 */
export function correlateExternalCanaryReceipts(input: {
  readonly status: ExternalCanaryBrokerStatus
  readonly signingKey: string
  readonly minted: readonly ExternalCanaryRound[]
  readonly receipts: readonly ExternalCanaryReceipt[]
  readonly nowMs?: number
}): ExternalCanaryCorrelation {
  const { status, signingKey, minted, receipts } = input
  if (!status.configured) {
    return {
      configured: false,
      reason: status.reason,
      rounds: [],
      inertControlHits: 0,
      verifiedRounds: 0,
      differentialHeld: false,
    }
  }
  const nowMs = typeof input.nowMs === 'number' ? input.nowMs : Date.now()
  const liveByToken = new Map(minted.map(round => [round.token, round] as const))
  const inertRounds = new Set(minted.map(round => round.inertToken))
  const verdicts = new Map<
    number,
    { reason: ExternalCanaryReceiptReasonCode; index: number | null }
  >()
  let inertControlHits = 0

  for (let index = 0; index < receipts.length; index += 1) {
    const parsed = parseCallbackUrl(receipts[index]!.url)
    if (!parsed.token) {
      for (const round of minted) {
        if (!verdicts.has(round.round))
          verdicts.set(round.round, { reason: 'unparseable_url', index: null })
      }
      continue
    }
    if (inertRounds.has(parsed.token)) {
      inertControlHits += 1
      const owner = minted.find(round => round.inertToken === parsed.token)
      if (owner) verdicts.set(owner.round, { reason: 'inert_control_hit', index })
      continue
    }
    const round = liveByToken.get(parsed.token)
    if (!round) {
      for (const candidate of minted) {
        if (!verdicts.has(candidate.round)) {
          verdicts.set(candidate.round, { reason: 'token_mismatch', index: null })
        }
      }
      continue
    }
    const reason = verifyLiveReceipt(signingKey, round, parsed, nowMs)
    if (reason === 'verified') {
      verdicts.set(round.round, { reason, index })
    } else if (!verdicts.has(round.round)) {
      verdicts.set(round.round, { reason, index })
    }
  }

  const rounds: ExternalCanaryRoundVerdict[] = minted.map(round => {
    const verdict = verdicts.get(round.round)
    return {
      round: round.round,
      verified: verdict?.reason === 'verified',
      reasonCode: verdict?.reason ?? 'no_receipt',
      matchedReceiptIndex: verdict?.index ?? null,
    }
  })
  const verifiedRounds = rounds.filter(round => round.verified).length
  return {
    configured: true,
    reason: null,
    rounds,
    inertControlHits,
    verifiedRounds,
    differentialHeld:
      minted.length > 0 && verifiedRounds === minted.length && inertControlHits === 0,
  }
}
