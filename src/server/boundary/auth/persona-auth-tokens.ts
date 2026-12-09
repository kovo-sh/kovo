/**
 * Persona-auth credential primitives shared by every login strategy: JWT / TOTP / bearer-token decoding,
 * and credential-response hygiene (CAPTCHA/MFA abort guard, unexpected-redirect refusal, secret-safe error text).
 */

import { PersonaAuthError } from './persona-auth-types.ts'
import { createHmac } from 'node:crypto'
import { redact } from '../../redact.ts'

export const CAPTCHA_PATTERN =
  /challenges\.cloudflare\.com|cf-turnstile|turnstile|captcha_invalid|captcha_missing|captcha_failed|captcha_required|recaptcha|hcaptcha|arkoselabs|funcaptcha|bot_detected|anti[_-]?bot|verify you are human|complete the captcha/i
const MFA_PATTERN =
  /needs_second_factor|second_factor|mfa_required|two_factor|totp_required|multi[- ]?factor/i

export function captchaAbortMessage(target: string): string {
  return `Authentication aborted: CAPTCHA / Cloudflare Turnstile challenge detected on ${target}. Kovo never bypasses CAPTCHA or anti-bot challenges — use a Session Cookie / Bearer persona or disable CAPTCHA for dedicated test accounts.`
}

export function decodeJwtPayload(
  jwt: string,
): { exp?: number; iat?: number; sub?: string; sid?: string } | null {
  try {
    const [, payloadSegment] = jwt.split('.')
    if (payloadSegment === undefined) return null
    const b64 = payloadSegment.replace(/-/g, '+').replace(/_/g, '/')
    const pad = b64.length % 4 === 0 ? '' : '='.repeat(4 - (b64.length % 4))
    const decoded = Buffer.from(b64 + pad, 'base64').toString('utf8')
    const parsed = JSON.parse(decoded) as Record<string, unknown>
    return {
      ...(typeof parsed.exp === 'number' ? { exp: parsed.exp } : {}),
      ...(typeof parsed.iat === 'number' ? { iat: parsed.iat } : {}),
      ...(typeof parsed.sub === 'string' ? { sub: parsed.sub } : {}),
      ...(typeof parsed.sid === 'string' ? { sid: parsed.sid } : {}),
    }
  } catch {
    return null
  }
}

export function getJsonPath(obj: unknown, path: string): string | null {
  const parts = path
    .split('.')
    .map(s => s.trim())
    .filter(Boolean)
  let cur: unknown = obj
  for (const part of parts) {
    if (!cur || typeof cur !== 'object' || !(part in (cur as Record<string, unknown>))) {
      return null
    }
    cur = (cur as Record<string, unknown>)[part]
  }
  return typeof cur === 'string' && cur.trim() ? cur.trim() : null
}

export function sanitizeErrorText(text: string, secrets: readonly string[]): string {
  const named = secrets
    .filter(s => s.length >= 4)
    .map(value => ({ value, placeholder: '[redacted]' }))
  return redact(text, named).slice(0, 320)
}

const BENIGN_MFA_SCHEMA_FIELD_RE =
  /"[a-z0-9_]*(?:second_factor|two_factor|mfa)[a-z0-9_]*"\s*:\s*(?:false|null|\[\s*\])/gi

/** `mfaAbortMessage` renders the operator-facing MFA copy owned by the `persona-auth.ts` facade. */
export function checkResponseForCaptchaOrMfa(
  text: string,
  target: string,
  email: string,
  mfaAbortMessage: (email: string) => string,
): void {
  if (CAPTCHA_PATTERN.test(text)) {
    throw new PersonaAuthError('CAPTCHA_DETECTED', captchaAbortMessage(target))
  }
  const mfaScanText = text.replace(BENIGN_MFA_SCHEMA_FIELD_RE, '')
  if (MFA_PATTERN.test(mfaScanText)) {
    throw new PersonaAuthError('MFA_REQUIRED', mfaAbortMessage(email))
  }
}

/** RFC 6238 TOTP over HMAC-SHA1 (6 digits / 30 s by default). */
export function generateTotp(
  seed: string,
  options: { digits?: number; period?: number; atMs?: number } = {},
): string {
  const normalized = normalizeTotpSeed(seed)
  if (!normalized) throw new PersonaAuthError('AUTH_FAILED', 'TOTP seed is not valid base32.')
  const digits = options.digits ?? 6
  const period = options.period ?? 30
  const counter = Math.floor((options.atMs ?? Date.now()) / 1000 / period)
  const message = Buffer.alloc(8)
  message.writeUInt32BE(Math.floor(counter / 2 ** 32), 0)
  message.writeUInt32BE(counter >>> 0, 4)
  const digest = createHmac('sha1', normalized).update(message).digest()
  // RFC 4226 dynamic truncation: 31-bit big-endian word at the low-nibble offset of the last byte.
  const offset = digest.readUInt8(digest.length - 1) & 0x0f
  const binary = digest.readUInt32BE(offset) & 0x7fffffff
  return String(binary % 10 ** digits).padStart(digits, '0')
}

/** Accepts raw base32 or an `otpauth://totp/...?secret=...` URI. */
export function normalizeTotpSeed(seed: string): Buffer | null {
  const raw = seed.trim()
  if (!raw) return null
  let secret = raw
  if (/^otpauth:\/\//i.test(raw)) {
    try {
      const url = new URL(raw)
      secret = url.searchParams.get('secret') ?? ''
    } catch {
      return null
    }
  }
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
  const cleaned = secret.replace(/[\s-]/g, '').replace(/=+$/, '').toUpperCase()
  if (!cleaned || /[^A-Z2-7]/.test(cleaned)) return null
  let bits = 0
  let value = 0
  const bytes: number[] = []
  for (const char of cleaned) {
    value = (value << 5) | alphabet.indexOf(char)
    bits += 5
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff)
      bits -= 8
    }
  }
  return bytes.length ? Buffer.from(bytes) : null
}

export function extractBearerToken(headerValue: string | null): string | null {
  // RFC 6750 allows opaque credentials as well as JWTs.
  return /^Bearer +([A-Za-z0-9._~+\/-]+=*)$/i.exec(headerValue?.trim() ?? '')?.[1] ?? null
}

export function rejectUnexpectedRedirect(res: Response, label: string): void {
  if (res.status >= 300 && res.status < 400) {
    const location = res.headers.get('location') ?? ''
    throw new PersonaAuthError(
      'AUTH_FAILED',
      `${label} returned an unexpected ${res.status} redirect${location ? ` to ${location.slice(0, 200)}` : ''}; Kovo never replays credentials across redirects.`,
    )
  }
}

export function decodeJwtPayloadObject(jwt: string): Record<string, unknown> | null {
  try {
    const [, payloadSegment] = jwt.split('.')
    if (payloadSegment === undefined) return null
    const b64 = payloadSegment.replace(/-/g, '+').replace(/_/g, '/')
    const pad = b64.length % 4 === 0 ? '' : '='.repeat(4 - (b64.length % 4))
    const parsed = JSON.parse(Buffer.from(b64 + pad, 'base64').toString('utf8')) as unknown
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null
  } catch {
    return null
  }
}

export function isJwtTokenCharCode(code: number): boolean {
  return (
    (code >= 48 && code <= 57) || // 0-9
    (code >= 65 && code <= 90) || // A-Z
    (code >= 97 && code <= 122) || // a-z
    code === 45 || // -
    code === 95 || // _
    code === 46 // .
  )
}
