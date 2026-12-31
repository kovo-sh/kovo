/**
 * RFC 6238 TOTP codes of a persona's enrolled seed (`layer: boundary`): raw base32, or an `otpauth://totp/...` URI whose
 * `digits`, `period` and `algorithm` are honored. A URI naming a value outside that key format has no usable factor
 * (`null`): a code computed with other parameters would read as a wrong one.
 */
import { createHmac } from 'node:crypto'

export interface TotpFactor {
  readonly key: Buffer
  readonly digits: number
  readonly periodMs: number
  readonly hash: 'sha1' | 'sha256' | 'sha512'
}

/** The factor an enrolled seed describes (6 digits / 30 s / SHA-1 unless its URI says otherwise), `null`: unusable. */
export function parseTotpSeed(seed: string): TotpFactor | null {
  const raw = seed.trim()
  // A colon is no base32 character: anything holding one is a URI or unusable.
  if (!raw.includes(':')) return totpFactor(raw, new URLSearchParams())
  const uri = URL.parse(raw)
  return uri?.protocol === 'otpauth:'
    ? totpFactor(uri.searchParams.get('secret') ?? '', uri.searchParams)
    : null
}

function totpFactor(secret: string, params: URLSearchParams): TotpFactor | null {
  const key = decodeBase32(secret)
  const digits = Number(params.get('digits') ?? 6)
  const periodSec = Number(params.get('period') ?? 30)
  const hash = hashOf(params.get('algorithm') ?? 'SHA1')
  if (key === null || hash === null) return null
  if (!Number.isInteger(digits) || digits < 6 || digits > 8) return null
  if (!Number.isSafeInteger(periodSec * 1_000) || !Number.isInteger(periodSec) || periodSec < 1)
    return null
  return { key, digits, periodMs: periodSec * 1_000, hash }
}

/** The HMAC hash of a key URI's `algorithm` value. */
function hashOf(algorithm: string): TotpFactor['hash'] | null {
  switch (algorithm.toUpperCase()) {
    case 'SHA1':
      return 'sha1'
    case 'SHA256':
      return 'sha256'
    case 'SHA512':
      return 'sha512'
    default:
      return null
  }
}

/** The time step of `factor` that `atMs` lies in. */
export const totpStepAt = (factor: TotpFactor, atMs: number): number =>
  Math.floor(atMs / factor.periodMs)

/** The code of `factor` in time step `step`. */
export function totpCodeOf(factor: TotpFactor, step: number): string {
  const message = Buffer.alloc(8)
  message.writeUInt32BE(Math.floor(step / 2 ** 32), 0)
  message.writeUInt32BE(step >>> 0, 4)
  const digest = createHmac(factor.hash, factor.key).update(message).digest()
  // RFC 4226 dynamic truncation: 31-bit big-endian word at the low-nibble offset of the last byte.
  const offset = digest.readUInt8(digest.length - 1) & 0x0f
  const binary = digest.readUInt32BE(offset) & 0x7fffffff
  return String(binary % 10 ** factor.digits).padStart(factor.digits, '0')
}

function decodeBase32(secret: string): Buffer | null {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
  let cleaned = [...secret.toUpperCase()].filter(c => c !== '-' && c.trim() !== '').join('')
  while (cleaned.endsWith('=')) cleaned = cleaned.slice(0, -1)
  if (cleaned === '' || [...cleaned].some(char => !alphabet.includes(char))) return null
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

/** The RFC 6238 default time step. */
export const DEFAULT_TOTP_STEP_MS = 30_000

/** The default time step `atMs` falls in; a code of one step signs in once. */
export const defaultTotpStepAt = (atMs: number): number => Math.floor(atMs / DEFAULT_TOTP_STEP_MS)
