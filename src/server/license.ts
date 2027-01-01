/**
 * Offline Kovo Pro license keys: `kovo_lic_v1.<bodyB64Url>.<signatureB64Url>`, an Ed25519 signature over the UTF-8
 * bytes of `kovo_lic_v1.<bodyB64Url>`. Verification never touches the network.
 *
 * No key configured is open-source mode. A key that does not verify is `invalid`, never open-source mode, so damaging
 * a stored key cannot switch team access control off.
 */
import { createPublicKey, verify } from 'node:crypto'
import { z } from 'zod'
import { readLicenseKeyConfig } from './core/config/index.ts'
import { readStoreSetting, writeStoreSetting } from './storage/repos/telemetry-settings.ts'
import type { StoreSettingsClient } from './storage/repos/telemetry-settings.ts'

const LICENSE_FEATURES = ['team_auth', 'audit_log'] as const
export type LicenseFeature = (typeof LICENSE_FEATURES)[number]
/** Features Kovo no longer has. Keys already issued still name them: such a key stays valid, and the name unlocks nothing. */
const RETIRED_LICENSE_FEATURES = ['scheduler', 'slack_alerts'] as const

const PREFIX = 'kovo_lic_v1'
const LICENSE_SETTING = 'pro_license_key'
const EXPIRY_WARNING_SEC = 7 * 86_400

/**
 * Pinned signing keys by `kid` (SPKI DER, base64). PLACEHOLDER: the private half of this `k1` was discarded when it
 * was generated, so no key verifies against it. Replace the value with the production `k1` from admin.kovo.sh.
 */
const PINNED_PUBLIC_KEYS: Readonly<Record<string, string>> = Object.freeze({
  k1: 'MCowBQYDK2VwAyEAdktOpTwNwO1GP1LDcY6uujr8Mle0ktmrGKOEIqtIfRM=',
})

const claimsSchema = z
  .object({
    v: z.literal(1),
    kid: z.string().min(1),
    id: z.string().min(1),
    org: z.string().trim().min(1),
    email: z.string().min(1),
    plan: z.enum(['pro', 'enterprise']),
    features: z
      .array(z.enum([...LICENSE_FEATURES, ...RETIRED_LICENSE_FEATURES]))
      .transform(named => LICENSE_FEATURES.filter(feature => named.includes(feature))),
    iat: z.number().int().nonnegative(),
    exp: z.number().int().positive(),
  })
  .refine(claims => claims.exp > claims.iat, 'exp must be after iat')
export type LicenseClaims = z.output<typeof claimsSchema>

export type LicenseErrorCode = 'malformed' | 'unknown_kid' | 'bad_signature'
export type LicenseVerification =
  | { readonly kind: 'active'; readonly claims: LicenseClaims; readonly expiringSoon: boolean }
  | { readonly kind: 'expired'; readonly claims: LicenseClaims }
  | { readonly kind: 'invalid'; readonly code: LicenseErrorCode; readonly message: string }
export type LicenseState = { readonly kind: 'oss' } | LicenseVerification

export interface LicenseOptions {
  /** Replaces the pinned signing keys (tests, key rotation drills). */
  readonly publicKeys?: Readonly<Record<string, string>>
  readonly nowSec?: number
}

function invalidMessage(code: LicenseErrorCode): string {
  switch (code) {
    case 'malformed':
      return 'This is not a valid Kovo license key. Paste the whole key, starting with kovo_lic_v1.'
    case 'unknown_kid':
      return 'This version of Kovo does not know the key this license was signed with. Update Kovo and try again.'
    case 'bad_signature':
      return 'This license key’s signature does not match. Paste the key exactly as you received it.'
  }
}

const invalid = (code: LicenseErrorCode): LicenseVerification => ({
  kind: 'invalid',
  code,
  message: invalidMessage(code),
})

/** Canonical unpadded base64url only: a second spelling of the same bytes is refused. */
function decodeBase64Url(text: string): Buffer | null {
  const bytes = Buffer.from(text, 'base64url')
  return bytes.length > 0 && bytes.toString('base64url') === text ? bytes : null
}

function parseClaims(body: Buffer): LicenseClaims | null {
  let json: unknown
  try {
    json = JSON.parse(body.toString('utf8'))
  } catch {
    return null
  }
  return claimsSchema.safeParse(json).data ?? null
}

export function verifyLicenseKey(token: string, options: LicenseOptions = {}): LicenseVerification {
  const [prefix, body, signature, ...rest] = token.trim().split('.')
  if (prefix !== PREFIX || !body || !signature || rest.length > 0) return invalid('malformed')
  const bodyBytes = decodeBase64Url(body)
  const signatureBytes = decodeBase64Url(signature)
  if (!bodyBytes || signatureBytes?.length !== 64) return invalid('malformed')
  const claims = parseClaims(bodyBytes)
  if (!claims) return invalid('malformed')

  const publicKeys = options.publicKeys ?? PINNED_PUBLIC_KEYS
  const spki = Object.hasOwn(publicKeys, claims.kid) ? publicKeys[claims.kid] : undefined
  if (!spki) return invalid('unknown_kid')
  const key = createPublicKey({ key: Buffer.from(spki, 'base64'), format: 'der', type: 'spki' })
  if (key.asymmetricKeyType !== 'ed25519')
    throw new Error(`License signing key ${claims.kid} is not Ed25519.`)
  if (!verify(null, Buffer.from(`${PREFIX}.${body}`, 'utf8'), key, signatureBytes))
    return invalid('bad_signature')

  const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000)
  if (nowSec >= claims.exp) return { kind: 'expired', claims }
  return { kind: 'active', claims, expiringSoon: claims.exp - nowSec <= EXPIRY_WARNING_SEC }
}

/**
 * The workspace's license: the key pasted in Settings and `KOVO_LICENSE_KEY` are both read, and the genuine one that
 * expires last wins, so renewing through either place takes effect.
 */
export function readLicense(db: StoreSettingsClient, options: LicenseOptions = {}): LicenseState {
  const tokens = [readStoreSetting(db, LICENSE_SETTING), readLicenseKeyConfig()]
  const found = tokens.filter(token => !!token).map(token => verifyLicenseKey(token ?? '', options))
  const genuine = found.filter(license => license.kind !== 'invalid')
  return genuine.sort((a, b) => b.claims.exp - a.claims.exp)[0] ?? found[0] ?? { kind: 'oss' }
}

/** Store a pasted key. An invalid key is never stored, and an expired one never replaces a working one. */
export function activateLicense(
  db: StoreSettingsClient,
  token: string,
  options: LicenseOptions = {},
): LicenseVerification {
  const next = verifyLicenseKey(token, options)
  if (next.kind === 'invalid') return next
  if (next.kind === 'expired' && readLicense(db, options).kind === 'active') {
    throw new Error(
      'That license key has already expired. Your current key is still active and was kept.',
    )
  }
  writeStoreSetting(db, LICENSE_SETTING, token.trim())
  return next
}

/** True while an unexpired license unlocks `feature`. */
export function licenseAllows(license: LicenseState, feature: LicenseFeature): boolean {
  return license.kind === 'active' && license.claims.features.includes(feature)
}

/**
 * Whether requests need a signed-in team member. Expiry keeps this on (roles still apply and admins can still sign in),
 * and so does a key that no longer verifies.
 */
export function licenseRequiresTeam(license: LicenseState): boolean {
  switch (license.kind) {
    case 'oss':
      return false
    case 'invalid':
      return true
    case 'active':
    case 'expired':
      return license.claims.features.includes('team_auth')
  }
}
