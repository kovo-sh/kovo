/** Kovo Pro license keys signed by a throwaway key pair; pass `licensePublicKeys` where the pinned keys go. */
import { generateKeyPairSync, sign } from 'node:crypto'
import type { KeyObject } from 'node:crypto'

const DAY_SEC = 86_400
const signing = generateKeyPairSync('ed25519')

export const licensePublicKeys = {
  k1: signing.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
}

/** A Pro key with every feature, valid from the day before `nowSec` until 30 days after it. */
export function mintLicense(
  nowSec: number,
  claims: Record<string, unknown> = {},
  key: KeyObject = signing.privateKey,
): string {
  const body = Buffer.from(
    JSON.stringify({
      v: 1,
      kid: 'k1',
      id: 'lic_test',
      org: 'Acme Corp',
      email: 'cto@acme.com',
      plan: 'pro',
      features: ['team_auth', 'audit_log', 'scheduler', 'slack_alerts'],
      iat: nowSec - DAY_SEC,
      exp: nowSec + 30 * DAY_SEC,
      ...claims,
    }),
  ).toString('base64url')
  const signature = sign(null, Buffer.from(`kovo_lic_v1.${body}`), key).toString('base64url')
  return `kovo_lic_v1.${body}.${signature}`
}
