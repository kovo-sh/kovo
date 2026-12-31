/** Kovo Pro license keys signed by a throwaway key pair; pass `licensePublicKeys` where the pinned keys go. */
import { generateKeyPairSync, sign } from 'node:crypto'
import type { KeyObject } from 'node:crypto'
import { HARDENED_NODE_FLAGS } from './kovo-server.ts'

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

/**
 * `spawnKovoServer` options for a server with an active license for `features`. Without `team_auth` the bootstrap link
 * still signs the local owner in.
 */
export function licensedServer(features: readonly string[]) {
  const preload = new URL('./license-signing-key-preload.ts', import.meta.url)
  preload.searchParams.set('spki', licensePublicKeys.k1)
  return {
    nodeArgs: [...HARDENED_NODE_FLAGS, '--import', preload.href],
    env: { KOVO_LICENSE_KEY: mintLicense(Math.floor(Date.now() / 1000), { features }) },
  }
}
