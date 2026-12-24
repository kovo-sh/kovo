import { parseTotpSeed, totpCodeOf, totpStepAt } from '../../src/server/boundary/auth/totp.ts'

/** The code an app that enrolled `seed` expects at `atMs`. */
export function totpCodeAt(seed: string, atMs: number): string {
  const factor = parseTotpSeed(seed)
  if (factor === null) throw new Error('unusable TOTP seed')
  return totpCodeOf(factor, totpStepAt(factor, atMs))
}
