import { canaryTokensOf, uniformCanaryBits } from './db-row-diff-parties.ts'

/**
 * `token`'s ONE honest host draw (`uniformCanaryBits`): the token itself, or its only >= 127-bit lowercase-hex run (a
 * formatted `kovo_tc_<hex>` mint lays its draw out as one run); `null`: none, or two.
 */
export function hostDraw(token: string): string | null {
  if (uniformCanaryBits(token) !== null) return token
  const draws = canaryTokensOf(token)
  return draws.length === 1 ? draws[0]! : null
}
