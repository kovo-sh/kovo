/**
 * Host custody of a persona's enrolled second factor (`layer: boundary`): the one place a `totpSeed` becomes a step-up
 * code. `kovo.mint('stepUpFactor', { persona })` hands a proof script an opaque handle; the host calls
 * `dispatchFactorCode` when the handle's hop is prepared, so the seed never leaves this module's callers' vault record
 * and no code is computed (or goes stale) before its send.
 *
 *  - `derived`: the RFC 6238 code of the persona's enrolled seed, exactly as its browser login types it;
 *  - `decoy`: a uniformly drawn code of the same format that is no valid code of the seed in any time step near now.
 *
 * A persona without a usable enrolled seed has no factor (`null`): the caller fails closed.
 */
import { randomInt } from 'node:crypto'
import { personaTotpSeed } from '../custody/vault-persona-slots.ts'
import type { ResolvedPersona } from '../custody/vault-types.ts'
import { generateTotp, normalizeTotpSeed } from './persona-auth-login.ts'

/** Which code a `stepUpFactor` handle puts on the wire: the enrolled factor's own, or a same-format wrong one. */
export type FactorValidity = 'derived' | 'decoy'

/** RFC 6238 time step of `generateTotp`'s default period. */
const TOTP_STEP_MS = 30_000
/** Steps either side of now a decoy must miss: far wider than the one-step drift RFC 6238 §5.2 recommends accepting. */
const DECOY_DRIFT_STEPS = 10

/** Every code of `seed` a drift-tolerant verifier could accept around `atMs`. */
function codesNear(seed: string, atMs: number): ReadonlySet<string> {
  return new Set(
    Array.from({ length: 2 * DECOY_DRIFT_STEPS + 1 }, (_, i) =>
      generateTotp(seed, { atMs: Math.max(0, atMs + (i - DECOY_DRIFT_STEPS) * TOTP_STEP_MS) }),
    ),
  )
}

/** The code `persona`'s enrolled factor puts on the wire at `atMs`, `null` when the host holds no usable factor. */
export function dispatchFactorCode(
  persona: ResolvedPersona,
  validity: FactorValidity,
  atMs: number,
): string | null {
  const seed = personaTotpSeed(persona)
  if (seed === null || normalizeTotpSeed(seed) === null) return null
  const derived = generateTotp(seed, { atMs })
  if (validity === 'derived') return derived
  const valid = codesNear(seed, atMs)
  for (;;) {
    const decoy = String(randomInt(10 ** derived.length)).padStart(derived.length, '0')
    if (!valid.has(decoy)) return decoy
  }
}
