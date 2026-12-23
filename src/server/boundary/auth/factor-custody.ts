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
 *
 * A code is one-time (RFC 6238 §5.2): a run puts a persona's `derived` code on the wire at most once per time step. A
 * second request in a spent step is refused as `step_spent` with the wait until the next step, never re-sent: a target
 * that refuses replayed codes would answer it with a denial that says nothing about the factor.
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

/** One code request's answer: the code, or the refusal of a time step whose code the run already sent. */
export type FactorCode =
  | { readonly kind: 'code'; readonly code: string }
  | { readonly kind: 'step_spent'; readonly retryAfterMs: number }

/**
 * Run -> persona -> the last time step whose derived code was handed out. Run-wide, as every worker of a run holds its own
 * clone of the persona record; released with the run (`disposeRunFactorSteps`).
 */
class SpentFactorSteps {
  private readonly byRun = new Map<string, Map<string, number>>()
  /** Spend `step` of a run's persona; false when that step (or a later one) is already spent. */
  spend(runId: string, personaId: string, step: number): boolean {
    const spent = this.byRun.get(runId) ?? new Map<string, number>()
    this.byRun.set(runId, spent)
    if ((spent.get(personaId) ?? -1) >= step) return false
    spent.set(personaId, step)
    return true
  }
  disposeRun(runId: string): void {
    this.byRun.delete(runId)
  }
}
const spentFactorSteps = new SpentFactorSteps()

/** Run-scope disposer of the spent steps, registered by the run composition root. */
export function disposeRunFactorSteps(runId: string): void {
  spentFactorSteps.disposeRun(runId)
}

/** Every code of `seed` a drift-tolerant verifier could accept around `atMs`. */
function codesNear(seed: string, atMs: number): ReadonlySet<string> {
  return new Set(
    Array.from({ length: 2 * DECOY_DRIFT_STEPS + 1 }, (_, i) =>
      generateTotp(seed, { atMs: Math.max(0, atMs + (i - DECOY_DRIFT_STEPS) * TOTP_STEP_MS) }),
    ),
  )
}

/**
 * The code `persona`'s enrolled factor puts on the wire of run `runId` at `atMs`, `null` when the host holds no usable
 * factor. A `derived` code spends its time step; a decoy is no code of the factor and spends nothing.
 */
export function dispatchFactorCode(
  runId: string,
  persona: ResolvedPersona,
  validity: FactorValidity,
  atMs: number,
): FactorCode | null {
  const seed = personaTotpSeed(persona)
  if (seed === null || normalizeTotpSeed(seed) === null) return null
  const derived = generateTotp(seed, { atMs })
  if (validity === 'derived') {
    const step = Math.floor(atMs / TOTP_STEP_MS)
    return spentFactorSteps.spend(runId, persona.id, step)
      ? { kind: 'code', code: derived }
      : { kind: 'step_spent', retryAfterMs: (step + 1) * TOTP_STEP_MS - atMs }
  }
  const valid = codesNear(seed, atMs)
  for (;;) {
    const decoy = String(randomInt(10 ** derived.length)).padStart(derived.length, '0')
    if (!valid.has(decoy)) return { kind: 'code', code: decoy }
  }
}
