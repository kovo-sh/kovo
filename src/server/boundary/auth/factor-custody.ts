/**
 * Host custody of a persona's enrolled second factor (`layer: boundary`): the one place a `totpSeed` becomes a one-time
 * code, for a browser sign-in (`signInFactorCode`) and for a step-up. `kovo.mint('stepUpFactor', { persona })` hands a
 * proof script an opaque handle; the host asks `dispatchFactorCode` for its code as the handle's hop is sent, so the seed
 * never leaves this module's callers' vault record and no code goes stale before its send.
 *
 *  - `derived`: the RFC 6238 code of the persona's enrolled seed, exactly as its browser login types it;
 *  - `decoy`: a uniformly drawn code of the same format that is no valid code of the seed in any time step near now.
 *
 * A persona without a usable enrolled seed has no factor (`null`): the caller fails closed.
 *
 * A code is one-time (RFC 6238 §5.2): per run and time step, each sender puts a persona's `derived` code on the wire at
 * most once, and nobody sends it after its owner did (sign-ins included). A request in a spent step is refused as
 * `step_spent` with the wait until the next step, never re-sent: a target that refuses replayed codes would answer it
 * with a denial that says nothing about the factor or its sender.
 */
import { randomInt } from 'node:crypto'
import { setTimeout as sleep } from 'node:timers/promises'
import { assertNever } from '../../../shared/run-status.ts'
import { personaTotpSeed } from '../custody/vault-persona-slots.ts'
import type { ResolvedPersona } from '../custody/vault-types.ts'
import { PersonaAuthError } from './persona-auth-types.ts'
import { parseTotpSeed, totpCodeOf, totpStepAt, type TotpFactor } from './totp.ts'

/** Which code a `stepUpFactor` handle puts on the wire: the enrolled factor's own, or a same-format wrong one. */
export type FactorValidity = 'derived' | 'decoy'

/**
 * Who sends a code, i.e. whose request spends its time step:
 *  - `owner`: the factor's own persona, or a request that may sign that persona in (a sign-in, an anonymous script hop);
 *  - `persona`: another persona's session. The target checks the code for that session, so the owner's stays unused;
 *  - `host_control`: the host's own credential-free replay of a request.
 */
export type FactorSender =
  | { readonly kind: 'owner' }
  | { readonly kind: 'persona'; readonly persona: string }
  | { readonly kind: 'host_control' }

export const OWNER_SENDER: FactorSender = Object.freeze({ kind: 'owner' })

/** One request for a code: `draw` spends the time step of a derived code, `peek` only asks whether a draw would do. */
export interface FactorAsk {
  readonly validity: FactorValidity
  readonly sender: FactorSender
  readonly mode: 'peek' | 'draw'
}

/** Steps either side of now a decoy must miss: far wider than the one-step drift RFC 6238 §5.2 recommends accepting. */
const DECOY_DRIFT_STEPS = 10

/** One code request's answer: the code and the end of its time step, or the refusal of a step whose code was sent. */
export type FactorCode =
  | { readonly kind: 'code'; readonly code: string; readonly validUntilMs: number }
  | { readonly kind: 'step_spent'; readonly retryAfterMs: number }

const senderKeyOf = (sender: FactorSender): string => {
  switch (sender.kind) {
    case 'owner':
    case 'host_control':
      return sender.kind
    case 'persona':
      return `persona:${sender.persona}`
    default:
      return assertNever(sender)
  }
}

/**
 * Run -> factor owner -> sender -> the last time step whose derived code it sent. Run-wide, as every worker of a run
 * holds its own clone of the persona record; released with the run (`disposeRunFactorSteps`).
 */
class SpentFactorSteps {
  private readonly byRun = new Map<string, Map<string, Map<string, number>>>()
  /** Whether `sender`, or the owner itself, already sent the owner's code of `step` (or of a later one). */
  isSpent(runId: string, ownerId: string, sender: FactorSender, step: number): boolean {
    const spent = this.byRun.get(runId)?.get(ownerId)
    return [OWNER_SENDER, sender].some(s => (spent?.get(senderKeyOf(s)) ?? -1) >= step)
  }
  spend(runId: string, ownerId: string, sender: FactorSender, step: number): void {
    const owners = this.byRun.get(runId) ?? new Map<string, Map<string, number>>()
    this.byRun.set(runId, owners)
    const spent = owners.get(ownerId) ?? new Map<string, number>()
    owners.set(ownerId, spent)
    spent.set(senderKeyOf(sender), step)
  }
  disposeRun(runId: string): void {
    this.byRun.delete(runId)
  }
}

const SPENT_FACTOR_STEPS = Symbol.for('kovo.spentFactorSteps')

/** The one ledger of this server process, which holds this module twice (`module-copy-brand.ts`). */
function processSpentFactorSteps(): SpentFactorSteps {
  const g = globalThis as Record<symbol, SpentFactorSteps | undefined>
  return (g[SPENT_FACTOR_STEPS] ??= new SpentFactorSteps())
}
const spentFactorSteps = processSpentFactorSteps()

/** Run-scope disposer of the spent steps, registered by the run composition root. */
export function disposeRunFactorSteps(runId: string): void {
  spentFactorSteps.disposeRun(runId)
}

/** The derived code of `factor` at `atMs`, its time step spent by a `draw`; the refusal when it already was. */
function derivedCode(
  runId: string,
  ownerId: string,
  factor: TotpFactor,
  { sender, mode }: Omit<FactorAsk, 'validity'>,
  atMs: number,
): FactorCode {
  const step = totpStepAt(factor, atMs)
  const validUntilMs = (step + 1) * factor.periodMs
  if (spentFactorSteps.isSpent(runId, ownerId, sender, step))
    return { kind: 'step_spent', retryAfterMs: validUntilMs - atMs }
  if (mode === 'draw') spentFactorSteps.spend(runId, ownerId, sender, step)
  return { kind: 'code', code: totpCodeOf(factor, step), validUntilMs }
}

/** A code of `factor`'s format that no drift-tolerant verifier could accept around `atMs`; it spends nothing. */
function decoyCode(factor: TotpFactor, atMs: number): FactorCode {
  const now = totpStepAt(factor, atMs)
  const valid = new Set(
    Array.from({ length: 2 * DECOY_DRIFT_STEPS + 1 }, (_, i) =>
      totpCodeOf(factor, Math.max(0, now + i - DECOY_DRIFT_STEPS)),
    ),
  )
  for (;;) {
    const code = String(randomInt(10 ** factor.digits)).padStart(factor.digits, '0')
    if (!valid.has(code)) return { kind: 'code', code, validUntilMs: (now + 1) * factor.periodMs }
  }
}

/** The code `ask` puts on the wire of run `runId` at `atMs`, `null` when the host holds no usable factor of `persona`. */
export function dispatchFactorCode(
  runId: string,
  persona: ResolvedPersona,
  ask: FactorAsk,
  atMs: number,
): FactorCode | null {
  const seed = personaTotpSeed(persona)
  const factor = seed === null ? null : parseTotpSeed(seed)
  if (factor === null) return null
  return ask.validity === 'derived'
    ? derivedCode(runId, persona.id, factor, ask, atMs)
    : decoyCode(factor, atMs)
}

/** The run a sign-in belongs to; `no_run`: an operator's own sign-in, which shares no spent-step record. */
export type SignInFactorRun =
  | { readonly kind: 'run'; readonly runId: string }
  | { readonly kind: 'no_run' }

/**
 * The code a browser sign-in of persona `ownerId` types. In a run it spends its time step like any step-up code, and
 * waits for the next step (until `signal` aborts) when the run already sent this one's.
 */
export async function signInFactorCode(
  run: SignInFactorRun,
  ownerId: string,
  seed: string,
  signal: AbortSignal | undefined,
): Promise<string> {
  const factor = parseTotpSeed(seed)
  if (factor === null)
    throw new PersonaAuthError('AUTH_FAILED', 'Persona TOTP seed holds no usable factor.')
  if (run.kind === 'no_run') return totpCodeOf(factor, totpStepAt(factor, Date.now()))
  for (;;) {
    const ask = { sender: OWNER_SENDER, mode: 'draw' } as const
    const drawn = derivedCode(run.runId, ownerId, factor, ask, Date.now())
    if (drawn.kind === 'code') return drawn.code
    await sleep(drawn.retryAfterMs, undefined, signal === undefined ? {} : { signal })
  }
}
