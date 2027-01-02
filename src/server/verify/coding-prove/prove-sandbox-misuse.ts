/**
 * `ProveSandboxApiMisuseError` (`layer: verify`): the `kovo.*` call-shape error, plus the host-error mirror registry that
 * lets host `instanceof` see through realm mirrors (`prove-sandbox-realm-membrane.ts`). Re-exported by `prove-sandbox-api.ts`.
 */
import type { ProveSandboxMisuseCode } from '../leads/reject-lattice.ts'
import type { PhaseAttributionGapFacts } from './prove-reject-facts-types.ts'

/** Mirrors of host errors handed into the VM realm (mirror -> original). `instanceof` on a host error class sees
 *  through its mirror, so host classification of a script-thrown/rejected host error survives the realm membrane. */
export const HOST_ERROR_OF_MIRROR = new WeakMap<object, unknown>()

export function seeThroughHasInstance(this: unknown, value: unknown): boolean {
  const original =
    value !== null && typeof value === 'object' ? HOST_ERROR_OF_MIRROR.get(value) : undefined
  return Function.prototype[Symbol.hasInstance].call(this, original ?? value)
}

/** A `kovo.*` call-shape error; the host maps it to its `reasonCode` (default `sandbox_api_misuse`). */
export class ProveSandboxApiMisuseError extends TypeError {
  static override [Symbol.hasInstance](value: unknown): boolean {
    return seeThroughHasInstance.call(this, value)
  }
  readonly reasonCode: ProveSandboxMisuseCode
  /** Private, so the script's mirror never copies it ({@link phaseAttributionFactsOf}). */
  readonly #phaseGap: PhaseAttributionGapFacts | null
  constructor(
    problem: string,
    usage: string,
    reasonCode: ProveSandboxMisuseCode = 'sandbox_api_misuse',
    phaseGap: PhaseAttributionGapFacts | null = null,
  ) {
    super(`${problem}. Usage: ${usage}`)
    this.name = 'ProveSandboxApiMisuseError'
    this.reasonCode = reasonCode
    this.#phaseGap = phaseGap
  }
  /** The causal slot resolver's typed refusal of a phase (`null`: any other misuse). */
  get phaseGap(): PhaseAttributionGapFacts | null {
    return this.#phaseGap
  }
}

/**
 * The phase refusal behind a script-thrown value, read off the host's own error: the mirror the script holds has none, and
 * a value the host never threw has none, whatever it looks like.
 */
export function phaseAttributionFactsOf(err: object): PhaseAttributionGapFacts | undefined {
  const host = HOST_ERROR_OF_MIRROR.get(err)
  return host instanceof ProveSandboxApiMisuseError ? (host.phaseGap ?? undefined) : undefined
}

export function isPrimitive(v: unknown): v is string | number | boolean | bigint {
  return ['string', 'number', 'boolean', 'bigint'].includes(typeof v)
}
