/**
 * The seam bridge's structured broker refusal (`{ ok: false, error, reasonCode, origin }`), thrown by `broker.send`
 * when the run's ONE broker transport (or the bridge's persona gate) refuses a request before / instead of a wire
 * write. Engines classify it structurally (`readBrokerRefusalCode`): a closed code enum, never message matching.
 */

/** Closed refusal code enum: every code the bridge can throw. */
export const SEAM_BROKER_REFUSAL_CODES = [
  'BROKER_DENIED',
  'BROKER_CIRCUIT_OPEN',
  'PRINCIPAL_SCOPE_DENIED',
  'UNKNOWN_PERSONA',
  'SKIP_ORIGIN_UNSUPPORTED',
] as const
export type SeamBrokerRefusalCode = (typeof SEAM_BROKER_REFUSAL_CODES)[number]

export class SeamBrokerRefusal extends Error {
  readonly ok = false
  readonly error: SeamBrokerRefusalCode
  readonly reasonCode: string | null
  readonly origin: string
  constructor(
    error: SeamBrokerRefusalCode,
    origin: string,
    reasonCode: string | null,
    cause?: unknown,
    detail?: string,
  ) {
    super(
      `${error}${reasonCode ? ` (${reasonCode})` : ''}: ${origin}${detail ? ` — ${detail}` : ''}`,
      cause === undefined ? undefined : { cause },
    )
    this.name = 'SeamBrokerRefusal'
    this.error = error
    this.reasonCode = reasonCode
    this.origin = origin
  }
}

/** The refusal code of a structured broker refusal (`ok === false` + a closed-enum `error`), else `null`. */
export function readBrokerRefusalCode(err: unknown): SeamBrokerRefusalCode | null {
  if (typeof err !== 'object' || err === null) return null
  const { ok, error } = err as { ok?: unknown; error?: unknown }
  if (ok !== false) return null
  return SEAM_BROKER_REFUSAL_CODES.find(code => code === error) ?? null
}
