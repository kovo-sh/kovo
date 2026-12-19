/**
 * QA-03AAD72E4 Ask 2a (R3-05): the typed pre-mutation baseline. A baseline read whose state the host could not
 * fingerprint (an empty, cut or unserializable body) is an `absent` observation, never a `null` that an
 * `includes` test silently reads as "differs from the readback". The one delta fold below is exhaustive and fails
 * closed: an absent readback state or an absent baseline state never counts as a non-zero persisted delta.
 *
 * Pure and synchronous: no imports, I/O, clocks, randomness, or module-level mutable state.
 */

/** One host observation of a state slice: its value, or why the host holds none (`absent` never equals anything). */
export type ObservedOrAbsentBaseline<T> =
  | { readonly kind: 'observed'; readonly value: T }
  | { readonly kind: 'absent'; readonly reason: string }

/**
 * Persisted delta of a post-mutation readback against every pre-mutation baseline of the same read:
 *
 * - `zero`: an observed baseline equals the readback (the veto; it wins over every other baseline).
 * - `unproven`: the readback state, or any baseline state, is absent, so no delta is observable (fail closed).
 * - `no_baseline`: no pre-mutation read of the same route exists; no delta is claimed either way.
 * - `nonzero`: every baseline is observed and differs from the observed readback.
 */
export type PersistedDelta =
  | { readonly kind: 'zero' }
  | { readonly kind: 'nonzero' }
  | { readonly kind: 'no_baseline' }
  | { readonly kind: 'unproven'; readonly reason: string }

/** Lift a nullable host reading into the ADT: `null` / `undefined` is an `absent` observation carrying `reason`. */
export function observedOrAbsent<T>(
  value: T | null | undefined,
  reason: string,
): ObservedOrAbsentBaseline<T> {
  return value === null || value === undefined
    ? { kind: 'absent', reason }
    : { kind: 'observed', value }
}

/** The fail-closed delta fold (see {@link PersistedDelta}); values compare by `Object.is`. */
export function persistedDeltaOf<T>(
  readback: ObservedOrAbsentBaseline<T>,
  baselines: readonly ObservedOrAbsentBaseline<T>[],
): PersistedDelta {
  if (readback.kind === 'absent') return { kind: 'unproven', reason: readback.reason }
  let absent: string | null = null
  for (const b of baselines) {
    switch (b.kind) {
      case 'observed':
        if (Object.is(b.value, readback.value)) return { kind: 'zero' }
        break
      case 'absent':
        absent ??= b.reason
        break
      default:
        return unreachable(b)
    }
  }
  if (absent !== null) return { kind: 'unproven', reason: absent }
  return baselines.length === 0 ? { kind: 'no_baseline' } : { kind: 'nonzero' }
}

function unreachable(x: never): never {
  throw new TypeError(`typed-baseline: unhandled baseline ${JSON.stringify(x)}`)
}

/**
 * QA-55351BC6B-ABSENT-BASELINE: one host reading of a numeric operand. Only a finite number `>= 0` is `observed`;
 * `undefined` / `null` / NaN / ±Infinity / negative / non-number input is `absent` (never defaulted to `0`).
 */
export function observedFiniteNonNeg(
  value: unknown,
  reason: string,
): ObservedOrAbsentBaseline<number> {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0
    ? { kind: 'observed', value }
    : { kind: 'absent', reason }
}

/** A numeric delta between two host readings: `observed` only when both endpoints are observed (fail closed). */
export type ObservedNumericDelta =
  | {
      readonly kind: 'observed'
      readonly before: number
      readonly after: number
      readonly delta: number
    }
  | { readonly kind: 'unproven'; readonly reason: string }

/** `after - before` over two observed readings; an absent endpoint (baseline first) makes the delta `unproven`. */
export function observedNumericDelta(
  baseline: ObservedOrAbsentBaseline<number>,
  after: ObservedOrAbsentBaseline<number>,
): ObservedNumericDelta {
  if (baseline.kind === 'absent') return { kind: 'unproven', reason: baseline.reason }
  if (after.kind === 'absent') return { kind: 'unproven', reason: after.reason }
  return {
    kind: 'observed',
    before: baseline.value,
    after: after.value,
    delta: after.value - baseline.value,
  }
}

/** Why a readback observation is absent, one reason per failed obligation. */
export interface ReadbackObservationReasons {
  readonly missing: string
  readonly notRead: string
  readonly unbound: string
  readonly unreadable: string
}

/**
 * A readback is an observation of state only when it is present, a state-read operation, bound to the measured
 * target/origin, and carries a readable value; each failed obligation is `absent` with its own reason (in that order).
 */
export function observedReadbackObservation<E, T>(
  entry: E | undefined,
  isRead: (entry: E) => boolean,
  isBound: (entry: E) => boolean,
  readValue: (entry: E) => T | null | undefined,
  reasons: ReadbackObservationReasons,
): ObservedOrAbsentBaseline<T> {
  if (entry === undefined) return { kind: 'absent', reason: reasons.missing }
  if (!isRead(entry)) return { kind: 'absent', reason: reasons.notRead }
  if (!isBound(entry)) return { kind: 'absent', reason: reasons.unbound }
  return observedOrAbsent(readValue(entry), reasons.unreadable)
}
