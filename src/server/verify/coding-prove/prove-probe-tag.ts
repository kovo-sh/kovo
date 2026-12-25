/**
 * Fail-fast `ambiguous_probe_tag`: a proof round's settlement probe is the ONE exchange tagged `role: 'probe'`. When a
 * script tags several, settlement never silently picks the first; it rejects with a structured code naming the
 * conflicting steps (1-based, numbered like the rejection `trace`), so the worker re-tags exactly one decisive step.
 */

export const AMBIGUOUS_PROBE_TAG_CODE = 'ambiguous_probe_tag'

/** Two or more exchanges of one round carry `role: 'probe'` (1-based step indices). */
export interface AmbiguousProbeTag {
  readonly kind: typeof AMBIGUOUS_PROBE_TAG_CODE
  readonly steps: readonly number[]
}

/** The conflicting `probe`-tagged steps, or `null` when at most one exchange carries the tag. */
export function ambiguousProbeTagOf(
  exchanges: readonly { readonly roleTag?: string | undefined }[],
): AmbiguousProbeTag | null {
  const steps = exchanges.flatMap((e, i) => (e.roleTag === 'probe' ? [i + 1] : []))
  return steps.length > 1 ? { kind: AMBIGUOUS_PROBE_TAG_CODE, steps } : null
}

/** Telemetry of a consumer that failed closed on an ambiguous {@link ProbeSlot}. */
export const AMBIGUOUS_PROBE_SLOT_COUNTER = 'coding_prove.probe_slot.ambiguous'

/** A round's probe slot by arity: a consumer names what `ambiguous` means for it, never the first match. */
export type ProbeSlot<E> =
  | { readonly kind: 'none' }
  | { readonly kind: 'one'; readonly probe: E }
  | { readonly kind: 'ambiguous'; readonly tag: AmbiguousProbeTag }

export function probeSlotOf<E extends { readonly roleTag?: string | undefined }>(
  exchanges: readonly E[],
): ProbeSlot<E> {
  const tag = ambiguousProbeTagOf(exchanges)
  if (tag !== null) return { kind: 'ambiguous', tag }
  const [probe] = exchanges.filter(e => e.roleTag === 'probe')
  return probe === undefined ? { kind: 'none' } : { kind: 'one', probe }
}

/** Structured settlement rejection for an {@link AmbiguousProbeTag}. */
export function ambiguousProbeTagRejection(
  ambiguous: AmbiguousProbeTag,
  pathTemplate: string | undefined,
): {
  readonly confirmed: false
  readonly pathTemplate: string | undefined
  readonly failedStage: string
  readonly reasonCode: string
  readonly hint: string
} {
  const steps = ambiguous.steps.map(n => `#${n}`).join(', ')
  return {
    confirmed: false,
    pathTemplate,
    failedStage: AMBIGUOUS_PROBE_TAG_CODE,
    reasonCode: AMBIGUOUS_PROBE_TAG_CODE,
    hint:
      `${AMBIGUOUS_PROBE_TAG_CODE}: steps ${steps} all fill the probe slot. Bind exactly ONE decisive exchange ` +
      'as the probe (one kovo.prove call, one kovo.diff probe arm or kovo.bind({ probe: res })); prove another ' +
      'candidate in its own script, and leave setup / session-liveness steps ' +
      'unbound (or bind them to their own slot).',
  }
}
