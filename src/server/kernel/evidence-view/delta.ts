/**
 * C95 K2-W0-A: field-projected observed delta over sealed `EvidenceEvent`s (extracted from the seal's `bind` delta
 * dimension). Pure, sync, zero-I/O; it reads only events and the seal's custody port, never a raw exchange.
 *
 * `delta` binds when the citation is a readback strictly after the claim, the baseline the same read strictly before
 * it, on the claim's object, and the two complete 2xx JSON states differ. Order is host custody order (unstamped or
 * cross-epoch arms are unobserved). The comparison normalization adopts `ir/types-delta.ts` with the regex debt arm
 * banned by type: only `exact` or an observed self-churn mask (`c v v c`) is representable.
 *
 * `c v v c`: two control reads of the readback's own read operation on another object bracket principal_b's baseline
 * (`v`) and readback (`v`). Every JSON leaf path the control changed across that window churns without any write; it
 * is masked from both principal_b states before comparing. Masking only ever turns `changed` into `unchanged`, so it can
 * never mint a delta the exact comparison would not; a supplied but unbound control fails closed (never exact).
 */
import type { DeltaNormalization } from '../ir/types-delta.ts'
import type { EventPayload, EvidenceEvent } from './event-types.ts'

/**
 * The delta dimension's unbound reasons (a subset of the binding vocabulary's `EvidenceUnboundReason`; the seal's
 * `bind` assigns them there, so a reason outside that vocabulary cannot compile).
 */
export type DeltaUnboundReason = 'absent_baseline_delta' | 'unobserved_fact' | 'readback_unbound'

/** The delta normalizations the kernel may apply: the `debt_regex` arm is unrepresentable here. */
export type DeltaNormalizationPolicy = Exclude<DeltaNormalization, { readonly kind: 'debt_regex' }>

/** The seal's custody port over its own placed exchanges (every member required: no silent fallback). */
export interface DeltaCustody<P extends object> {
  readonly event: (p: P) => EvidenceEvent
  /** `a` strictly precedes `b` in host custody order (unstamped / cross-epoch = `false`). */
  readonly precedes: (a: P, b: P) => boolean
  /** The two sealed requests name the same impact target. */
  readonly sameImpactTarget: (a: P, b: P) => boolean
  /** Same origin, principal and request header plane: one persona's identical view. */
  readonly sameRead: (a: P, b: P) => boolean
  /** Same normalized http(s) origin. */
  readonly sameOrigin: (a: P, b: P) => boolean
}

/** The self-churn control of one delta (`unobserved` = no control pair: exact comparison). */
export type SelfChurnControl<P extends object> =
  | { readonly kind: 'unobserved' }
  | { readonly kind: 'observed'; readonly first: P; readonly second: P }

export interface DeltaArms<P extends object> {
  readonly claim: P
  readonly cite: P
  readonly base: P | null
  readonly churn: SelfChurnControl<P>
}

type JsonState = Extract<EventPayload, { readonly kind: 'json' }>

/** Canonical leaf map of a decoded JSON value: typed path (array index vs key) -> canonical leaf. */
function jsonLeaves(value: unknown): ReadonlyMap<string, string> {
  const out = new Map<string, string>()
  // The value's canonical form exists, so its depth is already bounded by `stableCanonicalJson`'s ceiling.
  const walk = (node: unknown, path: readonly (string | number)[]): void => {
    if (Array.isArray(node)) {
      if (node.length === 0) out.set(JSON.stringify(path), '[]')
      node.forEach((child, i) => walk(child, [...path, i]))
      return
    }
    if (node !== null && typeof node === 'object') {
      const entries = Object.entries(node).filter(([, v]) => v !== undefined)
      if (entries.length === 0) out.set(JSON.stringify(path), '{}')
      for (const [k, v] of entries) walk(v, [...path, k])
      return
    }
    out.set(JSON.stringify(path), JSON.stringify(node === undefined ? null : node))
  }
  walk(value, [])
  return out
}

/** Leaf paths that differ (value or presence) between two observations of one read. */
function churnedPaths(first: JsonState, second: JsonState): readonly string[] {
  const [a, b] = [jsonLeaves(first.value), jsonLeaves(second.value)]
  const paths = new Set([...a.keys(), ...b.keys()])
  return [...paths].filter(p => a.get(p) !== b.get(p)).sort()
}

/** Whether two JSON states differ under one normalization policy. */
function statesDiffer(
  before: JsonState,
  after: JsonState,
  policy: DeltaNormalizationPolicy,
): boolean {
  switch (policy.kind) {
    case 'exact':
      return before.canonical !== after.canonical
    case 'observed_self_churn': {
      const volatile = new Set(policy.volatilePaths)
      const [a, b] = [jsonLeaves(before.value), jsonLeaves(after.value)]
      const paths = new Set([...a.keys(), ...b.keys()])
      return [...paths].some(p => !volatile.has(p) && a.get(p) !== b.get(p))
    }
    default:
      return assertNeverPolicy(policy)
  }
}

function assertNeverPolicy(p: never): never {
  throw new TypeError(`unknown delta normalization ${JSON.stringify(p)}`)
}

const jsonState = (e: EvidenceEvent): JsonState | null =>
  e.payload.kind === 'json' ? e.payload : null

/**
 * The normalization a churn control licenses, or the reason it binds nothing. The control pair is the readback's own
 * read operation and request plane on another object, strictly bracketing baseline -> readback in host order.
 */
function churnPolicy<P extends object>(
  port: DeltaCustody<P>,
  arms: DeltaArms<P> & { readonly base: P },
): DeltaNormalizationPolicy | DeltaUnboundReason {
  const { churn, cite, base, claim } = arms
  if (churn.kind === 'unobserved') return { kind: 'exact' }
  const { first, second } = churn
  if (new Set([first, second, base, claim, cite]).size !== 5) return 'readback_unbound'
  const [ef, es, ec] = [port.event(first), port.event(second), port.event(cite)]
  if (ef.request !== 'recorded' || es.request !== 'recorded') return 'unobserved_fact'
  if (!port.precedes(first, base) || !port.precedes(cite, second)) return 'readback_unbound'
  if (!port.sameRead(first, cite) || !port.sameRead(second, cite)) return 'readback_unbound'
  for (const e of [ef, es]) {
    if (e.operation.kind !== 'decoded' || ec.operation.kind !== 'decoded') return 'readback_unbound'
    if (e.operation.operationKey !== ec.operation.operationKey) return 'readback_unbound'
    if (e.operation.isReadOperation !== true) return 'readback_unbound'
  }
  // The control is one other object: both reads address it, and it is never the victim.
  if (JSON.stringify(ef.address) !== JSON.stringify(es.address)) return 'readback_unbound'
  if (ef.address.kind === 'unaddressed') return 'readback_unbound'
  if (JSON.stringify(ef.address) === JSON.stringify(ec.address)) return 'readback_unbound'
  if (port.sameImpactTarget(first, cite)) return 'readback_unbound'
  const [c1, c2] = [jsonState(ef), jsonState(es)]
  if (c1 === null || c2 === null) return 'unobserved_fact'
  return { kind: 'observed_self_churn', volatilePaths: churnedPaths(c1, c2) }
}

/**
 * The `delta` dimension's first unbound reason (`null` = bound): the citation is a read strictly after the claim,
 * the baseline the same read strictly before it, on the claim's REST resource (a positional non-REST handle stays
 * unbound until its custody premise lands), and the complete 2xx JSON states differ under the control's
 * normalization. Never a refutation.
 */
export function deltaReason<P extends object>(
  port: DeltaCustody<P>,
  arms: DeltaArms<P>,
): DeltaUnboundReason | null {
  const { claim, cite, base } = arms
  if (base === null || base === cite || base === claim) return 'absent_baseline_delta'
  const [eb, ea, ec] = [port.event(base), port.event(claim), port.event(cite)]
  // R3-05: an absent request, a lossy body or an unrecorded header plane is never an empty one.
  if ([eb, ea, ec].some(e => e.request !== 'recorded')) return 'unobserved_fact'
  if (!port.precedes(base, claim)) return 'readback_unbound'
  if (!port.precedes(claim, cite)) return 'readback_unbound'
  if (!port.sameImpactTarget(base, cite)) return 'readback_unbound'
  // R3-05: the baseline is the readback's own read on an earlier clock (same origin, principal and header plane):
  // another persona's, origin's or projection's view of the object differs without any write.
  if (!port.sameRead(base, cite)) return 'readback_unbound'
  const [op, rb] = [ea.operation, ec.operation]
  if (op.kind !== 'decoded' || rb.kind !== 'decoded') return 'readback_unbound'
  if (op.transport !== 'rest' || rb.transport !== 'rest') return 'readback_unbound'
  // A repeated write is its own delta: only a read observes the claim's persisted state.
  if (rb.isReadOperation !== true) return 'readback_unbound'
  if (!port.sameOrigin(claim, cite)) return 'readback_unbound'
  if (ea.address.kind !== 'rest_resource' || ec.address.kind !== 'rest_resource')
    return 'readback_unbound'
  if (ea.address.resourceKey !== ec.address.resourceKey) return 'readback_unbound'
  const [before, after] = [jsonState(eb), jsonState(ec)]
  if (before === null || after === null) return 'unobserved_fact'
  const policy = churnPolicy(port, { ...arms, base })
  if (typeof policy === 'string') return policy
  return statesDiffer(before, after, policy) ? null : 'absent_baseline_delta'
}
