/**
 * C78-W0 K1: the proof-obligation IR core (`layer: kernel` k2; pure, sync, zero-regex, zero-wordlist).
 *
 * Three combinators (`need`, `all`, `quiet`; no disjunction) build a spec tree over caller-declared arm / group names,
 * and one evaluator discharges it on a single sealed `EvidenceView`. It is the sole minter of the value-less
 * `ObligationProof` tokens (`src/shared/brands.ts`), and mints each only from the sealed reading that proves it:
 *  - `Before` only from `view.order(a, b) === 'before'` (concurrent, after or unordered fails closed);
 *  - `Same` only from a view-minted `view.bind` result (any miss, self-citation or empty axis fails closed);
 *  - `Whole` only from attested `rawBodyText` in a `complete` response envelope (truncated / absent / lossy fail);
 *  - `Quiet` only when sealed host order places every group member before or after the window on both arms.
 * An arm the context does not name, or an exchange the view never sealed, fails closed. Every leaf is evaluated, so a
 * failure carries the first unmet leaf in declared order (`code`) plus the whole UNSAT core.
 * C85-W0-K0: each constructor fails with exactly its own `ObligationCause` variant (or the shared `arm_unsealed`), and
 * the frozen UNSAT diff derives `nextMove` and the citation role from that cause through one total table each.
 * C95 K2-W0-B causal leaves (each minted only from the sealed reading that proves it):
 *  - `Delta` only from `view.bind(probe, readback, ['delta'], { baseline })` (the wired baseline); an
 *    `observed_self_churn` policy vetoes when a delta binds across its three probe-free reads;
 *  - `NegControl<D>` only from a `bind()` miss CONTRADICTED on exactly `D` (bound, a gap or another dimension fails);
 *  - `Dose` only when exactly `dose` distinct sealed members are placed strictly inside the window on both arms;
 *  - `Premise` only when the premise arm is ordered before the claim, whole, and bound to it along `axis`.
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import type {
  AllNode,
  CausesOf,
  CodesOf,
  KernelCitationRole,
  NeedNode,
  ObligationArmUnsealed,
  ObligationCause,
  ObligationCauseByLeaf,
  ObligationContext,
  ObligationFact,
  ObligationLeaf,
  ObligationLeafNode,
  ObligationNextMoveByCause,
  ObligationNode,
  ObligationResult,
  ObligationUnsat,
  ObligationView,
  ProofOf,
  QuietNode,
  SameAxis,
} from './obligation-types.ts'

/** One leaf obligation; its failure reports `code`. */
export const need = <const L extends ObligationLeaf, const C extends string>(
  leaf: L,
  code: C,
): NeedNode<L, C> => Object.freeze({ op: 'need', leaf, code })

/** Every leaf holds (flat conjunction in declared order). */
export const all = <const N extends readonly ObligationLeafNode[]>(...of: N): AllNode<N> =>
  Object.freeze({ op: 'all', of })

/** No member of `group` may lie in the window `a` -> `b`; its failure reports `code`. */
export const quiet = <
  const A extends string,
  const B extends string,
  const G extends string,
  const C extends string,
>(
  a: A,
  b: B,
  group: G,
  code: C,
): QuietNode<A, B, G, C> => Object.freeze({ op: 'quiet', a, b, group, code })

/** Why one leaf is unmet (before its `code` / tree path are attached). */
interface LeafMiss {
  readonly cause: ObligationCause
  readonly exchangeIds: readonly string[]
  readonly rewitness: readonly string[]
}
interface Unmet extends LeafMiss {
  readonly code: string
  readonly path: readonly number[]
}
interface Resolved {
  readonly id: string
  readonly ref: AttestedExchangeRef
}
interface Pair {
  readonly a: Resolved
  readonly b: Resolved
}

const NOT_NAMED: ObligationFact = Object.freeze({
  kind: 'unobserved',
  suffix: 'exchange_not_in_view',
})

/** C85-W0-K0: the 1:1 cause -> re-witness move row (total and injective, pinned in `obligation-types.ts`). */
const NEXT_MOVE: ObligationNextMoveByCause = Object.freeze({
  arm_unsealed: 'cite_sealed_arm',
  not_before: 'sequence_arms',
  unbound: 'bind_arms',
  not_whole: 'capture_whole_body',
  intruder: 'quiesce_window',
  no_delta: 'witness_delta',
  control_not_contrasted: 'contrast_control',
  dose_mismatch: 'rewitness_dose',
  premise_unmet: 'establish_premise',
})
/** The citation role of each cause: an intruder is an intervening exchange; every other cause cites obligation arms. */
const CITATION_ROLE: { readonly [K in ObligationCause['kind']]: KernelCitationRole } =
  Object.freeze({
    arm_unsealed: 'obligation_arm',
    not_before: 'obligation_arm',
    unbound: 'obligation_arm',
    not_whole: 'obligation_arm',
    intruder: 'intervening',
    no_delta: 'obligation_arm',
    control_not_contrasted: 'obligation_arm',
    dose_mismatch: 'obligation_arm',
    premise_unmet: 'obligation_arm',
  })

/** The canonical frozen UNSAT diff of one unmet leaf: `nextMove` and the citation role derive from its cause. */
function unsatDiff<C extends string>(
  first: Unmet & { readonly code: C },
  core: readonly C[],
): ObligationUnsat<C> {
  return Object.freeze({
    ok: false,
    code: first.code,
    cause: first.cause,
    citations: Object.freeze({
      exchangeIds: Object.freeze([...first.exchangeIds]),
      scope: 'in_window',
      role: CITATION_ROLE[first.cause.kind],
    }),
    nextMove: NEXT_MOVE[first.cause.kind],
    edit: Object.freeze({
      path: Object.freeze([...first.path]),
      rewitness: Object.freeze([...first.rewitness]),
    }),
    core: Object.freeze([...core]),
  } as const) as ObligationUnsat<C>
}

function unreachable(node: never): never {
  throw new TypeError(`unknown obligation node ${JSON.stringify(node)}`)
}

/** Own (never prototype) entry of a context record: a name the context omits resolves to `undefined`. */
function ownEntry<V>(record: Readonly<Record<string, V>>, name: string): V | undefined {
  return Object.hasOwn(record, name) ? record[name] : undefined
}

/**
 * Discharges `spec` on `view`. Success carries one minted token per leaf (`all` mirrors its children); failure is a
 * typed UNSAT whose `code` is the first unmet leaf in declared order and whose `core` lists every unmet leaf code.
 */
export function evaluateObligationTree<const S extends ObligationNode>(
  spec: S,
  view: ObligationView,
  ctx: ObligationContext<S>,
): ObligationResult<S> {
  const arms: Readonly<Record<string, string>> = ctx.arms
  const groups: Readonly<Record<string, readonly string[]>> = ctx.groups
  const unmet: Unmet[] = []

  const resolve = (arm: string): Resolved | LeafMiss => {
    const id = ownEntry(arms, arm)
    const ref = typeof id === 'string' ? view.ref(id) : NOT_NAMED
    if (typeof id === 'string' && !('kind' in ref)) return { id, ref }
    return {
      cause: { kind: 'arm_unsealed', arm, fact: 'kind' in ref ? ref : NOT_NAMED },
      exchangeIds: typeof id === 'string' ? [id] : [],
      rewitness: [arm],
    }
  }
  const pair = (a: string, b: string): Pair | LeafMiss => {
    const ra = resolve(a)
    if ('cause' in ra) return ra
    const rb = resolve(b)
    return 'cause' in rb ? rb : { a: ra, b: rb }
  }
  const intruder = (
    member: string,
    placement: ObligationCauseByLeaf['quiet']['placement'],
  ): LeafMiss => ({
    cause: { kind: 'intruder', member, placement },
    exchangeIds: [member],
    rewitness: [member],
  })
  /** An arm-citing miss; the cause is the leaf constructor's own (1:1) variant or the shared resolution cause. */
  const armMiss = (
    cause: ObligationCauseByLeaf[ObligationLeaf['kind']] | ObligationArmUnsealed,
    resolved: readonly Resolved[],
    names: readonly string[],
  ): LeafMiss => ({ cause, exchangeIds: resolved.map(r => r.id), rewitness: names })

  /** Every named arm resolved in order (the first unresolved one's miss otherwise). */
  const resolveAll = (names: readonly string[]): readonly Resolved[] | LeafMiss => {
    const out: Resolved[] = []
    for (const name of names) {
      const r = resolve(name)
      if ('cause' in r) return r
      out.push(r)
    }
    return out
  }
  // The three per-reading facets `before` / `whole` / `same` fail with; `premise` reuses them as its own facets.
  const orderFacet = (a: Resolved, b: Resolved): ObligationCauseByLeaf['before'] | null => {
    const relation = view.order(a.ref, b.ref)
    return relation === 'before' ? null : { kind: 'not_before', relation }
  }
  const wholeFacet = (r: Resolved): ObligationCauseByLeaf['whole'] | null => {
    const body = view.rawBodyText(r.ref, 'response'),
      envelope = view.envelope(r.ref)
    if (!('kind' in body) && envelope.kind === 'complete') return null
    return { kind: 'not_whole', envelope: envelope.kind, body: 'kind' in body ? body : 'observed' }
  }
  // `same` / `premise` axes exclude `delta` by type, so a null baseline never hides a delta reading here.
  const bindFacet = (
    claim: Resolved,
    cite: Resolved,
    axis: readonly SameAxis[],
  ): ObligationCauseByLeaf['same'] | null => {
    const bound = view.bind(claim.ref, cite.ref, axis, { baseline: null })
    return 'kind' in bound ? { kind: 'unbound', miss: bound } : null
  }
  /** A delta bound across `probe` -> `readback` on the wired `baseline`; a churn control can only veto it. */
  const checkDelta = (
    leaf: Extract<ObligationLeaf, { readonly kind: 'delta' }>,
  ): LeafMiss | null => {
    const names = [leaf.baseline, leaf.probe, leaf.readback] as const
    const rs = resolveAll(names)
    if ('cause' in rs) return rs
    const [base, probe, readback] = rs as readonly [Resolved, Resolved, Resolved]
    const bound = view.bind(probe.ref, readback.ref, ['delta'], { baseline: base.ref })
    if ('kind' in bound) return armMiss({ kind: 'no_delta', why: bound }, rs, names)
    const churn = leaf.churn
    switch (churn.kind) {
      case 'exact':
        return null
      case 'observed_self_churn': {
        const cs = resolveAll(churn.reads)
        if ('cause' in cs) return cs
        const [c0, c1, c2] = cs as readonly [Resolved, Resolved, Resolved]
        const churned = view.bind(c1.ref, c2.ref, ['delta'], { baseline: c0.ref })
        if ('kind' in churned) return null
        return armMiss({ kind: 'no_delta', why: { kind: 'self_churn' } }, cs, churn.reads)
      }
      default:
        return unreachable(churn)
    }
  }
  /** Exactly `dose` distinct sealed members strictly inside `a` -> `b` (placement and host order agree). */
  const checkCount = (
    leaf: Extract<ObligationLeaf, { readonly kind: 'count' }>,
  ): LeafMiss | null => {
    const p = pair(leaf.a, leaf.b)
    if ('cause' in p) return p
    const members = ownEntry(groups, leaf.group)
    if (members === undefined) {
      const cause: ObligationArmUnsealed = {
        kind: 'arm_unsealed',
        arm: leaf.group,
        fact: NOT_NAMED,
      }
      return armMiss(cause, [p.a, p.b], [leaf.group])
    }
    const seenIds = new Set<string>(),
      seenRefs = new Set<AttestedExchangeRef>()
    let stray: ObligationCauseByLeaf['count']['stray'] = null
    for (const member of members) {
      const ref = view.ref(member)
      const placement =
        'kind' in ref
          ? 'unsealed'
          : seenIds.has(member) || seenRefs.has(ref)
            ? 'duplicate'
            : view.placeIn(ref, { open: p.a.ref, close: p.b.ref })
      const inside =
        placement === 'inside' &&
        !('kind' in ref) &&
        view.order(p.a.ref, ref) === 'before' &&
        view.order(ref, p.b.ref) === 'before'
      if (inside) {
        seenIds.add(member)
        seenRefs.add(ref)
      } else stray ??= { member, placement }
    }
    const dosed = Number.isSafeInteger(leaf.dose) && leaf.dose >= 1
    if (stray === null && dosed && seenIds.size === leaf.dose) return null
    const cause: ObligationCauseByLeaf['count'] = {
      kind: 'dose_mismatch',
      expected: leaf.dose,
      observed: seenIds.size,
      stray,
    }
    return stray === null
      ? armMiss(cause, [p.a, p.b], [leaf.group])
      : { cause, exchangeIds: [stray.member], rewitness: [stray.member] }
  }

  const checkLeaf = (leaf: ObligationLeaf): LeafMiss | null => {
    switch (leaf.kind) {
      case 'before': {
        const p = pair(leaf.a, leaf.b)
        if ('cause' in p) return p
        const cause = orderFacet(p.a, p.b)
        return cause === null ? null : armMiss(cause, [p.a, p.b], [leaf.a, leaf.b])
      }
      case 'same': {
        const p = pair(leaf.a, leaf.b)
        if ('cause' in p) return p
        const cause = bindFacet(p.a, p.b, leaf.axis)
        return cause === null ? null : armMiss(cause, [p.a, p.b], [leaf.a, leaf.b])
      }
      case 'whole': {
        const r = resolve(leaf.a)
        if ('cause' in r) return r
        const cause = wholeFacet(r)
        return cause === null ? null : armMiss(cause, [r], [leaf.a])
      }
      case 'delta':
        return checkDelta(leaf)
      case 'neg_control': {
        const p = pair(leaf.a, leaf.ctrl)
        if ('cause' in p) return p
        const read = view.bind(p.a.ref, p.b.ref, [leaf.dimension], { baseline: null })
        // Only a contradiction ON `dimension` is a control: a gap, a bound reading or another dimension never is.
        if (
          'kind' in read &&
          read.fact.kind === 'contradicted' &&
          read.dimension === leaf.dimension
        )
          return null
        const cause: ObligationCauseByLeaf['neg_control'] = {
          kind: 'control_not_contrasted',
          dimension: leaf.dimension,
          reading: 'kind' in read ? read : { kind: 'bound' },
        }
        return armMiss(cause, [p.a, p.b], [leaf.a, leaf.ctrl])
      }
      case 'count':
        return checkCount(leaf)
      case 'premise': {
        const p = pair(leaf.p, leaf.a)
        if ('cause' in p) return p
        const facet = orderFacet(p.a, p.b) ?? wholeFacet(p.a) ?? bindFacet(p.b, p.a, leaf.axis)
        if (facet === null) return null
        return armMiss({ kind: 'premise_unmet', facet }, [p.a, p.b], [leaf.p, leaf.a])
      }
      default:
        return unreachable(leaf)
    }
  }

  /** Every member placed before both window arms or after both; unsealed, unplaced or straddling: an intruder. */
  const checkQuiet = (node: QuietNode<string, string, string, string>): LeafMiss | null => {
    const p = pair(node.a, node.b)
    if ('cause' in p) return p
    const members = ownEntry(groups, node.group)
    if (members === undefined) {
      const cause: ObligationArmUnsealed = {
        kind: 'arm_unsealed',
        arm: node.group,
        fact: NOT_NAMED,
      }
      return armMiss(cause, [p.a, p.b], [node.group])
    }
    for (const member of members) {
      const ref = view.ref(member)
      if ('kind' in ref) return intruder(member, 'unsealed')
      const placement = view.placeIn(ref, { open: p.a.ref, close: p.b.ref })
      // `foldPlacementForVeto` polarity: only `before` (and before the close) or `after` (and after the open) is outside.
      const side = placement === 'before' ? p.b.ref : p.a.ref
      if ((placement !== 'before' && placement !== 'after') || view.order(ref, side) !== placement)
        return intruder(member, placement)
    }
    return null
  }

  const settle = (miss: LeafMiss | null, code: string, path: readonly number[]): unknown => {
    if (miss === null) return Object.freeze({})
    unmet.push({ ...miss, code, path })
    return null
  }
  const walk = (node: ObligationNode, path: readonly number[]): unknown => {
    switch (node.op) {
      case 'need':
        return settle(checkLeaf(node.leaf), node.code, path)
      case 'quiet':
        return settle(checkQuiet(node), node.code, path)
      case 'all':
        return Object.freeze(node.of.map((child, i) => walk(child, [...path, i])))
      default:
        return unreachable(node)
    }
  }

  const proofs = walk(spec, [])
  const first = unmet[0]
  if (first === undefined) return { ok: true, proofs: proofs as ProofOf<S> }
  // The walk evaluates exactly `S`'s leaves, so every pushed cause is one of `CausesOf<S>` (see `checkLeaf`).
  const diff = unsatDiff(
    first as Unmet & { readonly code: CodesOf<S> },
    unmet.map(u => u.code as CodesOf<S>),
  )
  return diff as ObligationUnsat<CodesOf<S>, CausesOf<S>>
}
