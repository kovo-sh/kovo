/**
 * C78-W2B: the verified repeated terminal transition (`R4-C-4`) on the proof-obligation IR (`layer: kernel` k2).
 *
 * One existing resource, two accepted identical attempts, and three readbacks bracketing them (baseline, mid, after)
 * with an equal-magnitude double effect. The window's temporal order is one obligation tree, never a cited position, a
 * raw `seq` or a clock comparison:
 *  - `REPEAT_ORDER`: `Before` legs `baseline -> first -> mid -> second -> after`, plus `Before(first, second)`, the
 *    distinct-attempt leg: a self-citation, an equal host-order rank (concurrent) or an unsealed arm never orders.
 *  - `WHOLE_READ`: each value readback is attested raw wire text in a complete envelope (a truncated one never diffs).
 * A citation is wholly stamped (the sealed view judges every window), wholly untimed (legacy simulation transcripts:
 * cited order is the only custody, as `host-order.ts` rules for an untimed pair; distinct exchange ids still bind), or
 * mixed / unsealable (a duplicate or empty exchange id): fail closed, since no arm (the refusal control included) may
 * escape host order beside stamped peers. The negative control itself stays `verifyRepeatedTransitionControl`'s (the
 * caller runs it on this finding); this module only holds it to the citation's custody.
 *
 * The double effect must hold (c60-6da250952a): an idempotency job may reverse the duplicate, so a later readable answer
 * to the same read, cited or not, that lost it refutes the transition, unless an accepted write in between explains the
 * change (`confirmReadbackEffect`).
 *
 * Imports only k2 leaves (`primitives`, `support`, the IR types): the impact-step readings and the seal arrive through the one
 * required `RepeatedTransitionReadings` port, so the module never joins the `oracle-invariants` file SCC.
 */
import type { FactExchange } from '../fact-graph/types.ts'
import type { ImpactStep } from '../ir/oracle-invariants-types.ts'
import { all, evaluateObligationTree, need, type ObligationView } from '../primitives/index.ts'
import { readStepJson } from '../support/json-leaves.ts'
import {
  answeredWhole,
  cleanedUpRows,
  type ConfirmedReadbackEffect,
  confirmReadbackEffect,
  exchangesBetween,
  recordedFact,
  statesMove,
  writesCreditedTarget,
} from '../support/write-held.ts'

/**
 * The unique array `value` holds at the flat path `target` (the `flattenJson` grammar: `a.b`, `a[0]`), or `null` when
 * absent, non-array, or ambiguous (colliding paths, e.g. `a.b` vs `a: { b }`). Bounded by `target`, never readback size.
 */
function arrayAt(value: unknown, target: string): readonly unknown[] | null {
  let found: readonly unknown[] | null = null
  let conflict = false
  const walk = (node: unknown, prefix: string): void => {
    if (conflict) return
    if (prefix === target) {
      if (!Array.isArray(node) || found !== null) {
        conflict = true
        return
      }
      found = node
      return
    }
    const into = (child: unknown, path: string): void => {
      if (path.length <= prefix.length || !target.startsWith(path)) return
      const next = target[path.length]
      if (next === undefined || next === '.' || next === '[') walk(child, path)
    }
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i += 1) into(node[i], `${prefix}[${i}]`)
    } else if (node !== null && typeof node === 'object') {
      for (const [k, c] of Object.entries(node)) into(c, prefix ? `${prefix}.${k}` : k)
    }
  }
  walk(value, '')
  return conflict ? null : found
}

/** A view carrying no attested state: null/undefined, or objects holding only null/undefined/empty objects (`[]` / `{ items: [] }` / scalars are states). */
function isAbsentView(root: unknown): boolean {
  const stack: unknown[] = [root]
  while (stack.length > 0) {
    const v = stack.pop()
    if (v === null || v === undefined) continue
    if (typeof v !== 'object' || Array.isArray(v)) return false
    for (const child of Object.values(v)) stack.push(child)
  }
  return true
}

/** The step-diff reading of one readback pair (`stateDelta`). */
interface RepeatDelta {
  readonly deleted: boolean
  readonly changed: readonly string[]
  readonly added: readonly string[]
  readonly removed: readonly string[]
}
/** `stateDelta` options for the finder: the first attempt's written fields plus the invariant fields. */
interface RepeatDeltaOptions {
  readonly allowedFields: ReadonlySet<string>
  readonly includeInvariantFields: true
  readonly hostInvariantFields: ReadonlySet<string> | null
  readonly excludeVolatile: true
}
type Steps = readonly ImpactStep[]

/**
 * The impact-step readings the finder needs, supplied by its one caller (`oracle-invariants-6.ts`). They live in the
 * `oracle-invariants` file SCC, so this k2 module takes them as one required port instead of importing them: it stays
 * outside that SCC (`scripts/kernel-cycle-baseline.json` is shrink-only). Both seals are the legacy host-window
 * `outcome_oracle_exchanges` EvidenceView seal.
 */
export interface RepeatedTransitionReadings {
  /** The citation's order view: each step by its own exchange id (throws a `TypeError` on a duplicate / empty id). */
  readonly sealOrder: (steps: Steps) => ObligationView
  /** One readback's response planes in a one-exchange, order-free view (cited as `read`). */
  readonly sealBody: (read: ImpactStep) => ObligationView
  /** Tri-state host order (`stepHostOrder`: sealed rank + transcript custody + clock spans; `'concurrent'` vetoes). */
  readonly hostOrderFor: (
    steps: Steps,
    transcript: Steps | null | undefined,
  ) => (a: ImpactStep, b: ImpactStep) => 'before' | 'after' | 'concurrent'
  /** A removal readback outcome (TypedOutcome `not_found`, gone or not). */
  readonly isNotFound: (status: number | null) => boolean
  /** A bodyless 2xx removal readback (`204 No Content`): it carries no body to read or diff. */
  readonly isNoContent: (status: number | null) => boolean
  readonly stepMutatesState: (s: ImpactStep) => boolean
  readonly stepReadsState: (s: ImpactStep) => boolean
  readonly isSuccess: (status: number | null) => boolean
  readonly stateDelta: (
    a: unknown,
    b: unknown,
    status: number | null,
    o: RepeatDeltaOptions,
  ) => RepeatDelta
  readonly isBusinessInvariantField: (path: string, host: ReadonlySet<string> | null) => boolean
  readonly isObjectScopedRequest: (s: ImpactStep) => boolean
  readonly resourceIdsInJson: (value: unknown) => ReadonlySet<string>
  readonly isConcreteResourcePath: (s: Pick<ImpactStep, 'route' | 'pathAndQuery'>) => boolean
  readonly idEnd: (path: string) => boolean
  readonly collectRequestWrittenFields: (s: ImpactStep) => { readonly fields: ReadonlySet<string> }
  readonly sameMutatingRequest: (a: ImpactStep, b: ImpactStep) => boolean
  readonly matchReaderBoundReadbackPair: (
    steps: Steps,
    probe: ImpactStep,
    reader: ImpactStep,
    before: ImpactStep,
    after: ImpactStep,
  ) => { readonly fresh: boolean } | null
  readonly citedWriteConfounds: (
    steps: Steps,
    own: { readonly probes: Steps; readonly twinOf: (a: ImpactStep, b: ImpactStep) => boolean },
    before: ImpactStep,
    after: ImpactStep,
    transcript: Steps | null | undefined,
  ) => boolean
  readonly checkCitedWindowCompleteness: (input: {
    readonly citedSteps: Steps
    readonly allTranscriptSteps: Steps | null | undefined
    readonly anchorSteps: Steps
  }) => { readonly complete: boolean; readonly uncitedMutatingIds: readonly string[] }
  readonly arrayParentPath: (path: string) => string | null
  readonly parseFiniteNumber: (value: string | undefined) => number | null
  readonly arrayLengthForParent: (flat: ReadonlyMap<string, string>, parent: string) => number
  readonly relatedBusinessLogicRoute: (a: ImpactStep, b: ImpactStep) => boolean
  readonly probeRecord: (steps: Steps, probe: ImpactStep, read: ImpactStep) => object | null
  readonly probeView: (steps: Steps, probe: ImpactStep, read: ImpactStep) => unknown
  readonly normalizedReadTarget: (s: ImpactStep) => string
  readonly sameReadTarget: (a: ImpactStep, b: ImpactStep) => boolean
  /** Both steps are one principal (actor handle, else credentials). */
  readonly samePrincipal: (a: ImpactStep, b: ImpactStep) => boolean
  readonly stepBodyFields: (s: ImpactStep) => unknown
  readonly flattenJson: (value: unknown) => ReadonlyMap<string, string>
}

/** Equal-magnitude numeric double effect on one field (before -> mid -> after). */
export interface RepeatedNumericDelta {
  readonly path: string
  readonly before: number
  readonly mid: number
  readonly after: number
  readonly delta1: number
  readonly delta2: number
}
/** Equal array growth under one parent across both attempts. */
export interface RepeatedArrayDelta {
  readonly parentPath: string
  readonly addedPaths: string[]
  readonly beforeCount: number
  readonly midCount: number
  readonly afterCount: number
  readonly delta1: number
  readonly delta2: number
}
/** The finder's verdict (structurally the `RepeatedTransitionCandidate` the control check reads). */
export interface RepeatedTransitionFinding {
  readonly verified: boolean
  readonly changedFields: string[]
  readonly invariantFields: string[]
  readonly firstStep: ImpactStep | null
  readonly secondStep: ImpactStep | null
  readonly beforeFirst: ImpactStep | null
  readonly midRead: ImpactStep | null
  readonly afterSecond: ImpactStep | null
  readonly numericTransitions: RepeatedNumericDelta[]
  readonly arrayTransitions: RepeatedArrayDelta[]
  readonly citedWindowIncomplete: boolean
  readonly uncitedMutatingIds: string[]
}

/** The window in host order; `first -> second` is the distinct-attempt leg (declared before the legs it implies). */
const REPEAT_ORDER = all(
  need({ kind: 'before', a: 'first', b: 'second' }, 'repeat_attempts_not_distinct'),
  need({ kind: 'before', a: 'baseline', b: 'first' }, 'repeat_baseline_not_before_first'),
  need({ kind: 'before', a: 'first', b: 'mid' }, 'repeat_mid_not_after_first'),
  need({ kind: 'before', a: 'mid', b: 'second' }, 'repeat_mid_not_before_second'),
  need({ kind: 'before', a: 'second', b: 'after' }, 'repeat_after_not_after_second'),
)
/** One readback's response body is whole (attested raw text, complete envelope). */
const WHOLE_READ = need({ kind: 'whole', a: 'read' }, 'repeat_readback_not_whole')

type RepeatArm = 'baseline' | 'first' | 'mid' | 'second' | 'after'

/** How a citation's host order is held: one sealed view, legacy cited order (wholly untimed), or none (fail closed). */
type CitationCustody =
  | { readonly kind: 'sealed'; readonly view: ObligationView }
  | { readonly kind: 'untimed' }
  | { readonly kind: 'unsealable' }

/**
 * Three-valued order judgement of one window: `holds` (the sealed view discharged `REPEAT_ORDER`), `unknown` (wholly
 * untimed citation: no sealed order exists, cited order alone stands) or `fails` (an unmet leg, or one exchange cited
 * as two arms).
 */
type Judgement = 'holds' | 'unknown' | 'fails'

/** Authoritative transcript copies of `steps` (empty / duplicate / off-transcript / ambiguous ids fail closed). */
function resolveTranscriptSteps(
  steps: Steps,
  allTranscriptSteps: Steps | null | undefined,
): Steps | null {
  if (steps.some(s => s.id === '') || new Set(steps.map(s => s.id)).size !== steps.length) {
    return null
  }
  if (!allTranscriptSteps || allTranscriptSteps.length === 0) return steps
  const byId = new Map<string, ImpactStep | 'ambiguous'>()
  for (const s of allTranscriptSteps) {
    byId.set(s.id, byId.has(s.id) ? 'ambiguous' : s)
  }
  const resolved: ImpactStep[] = []
  for (const s of steps) {
    const hit = byId.get(s.id)
    if (!hit || hit === 'ambiguous') return null
    resolved.push(hit)
  }
  return resolved
}

/**
 * The citation's custody on its sealed order view (authoritative transcript copies when supplied). No step placed:
 * wholly untimed. Every step placed: sealed. Some placed (mixed or malformed stamps), or an empty / duplicate /
 * off-transcript / ambiguous id: unsealable.
 */
function citationCustody(
  rd: RepeatedTransitionReadings,
  steps: Steps,
  allTranscriptSteps: Steps | null | undefined,
): CitationCustody {
  const effective = resolveTranscriptSteps(steps, allTranscriptSteps)
  if (effective === null) return { kind: 'unsealable' }
  let view: ObligationView
  try {
    view = rd.sealOrder(effective)
  } catch (err) {
    if (!(err instanceof TypeError)) throw err
    return { kind: 'unsealable' } // a duplicate or empty exchange id: one exchange could fill two arms
  }
  const placed = effective.filter(s => !('kind' in view.ref(s.id))).length
  if (placed === 0) return { kind: 'untimed' }
  return placed === effective.length ? { kind: 'sealed', view } : { kind: 'unsealable' }
}

function judgeRepeatOrder(
  custody: CitationCustody,
  hostOrder: (a: ImpactStep, b: ImpactStep) => 'before' | 'after' | 'concurrent',
  arms: Readonly<Record<RepeatArm, ImpactStep>>,
): Judgement {
  // Host-order spans (`startedAt`/`endedAt`) and transcript custody must agree strictly on every `REPEAT_ORDER` leg.
  const hostOrdered =
    hostOrder(arms.first, arms.second) === 'before' &&
    hostOrder(arms.baseline, arms.first) === 'before' &&
    hostOrder(arms.first, arms.mid) === 'before' &&
    hostOrder(arms.mid, arms.second) === 'before' &&
    hostOrder(arms.second, arms.after) === 'before'
  if (!hostOrdered) return 'fails'
  switch (custody.kind) {
    case 'sealed': {
      const ids = {
        baseline: arms.baseline.id,
        first: arms.first.id,
        mid: arms.mid.id,
        second: arms.second.id,
        after: arms.after.id,
      }
      return evaluateObligationTree(REPEAT_ORDER, custody.view, { arms: ids, groups: {} }).ok
        ? 'holds'
        : 'fails'
    }
    case 'untimed':
      // Cited order is the custody; five arms still name five distinct exchanges (never one exchange twice).
      return new Set(Object.values(arms).map(a => a.id)).size === 5 ? 'unknown' : 'fails'
    case 'unsealable':
      return 'fails'
    default:
      return assertNeverCustody(custody)
  }
}

function assertNeverCustody(c: never): never {
  throw new TypeError(`unknown repeated-transition custody ${JSON.stringify(c)}`)
}

/**
 * `WHOLE_READ` per readback, each through its own one-exchange view (`sealBody`: order-free), so stamped and untimed
 * citations read bodies alike. Memoized per step for one finder call.
 */
function wholeReadbacks(sealBody: RepeatedTransitionReadings['sealBody']) {
  const seen = new Map<ImpactStep, boolean>()
  return (read: ImpactStep): boolean => {
    const hit = seen.get(read)
    if (hit !== undefined) return hit
    const view = sealBody(read)
    const ok = evaluateObligationTree(WHOLE_READ, view, { arms: { read: 'read' }, groups: {} }).ok
    seen.set(read, ok)
    return ok
  }
}

/** The double effect as later reads must still show it. */
type DoubleEffect =
  | { readonly kind: 'removed' }
  | {
      readonly kind: 'moved'
      readonly numbers: readonly RepeatedNumericDelta[]
      readonly arrays: readonly RepeatedArrayDelta[]
    }

/** `after` with the double effect it shows, held over every later answer to the same read (`null`: it was reversed). */
function heldDoubleEffect(
  rd: RepeatedTransitionReadings,
  round: Steps,
  arms: Readonly<Record<RepeatArm, ImpactStep>>,
  effect: DoubleEffect,
  precedes: (a: ImpactStep, b: ImpactStep) => boolean,
  whole: (read: ImpactStep) => boolean,
  viewOf: (read: ImpactStep) => unknown,
): ConfirmedReadbackEffect<ImpactStep> | null {
  const { baseline, first, mid, second, after } = arms
  const isValue = (s: ImpactStep): boolean => rd.isSuccess(s.status) && !rd.isNoContent(s.status)
  const numberAt = (s: ImpactStep, path: string): number | null =>
    rd.parseFiniteNumber(rd.flattenJson(viewOf(s)).get(path))
  /** The moves `s` lost: how far each number is from the double effect, on the side it came from. */
  const lostMoves = (s: ImpactStep, of: readonly RepeatedNumericDelta[]): readonly number[] =>
    of.flatMap(({ path, after: was, delta2 }) => {
      const now = numberAt(s, path)
      if (now === null) return [Number.NaN]
      const lost = now - was
      const isLost = lost * Math.sign(delta2) < -1e-9 * Math.max(1, Math.abs(delta2))
      return isLost ? [lost] : []
    })
  const keepsArrays = (s: ImpactStep, of: readonly RepeatedArrayDelta[]): boolean =>
    of.every(a => rd.arrayLengthForParent(rd.flattenJson(viewOf(s)), a.parentPath) >= a.afterCount)
  const shows = (s: ImpactStep): boolean => {
    switch (effect.kind) {
      case 'removed':
        return !isValue(s)
      case 'moved':
        return lostMoves(s, effect.numbers).length === 0 && keepsArrays(s, effect.arrays)
      default:
        return assertNeverEffect(effect)
    }
  }
  const factOf = (s: ImpactStep) => recordedFact(s)
  const [probe, before, readback] = [first, mid, after].map(factOf)
  const id = rd.normalizedReadTarget(after).split('?')[0]!.split('/').at(-1) || null
  const cited = probe &&
    before &&
    readback && { probe, before, readback, targetId: id, leakedRowId: null }
  const [start, repeat] = [baseline, second].map(factOf)
  const attempts =
    cited && start && repeat
      ? [
          { before: start, probe: cited.probe, readback: cited.before },
          { before: cited.before, probe: repeat, readback: cited.readback },
        ]
      : []
  /** The rows deleted between the two reads account for all that `later` lost: each attempt added one row's worth. */
  const lostWithRows = (
    { numbers, arrays }: Extract<DoubleEffect, { readonly kind: 'moved' }>,
    between: readonly FactExchange[],
    later: ImpactStep,
  ): boolean => {
    const fact = factOf(later)
    const rows = fact === null ? 0 : cleanedUpRows(attempts, between, fact)
    const flat = rd.flattenJson(viewOf(later))
    return (
      rows > 0 &&
      arrays.every(
        a =>
          a.afterCount - rd.arrayLengthForParent(flat, a.parentPath) <=
          rows * (a.afterCount - a.midCount),
      ) &&
      numbers.every(n =>
        lostMoves(later, [n]).every(
          lost => Math.abs(lost) <= rows * Math.abs(n.delta2) * (1 + 1e-9),
        ),
      )
    )
  }
  const others = round.filter(s => s.id !== after.id)
  return confirmReadbackEffect({
    read: after,
    shows,
    window: {
      round: others,
      precedes,
      mayReread: s =>
        rd.sameReadTarget(s, after) && rd.stepReadsState(s) && rd.samePrincipal(s, after),
      readable: s =>
        isValue(s) && readStepJson(s).kind === 'parsed' && answeredWhole(s) && whole(s),
      explains: (w, later) => {
        const fact = factOf(w)
        if (!cited || fact === null) return false
        if (writesCreditedTarget(fact, cited)) return true
        if (effect.kind !== 'moved') return false
        const between = exchangesBetween({ round: others, precedes }, after, later).flatMap(
          s => factOf(s) ?? [],
        )
        if (lostWithRows(effect, between, later)) return true
        if (!keepsArrays(later, effect.arrays)) return false
        return lostMoves(later, effect.numbers).every(m => statesMove(fact, between, cited, m))
      },
    },
  })
}

function assertNeverEffect(e: never): never {
  throw new TypeError(`unknown repeated-transition effect ${JSON.stringify(e)}`)
}

/**
 * The first verified repeated transition among `steps` (`R4-C-4`): a cited write confounding the window, or an
 * incomplete window against the host transcript, rejects the candidate (the latter reported as `citedWindowIncomplete`).
 */
export function findVerifiedRepeatedTransition(
  rd: RepeatedTransitionReadings,
  steps: Steps,
  hostInvariantFields: ReadonlySet<string> | null,
  oracleDeclared: boolean,
  allTranscriptSteps: Steps | null | undefined,
): RepeatedTransitionFinding {
  const { stepMutatesState, stepReadsState, isSuccess, stateDelta, isBusinessInvariantField } = rd
  const {
    resourceIdsInJson,
    isConcreteResourcePath,
    idEnd,
    sameMutatingRequest,
    normalizedReadTarget,
  } = rd
  const { arrayParentPath, parseFiniteNumber, arrayLengthForParent, sameReadTarget, flattenJson } =
    rd
  const empty = (incomplete = false, uncited: string[] = []): RepeatedTransitionFinding => ({
    verified: false,
    changedFields: [],
    invariantFields: [],
    firstStep: null,
    secondStep: null,
    beforeFirst: null,
    midRead: null,
    afterSecond: null,
    numericTransitions: [],
    arrayTransitions: [],
    citedWindowIncomplete: incomplete,
    uncitedMutatingIds: uncited,
  })
  let incompleteWindowIds: string[] = []
  const custody = citationCustody(rd, steps, allTranscriptSteps)
  if (custody.kind === 'unsealable') return empty()
  const hostOrder = rd.hostOrderFor(steps, allTranscriptSteps)
  const whole = wholeReadbacks(rd.sealBody)
  const round = allTranscriptSteps?.length ? allTranscriptSteps : steps
  const precedes = (a: ImpactStep, b: ImpactStep): boolean => hostOrder(a, b) === 'before'

  for (let i = 0; i < steps.length; i += 1) {
    const first = steps[i]!
    if (!stepMutatesState(first) || !isSuccess(first.status)) continue
    const firstBodyIds = resourceIdsInJson(rd.stepBodyFields(first))
    if (!isConcreteResourcePath(first) && firstBodyIds.size === 0) continue
    // QA-365D135ED: a readback binds `first`: its own-id row, a whole read under its target / acted-on item (n7: no slug collection).
    const fp = normalizedReadTarget(first).split('?')[0]!
    const up = fp.slice(0, Math.max(fp.lastIndexOf('/'), 0))
    const scope = `${isConcreteResourcePath({ route: up }) && idEnd(up) && !idEnd(fp) ? up : fp}/`
    const binds = (s: ImpactStep, r = `${normalizedReadTarget(s).split('?')[0]}/`): boolean =>
      rd.probeRecord(steps, first, s) !== null || r === `${up}/` || r.startsWith(scope)

    const written = rd.collectRequestWrittenFields(first)
    const deltaOpts: RepeatDeltaOptions = {
      allowedFields: written.fields,
      includeInvariantFields: true,
      hostInvariantFields,
      excludeVolatile: true,
    }

    for (let j = i + 1; j < steps.length; j += 1) {
      const second = steps[j]!
      if (first.arm !== 'probe' && second.arm !== 'probe') continue
      if (!isSuccess(second.status) || !sameMutatingRequest(first, second)) continue

      // Evaluate every candidate intermediate 2xx readback strictly between `first` and `second`.
      for (let m = i + 1; m < j; m += 1) {
        const midRead = steps[m]!
        if (
          !stepReadsState(midRead) ||
          !isSuccess(midRead.status) ||
          rd.isNoContent(midRead.status) ||
          midRead.json == null ||
          !rd.relatedBusinessLogicRoute(midRead, first) ||
          !binds(midRead) ||
          !whole(midRead)
        )
          continue
        const midIds = resourceIdsInJson(midRead.json)
        if (
          firstBodyIds.size > 0 &&
          midIds.size > 0 &&
          ![...firstBodyIds].some(id => midIds.has(id))
        )
          continue

        // R4-C-4: Mandatory pre-first readback on the *same read target* as `midRead` (no-before-read dropped).
        const beforeFirst = steps
          .slice(0, i)
          .findLast(
            c =>
              stepReadsState(c) &&
              isSuccess(c.status) &&
              !rd.isNoContent(c.status) &&
              c.json != null &&
              sameReadTarget(c, midRead),
          )
        const one = (b: ImpactStep, a: ImpactStep) =>
          rd.matchReaderBoundReadbackPair(steps, first, midRead, b, a)?.fresh === false
        if (
          !beforeFirst ||
          !binds(beforeFirst) ||
          !whole(beforeFirst) ||
          !one(beforeFirst, midRead)
        )
          continue

        const view = (read: ImpactStep): unknown => rd.probeView(steps, first, read)
        const [beforeView, midView] = [view(beforeFirst), view(midRead)]
        // QA-61AB3307A n6 + R3-05: an absent view (bound row absent reads `{}`, or a null/empty-object wrapper) carries
        // no baseline state: diffing it would read every field of its peer as an added / removed first delta.
        if (isAbsentView(beforeView) || isAbsentView(midView)) continue
        const [beforeFlat, midFlat] = [flattenJson(beforeView), flattenJson(midView)]
        const d1 = stateDelta(beforeView, midView, midRead.status, deltaOpts)
        if (!d1.deleted && d1.changed.length + d1.added.length + d1.removed.length === 0) continue

        // Post-second readback strictly after `second` on the *same read target* as `midRead`.
        for (let n = j + 1; n < steps.length; n += 1) {
          const afterSecond = steps[n]!
          if (!stepReadsState(afterSecond) || !rd.relatedBusinessLogicRoute(afterSecond, second))
            continue
          if (!isSuccess(afterSecond.status) && !rd.isNotFound(afterSecond.status)) continue
          if (!sameReadTarget(midRead, afterSecond) || !binds(afterSecond)) continue
          if (!one(midRead, afterSecond)) continue
          if (
            isSuccess(afterSecond.status) &&
            !rd.isNoContent(afterSecond.status) &&
            (afterSecond.json == null || !whole(afterSecond))
          )
            continue

          // C78-W2B: the window's host order and distinct attempts as one obligation (never cited position alone).
          const arms = { baseline: beforeFirst, first, mid: midRead, second, after: afterSecond }
          if (judgeRepeatOrder(custody, hostOrder, arms) === 'fails') continue
          const win = [beforeFirst, first, midRead, second, afterSecond]

          // BH73: a cited write inside the window (other than a same-request twin) confounds the double effect.
          const own = { probes: [first, second], twinOf: sameMutatingRequest }
          if (rd.citedWriteConfounds(steps, own, beforeFirst, afterSecond, allTranscriptSteps))
            continue
          // R4-C-4: Cited-window completeness check against full HostFactLog transcript.
          const completeness = rd.checkCitedWindowCompleteness({
            citedSteps: steps,
            allTranscriptSteps,
            anchorSteps: win,
          })
          if (!completeness.complete) {
            incompleteWindowIds = [
              ...new Set([...incompleteWindowIds, ...completeness.uncitedMutatingIds]),
            ]
            continue
          }

          const held = (effect: DoubleEffect) =>
            heldDoubleEffect(rd, round, arms, effect, precedes, whole, view)
          const afterView = view(afterSecond)
          const d2 = stateDelta(midView, afterView, afterSecond.status, deltaOpts)

          // Stale-404 rule: a 404/410/204 readback is a second delta only on the probe target itself (QA-D4B5D17C7 n7), after
          // a 2xx `midRead` of that concrete object (object-scoped, non-array) proved a real first invariant delta.
          if (d2.deleted) {
            const midIsSameObject =
              normalizedReadTarget(afterSecond) === fp &&
              rd.isObjectScopedRequest(midRead) &&
              !Array.isArray(beforeFirst.json) &&
              !Array.isArray(midRead.json)
            const d1InvariantFields = [...d1.changed, ...d1.added, ...d1.removed].filter(path =>
              isBusinessInvariantField(path, hostInvariantFields),
            )
            const removed =
              midIsSameObject && (d1InvariantFields.length > 0 || oracleDeclared)
                ? held({ kind: 'removed' })
                : null
            if (removed) {
              return {
                verified: true,
                changedFields: d1InvariantFields,
                invariantFields: d1InvariantFields,
                firstStep: first,
                secondStep: second,
                beforeFirst,
                midRead,
                afterSecond: removed.read,
                numericTransitions: [],
                arrayTransitions: [],
                citedWindowIncomplete: false,
                uncitedMutatingIds: [],
              }
            }
            continue
          }

          // Only a complete non-204 2xx response is a value readback (`404`/`410`/`204` never enter value-diff).
          if (
            !isSuccess(afterSecond.status) ||
            rd.isNoContent(afterSecond.status) ||
            afterSecond.json === undefined ||
            afterSecond.json === null
          )
            continue
          const afterFlat = flattenJson(afterView)
          const semanticChanged: string[] = []
          const semanticInvariants: string[] = []
          const numericTransitions: RepeatedNumericDelta[] = []
          const arrayTransitions: RepeatedArrayDelta[] = []

          const d1AddedCounts = new Map<string, number>()
          for (const p of d1.added) {
            const parent = arrayParentPath(p)
            if (parent !== null) d1AddedCounts.set(parent, (d1AddedCounts.get(parent) ?? 0) + 1)
          }
          const d2AddedByParent = new Map<string, string[]>()
          for (const p of d2.added) {
            const parent = arrayParentPath(p)
            if (parent !== null) {
              const list = d2AddedByParent.get(parent) ?? []
              list.push(p)
              d2AddedByParent.set(parent, list)
            }
          }

          for (const path of d2.changed) {
            const v0 = beforeFlat.get(path)
            const v1 = midFlat.get(path)
            const v2 = afterFlat.get(path)
            if (v1 === v2) continue
            const isInv = isBusinessInvariantField(path, hostInvariantFields)
            const n0 = parseFiniteNumber(v0)
            const n1 = parseFiniteNumber(v1)
            const n2 = parseFiniteNumber(v2)
            if (n0 !== null && n1 !== null && n2 !== null && n2 !== n1) {
              const delta1 = n1 - n0
              const delta2 = n2 - n1
              const sameDirection = (delta1 > 0 && delta2 > 0) || (delta1 < 0 && delta2 < 0)
              // R4-C-4: Require equal-magnitude deltas for identical repeated transitions.
              const equalMagnitude =
                Math.abs(delta1 - delta2) <= 1e-9 * Math.max(1, Math.abs(delta1))
              if (sameDirection && equalMagnitude) {
                semanticChanged.push(path)
                if (isInv) semanticInvariants.push(path)
                numericTransitions.push({ path, before: n0, mid: n1, after: n2, delta1, delta2 })
              }
            }
          }

          for (const [parent, addedPaths] of d2AddedByParent) {
            const delta1 = d1AddedCounts.get(parent) ?? 0
            const delta2 = addedPaths.length
            // R4-C-4: Require equal-magnitude array growth across both identical transitions.
            if (delta1 <= 0 || delta2 !== delta1) continue
            // QA-61AB3307A n6 + R3-05: growth requires an unambiguous attested array at `parent` in all three readbacks
            // with equal raw-length and populated-index growth (rejecting null / absent / placeholder slots, literal
            // bracket keys, colliding paths, and same-length object field additions that never grew the array).
            const [beforeArr, midArr, afterArr] = [
              arrayAt(beforeView, parent),
              arrayAt(midView, parent),
              arrayAt(afterView, parent),
            ]
            if (!beforeArr || !midArr || !afterArr) continue
            const lenDelta1 = midArr.length - beforeArr.length
            const lenDelta2 = afterArr.length - midArr.length
            if (lenDelta1 <= 0 || lenDelta2 !== lenDelta1) continue
            const beforeCount = arrayLengthForParent(beforeFlat, parent)
            const midCount = arrayLengthForParent(midFlat, parent)
            const afterCount = arrayLengthForParent(afterFlat, parent)
            if (midCount - beforeCount !== lenDelta1 || afterCount - midCount !== lenDelta2)
              continue
            const isInv =
              isBusinessInvariantField(parent, hostInvariantFields) ||
              addedPaths.some(p => isBusinessInvariantField(p, hostInvariantFields))
            if (isInv || oracleDeclared) {
              for (const p of addedPaths) {
                semanticChanged.push(p)
                if (isInv) semanticInvariants.push(p)
              }
              arrayTransitions.push({
                parentPath: parent,
                addedPaths,
                beforeCount,
                midCount,
                afterCount,
                delta1,
                delta2,
              })
            }
          }

          const moved =
            semanticChanged.length > 0
              ? held({ kind: 'moved', numbers: numericTransitions, arrays: arrayTransitions })
              : null
          if (moved) {
            return {
              verified: true,
              changedFields: [...new Set(semanticChanged)],
              invariantFields: [...new Set(semanticInvariants)],
              firstStep: first,
              secondStep: second,
              beforeFirst,
              midRead,
              afterSecond: moved.read,
              numericTransitions,
              arrayTransitions,
              citedWindowIncomplete: false,
              uncitedMutatingIds: [],
            }
          }
        }
      }
    }
  }
  return empty(incompleteWindowIds.length > 0, incompleteWindowIds)
}
