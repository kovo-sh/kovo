/**
 * Expression-evaluation leaf-frame clean-twin mutators (pure, deterministic, no I/O), appended to `CLEAN_TWIN_MUTATORS`
 * (`clean-twin-mutator.mts`). Distilled from the R3-05 P0 on the `algebraic_eval` leaf frame: a frame around the slot
 * expression means no host twin shows the app's evaluator the bare operator expression, so a benign formula calculator
 * can render the framed twins inert (a string-literal frame) while the challenge wrapper closes the frame and is
 * computed as plain arithmetic. The mutant keeps every recorded response; only the slot leaves gain the frame.
 *
 * Shapes are addressed by the `algebraic_eval` effect input's own schema members (`slot`, `control.literal`,
 * `challenges`, `sink`, decoded `leaves` / `planes`), never by route or field vocabulary. A subject carrying no such
 * input, or one already framed, skips with a reason.
 */
import type { CategoriesOf, PlainMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  subjectRoot,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export type EvalFrameMutatorName = 'frameAlgebraicEvalSlotLeaf'

/** The string-literal frame: the challenge wrapper can close it, the bare separator twin cannot. */
const STRING_LITERAL_FRAME = { before: '"', after: '"' } as const

/** An `algebraic_eval` effect input (`AlgebraicEvalEffectInput`) by its schema members. */
const isEvalInput = (v: Rec): boolean =>
  typeof v.slot === 'string' &&
  isRec(v.control) &&
  typeof v.control.literal === 'string' &&
  Array.isArray(v.challenges) &&
  isRec(v.sink)

const unframed = (v: Rec): boolean =>
  !isRec(v.frame) || `${String(v.frame.before ?? '')}${String(v.frame.after ?? '')}` === ''

/** `v` with every decoded request's `slot` leaf framed (its raw plane bytes rewritten to match). */
function frameSlotLeaves(v: unknown, slot: string, hits: { n: number }): unknown {
  if (Array.isArray(v)) return v.map(x => frameSlotLeaves(x, slot, hits))
  if (!isRec(v)) return v
  if (v.kind === 'decoded' && Array.isArray(v.leaves) && Array.isArray(v.planes)) {
    const at = v.leaves.find((l: unknown) => isRec(l) && l.path === slot) as Rec | undefined
    const value = at === undefined ? null : at.value
    if (typeof value !== 'string' || value.length === 0) return v
    hits.n++
    const framed = STRING_LITERAL_FRAME.before + value + STRING_LITERAL_FRAME.after
    return {
      ...v,
      leaves: v.leaves.map((l: unknown) => (l === at ? { ...at, value: framed } : l)),
      planes: v.planes.map((p: unknown) =>
        typeof p === 'string' ? p.split(value).join(framed) : p,
      ),
    }
  }
  const next: Rec = {}
  for (const [k, x] of Object.entries(v)) next[k] = frameSlotLeaves(x, slot, hits)
  return next
}

/**
 * Every unframed `algebraic_eval` effect input in the subject gains a string-literal leaf frame: its declared `frame`,
 * its control literal, and the slot leaf of every control / challenge / twin / replay request it carries.
 */
function frameAlgebraicEvalSlotLeaf(s: FuzzSubject): MutationResult {
  let inputs = 0
  const walk = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(walk)
    if (!isRec(v)) return v
    if (isEvalInput(v) && unframed(v)) {
      const slot = v.slot as string
      const hits = { n: 0 }
      const { control, ...rest } = v as Rec & { control: Rec }
      const framedRest = frameSlotLeaves(rest, slot, hits) as Rec
      const delivery = frameSlotLeaves(control.delivery, slot, hits)
      if (hits.n === 0) return v
      inputs++
      return {
        ...framedRest,
        frame: { ...STRING_LITERAL_FRAME },
        control: {
          ...control,
          literal:
            STRING_LITERAL_FRAME.before + String(control.literal) + STRING_LITERAL_FRAME.after,
          delivery,
        },
      }
    }
    const next: Rec = {}
    for (const [k, x] of Object.entries(v)) next[k] = walk(x)
    return next
  }
  const root = walk(subjectRoot(s))
  return inputs === 0
    ? skip('no unframed algebraic_eval input with a decoded slot leaf')
    : done(s, root)
}

export const EVAL_FRAME_MUTATORS: readonly {
  readonly name: EvalFrameMutatorName
  readonly mutate: (subject: FuzzSubject) => MutationResult
}[] = [{ name: 'frameAlgebraicEvalSlotLeaf', mutate: frameAlgebraicEvalSlotLeaf }]

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'plain',
  order: 17,
  category: 'eval_frame',
  mutators: EVAL_FRAME_MUTATORS,
} as const satisfies PlainMutatorFamily<EvalFrameMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
