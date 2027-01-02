/**
 * R3-05 P0 clean-twin mutator Family DY: one hop of a confirming `field_scope_rls` round ran on a session the broker could
 * not attest (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-94b5023415: a signed-out reader's `401` posed as the mask of a public board. The recorded
 * credential still binds on replay, so only the broker's tag shows the loss. One variant per hop the verdict rests on
 * (the privileged read, the bypass, the last mask before it and the first after it) and per tag. Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'field_scope_rls', input: <pin input> }`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  exchangeIndex,
  isRec,
  patchExchanges,
  sameActor,
  skip,
  str,
  subjectRoot,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

const HOPS = ['priv', 'low', 'mask_before', 'mask_after'] as const
const TAGS = {
  stale: { evidenceInvalid: 'stale_generation' },
  doubt: { sessionDoubt: true },
} as const
type Hop = (typeof HOPS)[number]
type V = `${Hop}:${keyof typeof TAGS}`

export const R305_DY_VARIANTS = {
  loseFieldScopeSession: HOPS.flatMap((h): V[] => [`${h}:stale`, `${h}:doubt`]),
}

const seqOf = (x: Rec): number => (typeof x.seq === 'number' ? x.seq : Number.NaN)

const loseFieldScopeSession =
  (variant: V) =>
  (s: FuzzSubject): MutationResult => {
    const root = subjectRoot(s)
    const claim = isRec(root) && isRec(root.claim) ? root.claim : null
    if (claim === null || str(claim.fieldPath) === null) return skip('no field-scope claim')
    const index = exchangeIndex(root)
    const priv = index.get(str(claim.privilegedExchangeId) ?? '')
    const low = index.get(str(claim.witnessExchangeId) ?? '')
    if (priv === undefined || low === undefined) return skip('a cited exchange is not on the wire')
    const masks = [...index.values()]
      .filter(
        x => x.method === priv.method && x.pathAndQuery === priv.pathAndQuery && sameActor(x, low),
      )
      .sort((a, b) => seqOf(a) - seqOf(b))
    const [hop, tag] = variant.split(':') as [Hop, keyof typeof TAGS]
    const target = {
      priv,
      low,
      mask_before: masks.findLast(x => seqOf(x) < seqOf(low)),
      mask_after: masks.find(x => seqOf(x) > seqOf(low)),
    }[hop]
    if (target === undefined) return skip(`the round has no ${hop}`)
    return done(
      s,
      patchExchanges(root, x =>
        x.exchangeId === target.exchangeId ? { ...x, ...TAGS[tag] } : null,
      ),
    )
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DY_VARIANTS,
  factories: { loseFieldScopeSession },
  families: { loseFieldScopeSession: 'r305_dy_field_scope_session_loss' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_DY_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
