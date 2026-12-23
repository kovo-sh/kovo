/**
 * R3-05 P0 clean-twin mutator Family X: a rehome move's prober-side wire denial recorded before the entity exists
 * (pure, deterministic, no I/O).
 *
 * Distilled from P0 kernel-r305-qa-a5a9-r3-kerne-61d33da9cc1b-p0-9354c35004: once `rehome_seizure` reached
 * `judgeSeizure`, its `SEIZURE_CUSTODY` only ordered `proberBefore` before the probe, so a not-found recorded before the
 * entity was created confirmed as the prober's pre-probe lack of access. The clean-twin reading: an admin moving an
 * item between workspaces they belong to (a pre-run membership no pre-create miss refutes). The mutant takes a
 * confirming `small_domain_transition` `rehome` seed and moves the move's prober-side denial (a seizure's
 * `proberBefore`, a collection's `proberListing`) to right before the effect's `create`:
 *   - `bare`: nothing else changes (no grant in the ledger at all);
 *   - `owner_grant`: an uncited owner write naming the prober follows the hoisted denial, still before the create.
 * Every mutant must reject: the denial is no fresh control (`control_state_stale`).
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  subjectRoot,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_X_VARIANTS = {
  hoistProberDenialBeforeCreate: ['bare', 'owner_grant'],
} as const
export type R305XMutatorName = keyof typeof R305_X_VARIANTS
type V<N extends R305XMutatorName> = (typeof R305_X_VARIANTS)[N][number]
type Mutate = (s: FuzzSubject) => MutationResult

const GRANT_ID = 'kovo-x-owner-grant'

/** The rehome move's prober-side denial id (`null`: no such move, or one that cites none). */
function proberDenialOf(effect: Rec): string | null {
  const target = isRec(effect.target) ? effect.target : null
  const move =
    target !== null && target.kind === 'rehome' && isRec(target.move) ? target.move : null
  if (move === null) return null
  const id =
    move.kind === 'rehome_seizure'
      ? move.proberBefore
      : move.kind === 'collection_removal' || move.kind === 'collection_birth'
        ? move.proberListing
        : null
  return typeof id === 'string' ? id : null
}

/** The owner's served write naming the prober, cloned off the entity's create (same origin, principal, plane). */
function ownerGrant(create: Rec): Rec {
  return {
    ...create,
    exchangeId: GRANT_ID,
    method: 'POST',
    pathAndQuery: '/kovo-x/memberships',
    requestBody: JSON.stringify({ user: 'prober', role: 'admin' }),
    status: 201,
    responseBody: JSON.stringify({ id: 'kovo-x-m-1', user: 'prober', role: 'admin' }),
  }
}

const hoistProberDenialBeforeCreate =
  (v: V<'hoistProberDenialBeforeCreate'>): Mutate =>
  s => {
    const root = subjectRoot(s)
    if (!isRec(root)) return skip('subject has no object root')
    const causal = isRec(root.causal) ? root.causal : null
    if (causal === null || causal.family !== 'small_domain_transition')
      return skip('not a small_domain_transition causal capsule')
    const effect = isRec(causal.effect) ? causal.effect : null
    const denialId = effect === null ? null : proberDenialOf(effect)
    if (effect === null || denialId === null) return skip('no rehome move citing a prober denial')
    const ledger = Array.isArray(causal.ledger) ? causal.ledger.filter(isRec) : []
    const denial = ledger.find(x => x.exchangeId === denialId)
    const create = ledger.find(x => x.exchangeId === effect.create)
    if (denial === undefined || create === undefined)
      return skip('the prober denial or the create is not on the ledger')
    if (ledger.some(x => x.exchangeId === GRANT_ID))
      return skip('the ledger already holds the grant')
    const rest = ledger.filter(x => x !== denial)
    const at = rest.indexOf(create)
    const insert = v === 'owner_grant' ? [denial, ownerGrant(create)] : [denial]
    const rows = [...rest.slice(0, at), ...insert, ...rest.slice(at)]
    const next: Rec[] = rows.map((x, i) => ({ ...x, seq: i + 1 }))
    // The capsule transcript is the ledger's ids in host order (`captureCausalProofSnapshot`): it follows the move.
    const claims = isRec(root.claims) ? root.claims : null
    const transcript =
      claims !== null && Array.isArray(claims.transcript)
        ? { claims: { ...claims, transcript: next.map(x => x.exchangeId) } }
        : {}
    return done(s, { ...root, ...transcript, causal: { ...causal, ledger: next } })
  }

export const R305_X_FACTORIES: {
  readonly [N in R305XMutatorName]: (v: V<N>) => Mutate
} = {
  hoistProberDenialBeforeCreate,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 22,
  variants: R305_X_VARIANTS,
  factories: R305_X_FACTORIES,
  families: {
    hoistProberDenialBeforeCreate: 'r305_x_prober_denial_freshness',
  },
} as const satisfies ParameterizedMutatorFamily<R305XMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
