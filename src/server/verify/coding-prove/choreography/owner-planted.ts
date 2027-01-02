/**
 * The values that stand for the owner's data on a page (`layer: verify`): what the page twins look for in an answer.
 *
 * A plan's `keepSecrets` is another fact: every value the anonymous replay sends unchanged, the prober's own
 * `mutationCanary` included. A page that repeats the caller's request shows that mint to anybody, which tells nothing of
 * who is served the owner's data. Only this file makes an {@link OwnerPlanted}.
 */
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import type { RoundState } from '../prove-round-state.ts'
import { responseShows } from '../prove-tenancy-standing.ts'
import type { AnonControlPlan } from './control-arm-builders.ts'

declare const ownerPlanted: unique symbol

/** One value that stands for the owner's data; never a bare kept secret. */
export interface OwnerPlanted {
  readonly [ownerPlanted]: true
  readonly value: string
}

/**
 * The round's owner mints, and the ids the round adopted (kept by `plan`, minted by nobody here): a universal claim may
 * stand on either. A kept `mutationCanary` is the prober's own and is left out.
 */
export function ownerPlantedOf(
  { canaries }: Pick<RoundState, 'canaries'>,
  { keepSecrets }: AnonControlPlan,
): readonly OwnerPlanted[] {
  const own = canaries.flatMap(c => (c.kind === 'victimCanary' ? [c.plaintext] : []))
  const adopted = keepSecrets.filter(kept => canaries.every(c => c.plaintext !== kept))
  return [...own, ...adopted].map(value => ({ value }) as OwnerPlanted)
}

/** Whether `e` is a `2xx` that shows one of the owner's `planted` values. */
export const showsOwnerPlanted = (
  e: RecordedProveExchange,
  planted: readonly OwnerPlanted[],
): boolean =>
  e.status >= 200 && e.status < 300 && planted.some(({ value }) => responseShows(e, value))
