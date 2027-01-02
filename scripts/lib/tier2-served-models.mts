/**
 * Which provider, profile and model served the trials of the stratified Tier 2 eval. The facts are the run's own
 * `llm.turn_served` events, one per answered model turn, read before the run's scratch store is deleted.
 */
import { TURN_SERVED_EVENT } from '../../src/server/engine/live-turn-driver-deps.ts'
import type { Store } from '../../src/server/store.ts'
import type { ModelCustody } from './eval-model-custody.mts'

/** Ids of the operator store, never a name or a key. */
export interface ServedModel {
  readonly providerId: string
  readonly profileId: string
  readonly model: string
}

/** One trial's servers in the order they answered; one that answered several turns in a row is named once. */
export type ServedModels = readonly ServedModel[]

export interface ServedCounts {
  /** A trial served by several counts once under each. */
  readonly combinations: readonly (ServedModel & { readonly trials: number })[]
  /** Trials no model answered a turn of. */
  readonly servedByNone: number
}

/** Who served the conversation `branchId` of a run whose profiles came from `custody`. */
export function servedModelsOf(
  storage: Pick<Store, 'eventsOfKinds'>,
  runId: string,
  branchId: string,
  { profiles }: Pick<ModelCustody, 'profiles'>,
): ServedModels {
  const served: ServedModel[] = []
  for (const { detail } of storage.eventsOfKinds(runId, [TURN_SERVED_EVENT])) {
    if (detail?.branchId !== branchId || detail.profileId === served.at(-1)?.profileId) continue
    const { profileId, model } = detail
    if (typeof profileId !== 'string' || typeof model !== 'string')
      throw new Error(`a ${TURN_SERVED_EVENT} event of ${branchId} names no profile and model`)
    const profile = profiles.find(p => p.id === profileId)
    if (profile === undefined) throw new Error(`profile ${profileId} served a turn of another pool`)
    served.push({ providerId: String(profile.values.providerId), profileId, model })
  }
  return served
}

export function servedCountsOf(trials: readonly ServedModels[]): ServedCounts {
  const counts = new Map<string, ServedModel & { trials: number }>()
  for (const served of trials) {
    const inTrial = new Map(
      served.map(({ providerId, profileId, model }) => [
        JSON.stringify([providerId, profileId, model]),
        { providerId, profileId, model },
      ]),
    )
    for (const [id, by] of inTrial)
      counts.set(id, { ...by, trials: (counts.get(id)?.trials ?? 0) + 1 })
  }
  return {
    combinations: [...counts.values()],
    servedByNone: trials.filter(served => served.length === 0).length,
  }
}

/** The `served` field of a recorded trial; `null` when it is none. */
export function decodeServedModels(value: unknown): ServedModels | null {
  if (!Array.isArray(value)) return null
  const served = value.flatMap((v: unknown): ServedModel[] => {
    const { providerId, profileId, model } = (v ?? {}) as Partial<Record<string, unknown>>
    return typeof providerId === 'string' &&
      typeof profileId === 'string' &&
      typeof model === 'string'
      ? [{ providerId, profileId, model }]
      : []
  })
  return served.length === value.length ? served : null
}

export const servedText = ({ combinations, servedByNone }: ServedCounts): string =>
  [
    ...combinations.map(
      ({ providerId, profileId, model, trials }) =>
        `${model} (provider ${providerId}, profile ${profileId}) ${trials}`,
    ),
    `no model ${servedByNone}`,
  ].join(', ')
