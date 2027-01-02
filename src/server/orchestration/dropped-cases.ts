/** The cases one pass of the review dropped because other writes had changed the copy their proof ran on. */
import { alternateWitnessRefsOf, ownWitnessRefOf } from '../../lead.ts'
import { foldHostMarkers } from '../core/url/host-marker-path.ts'
import type { DroppedCase } from '../engine/coding-swarm/dropped-cases.ts'
import { stateUniverseOf } from '../verify/policy-corroboration/fork-universe-scope.ts'
import { rawEventOf } from '../verify/policy-corroboration/state-pollution.ts'
import type { SettledChoices } from '../verify/policy-corroboration/unified-intake.ts'
import type { RunEvidence } from './run-evidence.ts'

/** One per witness of each such lead, but never a probe that the review still argues for another lead. */
export function droppedCasesOf(
  settledChoices: SettledChoices,
  { snapshotOf, readExchange }: Pick<RunEvidence, 'snapshotOf' | 'readExchange'>,
): readonly DroppedCase[] {
  const choices = [...settledChoices].map(([lead, { choice }]) => ({ lead, choice }))
  const argued = new Set(
    choices.flatMap(({ choice }) =>
      choice.kind === 'argued' ? [choice.settled.effect.probeExchangeId] : [],
    ),
  )
  return choices.flatMap(({ lead, choice }) => {
    if (choice.kind !== 'decided' || choice.intake.kind !== 'excluded') return []
    if (choice.intake.reason !== 'state_pollution') return []
    const changedBy = choice.intake.pollution.flatMap(({ causes, events }) => {
      const writes = causes.kind === 'exchanges' ? causes.ids.map(readExchange) : []
      const named = writes.flatMap(w =>
        w === null ? [] : [rawEventOf({ ...w, path: foldHostMarkers(w.path) })],
      )
      return named.length === 0 ? events.map(foldHostMarkers) : named
    })
    return [ownWitnessRefOf(lead), ...(alternateWitnessRefsOf(lead) ?? [])].flatMap(ref => {
      const capsule = ref === null ? null : snapshotOf(ref)
      const probe = capsule?.facts.find(f => f.exchangeId === capsule.claims.probe)
      if (probe === undefined || argued.has(probe.exchangeId)) return []
      const ranOn = stateUniverseOf(probe)
      return [{ probeExchangeId: probe.exchangeId, ranOn, changedBy: [...new Set(changedBy)] }]
    })
  })
}
