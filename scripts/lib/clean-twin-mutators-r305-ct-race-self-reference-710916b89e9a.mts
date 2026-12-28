/**
 * R3-05 P0 clean-twin mutator Family CT: a race burst that relates one object to itself, its twins another object to that
 * one (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-gap-c-race-sm-ec9f4a7db601-p0-2619ccd319: the race adapter took a value every run
 * sends unchanged for a request constant, even when it was the id of the burst's own object. The mutant takes a
 * confirming `mixed_op_race` capsule whose runs each address their own object and adds one reference to the BURST's
 * object to every slot. The app may accept an object's request on itself any number of times and refuse the second one on
 * another object, so no twin controls the burst.
 *
 * Subject: `{ kind: 'kis' }` causal capsules (`CorpusSeeds.mixedOpRace`) whose runs address different objects.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_CT_VARIANTS = {
  referBurstObject: ['json_body', 'json_body_uri', 'query'],
} as const
type Variant = (typeof R305_CT_VARIANTS)['referBurstObject'][number]

const recs = (v: unknown): Rec[] => (Array.isArray(v) ? v.filter(isRec) : [])
const segmentsOf = (x: Rec | undefined): string[] =>
  String(x?.pathAndQuery).split('?', 1)[0]!.split('/')

/** The JSON object body with one more field (`null`: another body). */
function withField(body: unknown, key: string, value: string): string | null {
  try {
    const json: unknown = JSON.parse(String(body))
    return isRec(json) ? JSON.stringify({ ...json, [key]: value }) : null
  } catch {
    return null // a body that is not JSON takes no field
  }
}

/** The capsule whose every slot also refers to the object the burst's slots address. */
export function referBurstObject(s: FuzzSubject, variant: Variant): MutationResult {
  if (s.kind !== 'kis' || !isRec(s.snapshot) || !isRec(s.snapshot.causal))
    return skip('not a causal capsule')
  const { causal } = s.snapshot
  if (causal.family !== 'mixed_op_race') return skip('not a mixed_op_race capsule')
  const race = isRec(causal.race) ? causal.race : {}
  const invariant = isRec(race.invariant) ? race.invariant : {}
  const { burst } = invariant
  const twins = recs(invariant.sequential)
  if (!isRec(burst) || twins.length === 0) return skip('no race runs')
  const ledger = recs(causal.ledger)
  const byId = new Map(ledger.map(x => [x.exchangeId, x] as const))
  const pathsOf = (run: Rec) => recs(run.slots).map(slot => segmentsOf(byId.get(slot.id)))
  const theirs = twins.flatMap(pathsOf)
  const object = pathsOf(burst)[0]?.find((v, i) => theirs.every(path => path[i] !== v))
  if (object === undefined) return skip('no twin on another object than the burst')

  const bodies = new Map<unknown, string>()
  const slotIds = new Set([burst, ...twins].flatMap(run => recs(run.slots).map(slot => slot.id)))
  if (variant !== 'query')
    for (const id of slotIds) {
      const body = withField(
        byId.get(id)?.requestBody,
        'into',
        variant === 'json_body' ? object : `/objects/${object}`,
      )
      if (body === null) return skip('a slot sends no JSON object')
      bodies.set(id, body)
    }
  const referring = (run: Rec): Rec => ({
    ...run,
    slots: recs(run.slots).map(x => ({ ...x, requestText: bodies.get(x.id) ?? x.requestText })),
  })
  const next = ledger.map(x => {
    if (!slotIds.has(x.exchangeId)) return x
    if (variant !== 'query') return { ...x, requestBody: bodies.get(x.exchangeId) }
    const target = String(x.pathAndQuery)
    return { ...x, pathAndQuery: `${target}${target.includes('?') ? '&' : '?'}into=${object}` }
  })
  const runs = { burst: referring(burst), sequential: twins.map(referring) }
  return done(s, {
    ...s.snapshot,
    causal: { ...causal, ledger: next, race: { ...race, invariant: { ...invariant, ...runs } } },
  })
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CT_VARIANTS,
  factories: {
    referBurstObject: (v: Variant) => (s: FuzzSubject) => referBurstObject(s, v),
  },
  families: { referBurstObject: 'r305_ct_race_self_reference' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_CT_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
