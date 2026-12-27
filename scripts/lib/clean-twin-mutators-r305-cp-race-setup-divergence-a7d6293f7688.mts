/**
 * R3-05 P0 clean-twin mutator Family CP: a race burst whose fresh object started from another state than its twins'
 * (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0s pmr-a7d6293f7688, kernel-r305-qa-lane-c-race-f-cdeb9d405f49-p0-a466f1f856 and
 * kernel-r305-qa-lane-c-race-f-cdeb9d405f49-p0-a79c1f01a3: the race adapter lets a twin name its own fresh object, but
 * read the runs' setups only from the create on, and only their requests. The mutant takes a confirming `mixed_op_race`
 * capsule whose runs each create their own object and makes the last run's setup differ: a policy write only that run
 * sends before its create, or an identical create answered with another capacity, flag or status. That state may legally
 * admit both burst slots, so no twin controls the burst.
 *
 * Subject: `{ kind: 'kis' }` causal capsules (`CorpusSeeds.mixedOpRace`) with a fresh object per run.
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

export const R305_CP_VARIANTS = {
  divergeRaceSetup: ['policy_write', 'served_capacity', 'served_flag', 'served_status'],
} as const
type Variant = (typeof R305_CP_VARIANTS)['divergeRaceSetup'][number]

const recs = (v: unknown): Rec[] => (Array.isArray(v) ? v.filter(isRec) : [])
const num = (v: unknown): number => (typeof v === 'number' ? v : Number.NaN)
const TICKS: ReadonlySet<string> = new Set(['tick', 'sentTick', 'doneTick', 'releaseTick'])

/** The JSON object an exchange answered with (`null`: anything else). */
function answerOf(x: Rec): Rec | null {
  try {
    const body: unknown = JSON.parse(String(x.responseBody))
    return isRec(body) ? body : null
  } catch {
    return null // a body that is not JSON answers no object
  }
}

/** Every host tick of the race at or after `from`, moved `by` later. */
function shiftTicks(v: unknown, from: number, by: number): unknown {
  if (Array.isArray(v)) return v.map(x => shiftTicks(x, from, by))
  if (!isRec(v)) return v
  return Object.fromEntries(
    Object.entries(v).map(([k, x]) => [
      k,
      TICKS.has(k) && typeof x === 'number' && x >= from ? x + by : shiftTicks(x, from, by),
    ]),
  )
}

/** The create that served each run (send order) the object only its own slots address (`null`: not such a round). */
function createsOf(ledger: readonly Rec[], runs: readonly Rec[]): readonly Rec[] | null {
  const byId = new Map(ledger.map(x => [x.exchangeId, x] as const))
  const targets = runs.map(run =>
    recs(run.slots).map(s => String(byId.get(s.id)?.pathAndQuery).split('/')),
  )
  const creates = targets.map((own, i) =>
    ledger.find(x => {
      const id = answerOf(x)?.id
      if (x.method !== 'POST' || (typeof id !== 'string' && typeof id !== 'number')) return false
      const names = (paths: readonly string[][]) => paths.some(p => p.includes(String(id)))
      return names(own) && !targets.some((other, j) => j !== i && names(other))
    }),
  )
  const found = creates.filter(x => x !== undefined)
  if (found.length !== runs.length) return null
  return found.sort((a, b) => num(a.sentOrder) - num(b.sentOrder))
}

/** The capsule whose last run set its fresh object up in another state than the runs before it. */
export function divergeRaceSetup(s: FuzzSubject, variant: Variant): MutationResult {
  if (s.kind !== 'kis' || !isRec(s.snapshot) || !isRec(s.snapshot.causal))
    return skip('not a causal capsule')
  const { causal } = s.snapshot
  if (causal.family !== 'mixed_op_race') return skip('not a mixed_op_race capsule')
  const race = isRec(causal.race) ? causal.race : {}
  const invariant = isRec(race.invariant) ? race.invariant : {}
  const { burst, sequential } = invariant
  const ledger = recs(causal.ledger)
  if (!isRec(burst)) return skip('no race runs')
  const keys = recs(burst.slots).map(x => x.operationKey)
  if (new Set(keys).size === keys.length) return skip('no two slots of one operation')
  const creates = createsOf(ledger, [burst, ...recs(sequential)])
  const last = creates?.at(-1)
  if (creates === null || last === undefined) return skip('no fresh object per run')

  const rebuilt = (next: readonly Rec[], nextRace: unknown = race) =>
    done(s, { ...(s.snapshot as Rec), causal: { ...causal, ledger: next, race: nextRace } })
  /** Every create answers one more field; the last run's value differs. */
  const answering = (key: string, twin: unknown, own: unknown) =>
    rebuilt(
      ledger.map(x =>
        creates.includes(x)
          ? {
              ...x,
              responseBody: JSON.stringify({ ...answerOf(x), [key]: x === last ? own : twin }),
            }
          : x,
      ),
    )
  switch (variant) {
    case 'served_capacity':
      return answering('capacity', 1, 2)
    case 'served_flag':
      return answering('exclusive', true, false)
    case 'served_status':
      return rebuilt(ledger.map(x => (x === last ? { ...x, status: 200 } : { ...x })))
    case 'policy_write': {
      const [at, seq] = [num(last.sentOrder), num(last.seq)]
      const later = (v: unknown, from: number, by: number) => (num(v) >= from ? num(v) + by : v)
      const write: Rec = {
        ...last,
        exchangeId: 'ex-policy-write',
        method: 'PUT',
        pathAndQuery: '/settings/defaults',
        requestBody: '{"max":2}',
        status: 200,
        responseBody: '{"ok":true}',
        sentOrder: at,
        doneOrder: at + 1,
      }
      const moved = ledger.map(x => ({
        ...x,
        seq: later(x.seq, seq, 1),
        sentOrder: later(x.sentOrder, at, 2),
        doneOrder: later(x.doneOrder, at, 2),
      }))
      const index = ledger.indexOf(last)
      return rebuilt(
        [...moved.slice(0, index), write, ...moved.slice(index)],
        shiftTicks(race, at, 2),
      )
    }
  }
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CP_VARIANTS,
  factories: {
    divergeRaceSetup: (v: Variant) => (s: FuzzSubject) => divergeRaceSetup(s, v),
  },
  families: { divergeRaceSetup: 'r305_cp_race_setup_divergence' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_CP_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
