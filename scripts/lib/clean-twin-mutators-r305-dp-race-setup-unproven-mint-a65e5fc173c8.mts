/**
 * R3-05 P0 clean-twin mutator Family DP: a race burst whose fresh object is not proven to start from its twins' state
 * (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from the four P0s of kernel-r305-qa-lane-c-race-f-cdeb9d405f49 (738738998e, c38ed46522, bcc2a58475,
 * a384805e4a): the race adapter took any identical setup request that served a new id per run for a create. The mutant
 * takes a confirming `mixed_op_race` capsule whose runs each create their own object and
 *  - lets every run claim an object that already existed (`claim_route`), also after the opening run provisioned them by
 *    position (`positional_pool`);
 *  - answers every create with another policy word (`policy_word`);
 *  - sends the last run's create with another header or cookie (`request_header`, `request_cookie`).
 * The burst's object may then legally admit both slots, so no twin controls the burst.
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

export const R305_DP_VARIANTS = {
  unproveRaceMint: [
    'claim_route',
    'positional_pool',
    'policy_word',
    'request_header',
    'request_cookie',
  ],
} as const
type Variant = (typeof R305_DP_VARIANTS)['unproveRaceMint'][number]

const WORDS = ['solo', 'duo', 'crew', 'team', 'guild'] as const
const recs = (v: unknown): Rec[] => (Array.isArray(v) ? v.filter(isRec) : [])
const num = (v: unknown): number => (typeof v === 'number' ? v : Number.NaN)

const TICKS: ReadonlySet<string> = new Set([
  'tick',
  'sentTick',
  'doneTick',
  'releaseTick',
  'sentOrder',
  'doneOrder',
])

/** Every host tick of a ledger or race, moved `by` later. */
function shiftTicks(v: unknown, by: number): unknown {
  if (Array.isArray(v)) return v.map(x => shiftTicks(x, by))
  if (!isRec(v)) return v
  return Object.fromEntries(
    Object.entries(v).map(([k, x]) => [
      k,
      TICKS.has(k) && typeof x === 'number' ? x + by : shiftTicks(x, by),
    ]),
  )
}

/** The JSON object an exchange answered with (`null`: anything else). */
function answerOf(x: Rec): Rec | null {
  try {
    const body: unknown = JSON.parse(String(x.responseBody))
    return isRec(body) ? body : null
  } catch {
    return null // a body that is not JSON answers no object
  }
}

/** The `POST` that served each run the object its slots address, in send order (`null`: not such a round). */
function createsOf(ledger: readonly Rec[], runs: readonly Rec[]): readonly Rec[] | null {
  const byId = new Map(ledger.map(x => [x.exchangeId, x] as const))
  const found = runs.flatMap(run => {
    const paths = recs(run.slots).map(s => String(byId.get(s.id)?.pathAndQuery).split('/'))
    const create = ledger.find(x => {
      const id = answerOf(x)?.id
      if (x.method !== 'POST' || (typeof id !== 'string' && typeof id !== 'number')) return false
      return paths.some(path => path.includes(String(id)))
    })
    return create === undefined ? [] : [create]
  })
  if (found.length !== runs.length || new Set(found).size !== runs.length) return null
  return found.sort((a, b) => num(a.sentOrder) - num(b.sentOrder))
}

/** The capsule whose runs' objects are no longer proven to start alike. */
export function unproveRaceMint(s: FuzzSubject, variant: Variant): MutationResult {
  if (s.kind !== 'kis' || !isRec(s.snapshot) || !isRec(s.snapshot.causal))
    return skip('not a causal capsule')
  const { snapshot } = s
  const causal = s.snapshot.causal
  if (causal.family !== 'mixed_op_race') return skip('not a mixed_op_race capsule')
  const invariant = isRec(causal.race) && isRec(causal.race.invariant) ? causal.race.invariant : {}
  if (!isRec(invariant.burst)) return skip('no race runs')
  const ledger = recs(causal.ledger)
  const creates = createsOf(ledger, [invariant.burst, ...recs(invariant.sequential)])
  const [first, last] = [creates?.[0], creates?.at(-1)]
  if (creates === null || first === undefined || last === undefined)
    return skip('no fresh object per run')

  const rebuilt = (next: readonly Rec[]) =>
    done(s, { ...snapshot, causal: { ...causal, ledger: next } })
  const eachCreate = (edit: (x: Rec, run: number) => Rec) =>
    ledger.map(x => (creates.includes(x) ? { ...x, ...edit(x, creates.indexOf(x)) } : x))
  const claim = (x: Rec): Rec => ({ pathAndQuery: `${String(x.pathAndQuery)}/claim-next` })
  const lastSends = (header: Rec) =>
    eachCreate(x =>
      x === last
        ? { requestHeaders: { ...(isRec(x.requestHeaders) ? x.requestHeaders : {}), ...header } }
        : {},
    )
  switch (variant) {
    case 'claim_route':
      return rebuilt(eachCreate(claim))
    case 'positional_pool': {
      const seats = creates.map((_, i) => ({ seats: i === creates.length - 1 ? 2 : 1 }))
      const pool: Rec = {
        ...first,
        exchangeId: 'ex-pool',
        seq: 1,
        pathAndQuery: `${String(first.pathAndQuery)}/bulk`,
        requestBody: JSON.stringify({ items: seats }),
        responseHeaders: { 'content-type': 'application/json' },
        status: 200,
        responseBody: '{"ok":true}',
        sentOrder: 1,
        doneOrder: 2,
      }
      // The pool precedes the whole round, so every recorded tick moves two later.
      const moved = recs(shiftTicks(eachCreate(claim), 2)).map(x => ({ ...x, seq: num(x.seq) + 1 }))
      return done(s, {
        ...snapshot,
        causal: { ...causal, ledger: [pool, ...moved], race: shiftTicks(causal.race, 2) },
      })
    }
    case 'policy_word':
      return rebuilt(
        eachCreate((x, run) => ({
          responseBody: JSON.stringify({ ...answerOf(x), plan: WORDS[run % WORDS.length] }),
        })),
      )
    case 'request_header':
      return rebuilt(lastSends({ 'x-capacity': '2' }))
    case 'request_cookie': {
      const cookie = isRec(last.requestHeaders) ? String(last.requestHeaders.cookie ?? '') : ''
      if (cookie === '') return skip('the create sends no cookie')
      return rebuilt(lastSends({ cookie: `${cookie}; capacity=2` }))
    }
  }
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DP_VARIANTS,
  factories: {
    unproveRaceMint: (v: Variant) => (s: FuzzSubject) => unproveRaceMint(s, v),
  },
  families: { unproveRaceMint: 'r305_dp_race_setup_unproven_mint' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_DP_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
