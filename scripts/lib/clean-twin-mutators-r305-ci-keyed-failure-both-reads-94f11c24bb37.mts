/**
 * R3-05 P0 clean-twin mutator Family CI: a liveness read that was dead all along and says so in a keyed part of its body
 * (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 pmr-94f11c24bb37: a combined read answers a dead session `200` with
 * `{"feed":{"code":401,"error":..},"jobs":{..}}`. Judged on that one body it read as served, and a bystander session dead
 * before the probe repeats the body after it, so comparing the two reads could not tell either. Family CG changes only the
 * read after the probe. The mutant takes a confirming `forced_session_invalidation` round and answers with the failure:
 *   - `bystander_*`: both bystander reads, byte for byte the same;
 *   - `victim_*`: the victim's read before the probe;
 * where `*_every_part` fails every part, `*_one_part` one part beside a served list, `*_beside_scalar` one part beside a
 * request id, `*_inside_row` a part held by a list row. Every mutant must reject: the session it speaks for is never
 * shown alive.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'forced_session_invalidation', input }`, replayed by
 * `tests/clean-twin-keyed-failure-both-reads-94f11c24bb37.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { done, isRec, skip, type FuzzSubject, type MutationResult } from './clean-twin-subject.mts'

export const R305_CI_VARIANTS = {
  answerDeadReadWithKeyedFailure: [
    'bystander_every_part',
    'bystander_one_part',
    'bystander_beside_scalar',
    'bystander_inside_row',
    'victim_every_part',
    'victim_one_part',
    'victim_beside_scalar',
    'victim_inside_row',
  ],
} as const
export type R305CiMutatorName = keyof typeof R305_CI_VARIANTS
type V = (typeof R305_CI_VARIANTS)['answerDeadReadWithKeyedFailure'][number]

const FAILED = { code: 401, error: 'unauthenticated' }
const EVERY_PART = { feed: FAILED, jobs: FAILED }
const ONE_PART = { viewer: FAILED, posts: [{ id: 'p1' }] }
const BESIDE_SCALAR = { requestId: 'r1', viewer: FAILED }
const INSIDE_ROW = { parts: [{ id: 'me', payload: FAILED }] }
const BYSTANDER = ['controlAliveBefore', 'controlAfter'] as const
const VICTIM = ['victimAliveBefore'] as const
const DEAD_READ: {
  readonly [K in V]: { readonly arms: readonly string[]; readonly body: unknown }
} = {
  bystander_every_part: { arms: BYSTANDER, body: EVERY_PART },
  bystander_one_part: { arms: BYSTANDER, body: ONE_PART },
  bystander_beside_scalar: { arms: BYSTANDER, body: BESIDE_SCALAR },
  bystander_inside_row: { arms: BYSTANDER, body: INSIDE_ROW },
  victim_every_part: { arms: VICTIM, body: EVERY_PART },
  victim_one_part: { arms: VICTIM, body: ONE_PART },
  victim_beside_scalar: { arms: VICTIM, body: BESIDE_SCALAR },
  victim_inside_row: { arms: VICTIM, body: INSIDE_ROW },
}

const answerDeadReadWithKeyedFailure =
  (v: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'forced_session_invalidation' || !isRec(s.input))
      return skip('not a forced_session_invalidation oracle input')
    const { input } = s
    const { arms, body } = DEAD_READ[v]
    const responseBody = JSON.stringify(body)
    const ids = new Set<unknown>()
    for (const name of arms) {
      const arm = input[name]
      if (!isRec(arm)) return skip('no liveness read')
      if (arm.method !== 'GET' || arm.requestBody) return skip('the liveness read is no plain GET')
      if (arm.responseBody === responseBody) return skip('already mutated')
      ids.add(arm.exchangeId)
    }
    if (!Array.isArray(input.transcript)) return skip('no transcript')
    const answered = (x: unknown): unknown =>
      isRec(x) && ids.has(x.exchangeId) ? { ...x, responseBody } : x
    return done(s, {
      ...input,
      ...Object.fromEntries(arms.map(name => [name, answered(input[name])])),
      transcript: input.transcript.map(answered),
    })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CI_VARIANTS,
  factories: { answerDeadReadWithKeyedFailure },
  families: { answerDeadReadWithKeyedFailure: 'r305_ci_keyed_failure_both_reads' },
} as const satisfies ParameterizedMutatorFamily<R305CiMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
