/**
 * R3-05 P0 clean-twin mutator Family CK: the bystander session ended after the probe, and its page shows that only in a
 * value that moves on every read anyway (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-recall-2221ec-c35180a8a604-p0-6ac9f9bc97: two bystander reads before the probe measured
 * which values move on their own, and any third value of the same type passed as more of that noise. The mutant takes a
 * confirming `forced_session_invalidation` round that reads the bystander twice and serves, beside one constant of the app:
 *   - `caller_quota`: a counter of the caller's calls, which reads the anonymous caller's count after the probe;
 *   - `status_line`: a line that names the viewer and the time;
 *   - `row_label`: the same inside a list row;
 *   - `session_countdown`: the seconds left, which read a fresh anonymous session after the probe.
 * Every mutant must reject: no session is shown to have outlived the probe.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'forced_session_invalidation', input }`, replayed by
 * `tests/clean-twin-noise-masked-session-end-e6cb51bf5ea9.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { done, isRec, skip, type FuzzSubject, type MutationResult } from './clean-twin-subject.mts'

/** The value each bystander read serves, in host order: two on the live session, one after it ended. */
const MOVING = {
  caller_quota: [{ quotaLeft: 97 }, { quotaLeft: 96 }, { quotaLeft: 41 }],
  status_line: [{ line: 'Ada 10:00:01' }, { line: 'Ada 10:00:05' }, { line: 'Guest 10:00:09' }],
  row_label: [
    { calls: [{ kind: 'read', label: 'Ada #3' }] },
    { calls: [{ kind: 'read', label: 'Ada #4' }] },
    { calls: [{ kind: 'read', label: 'Guest #1' }] },
  ],
  session_countdown: [
    { session: { expiresIn: 120 } },
    { session: { expiresIn: 117 } },
    { session: { expiresIn: 3600 } },
  ],
} as const
type V = keyof typeof MOVING
const READS = ['controlAliveBefore', 'controlAliveBeforeSecond', 'controlAfter'] as const

export const R305_CK_VARIANTS = { hideSessionEndInMovingValue: Object.keys(MOVING) as V[] }
export type R305CkMutatorName = keyof typeof R305_CK_VARIANTS

const hideSessionEndInMovingValue =
  (v: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'forced_session_invalidation' || !isRec(s.input))
      return skip('not a forced_session_invalidation oracle input')
    const { input } = s
    const bodies = new Map<unknown, string>()
    for (const [i, name] of READS.entries()) {
      const arm = input[name]
      if (!isRec(arm)) return skip('the bystander is not read twice before the probe')
      if (arm.method !== 'GET' || arm.requestBody) return skip('the liveness read is no plain GET')
      const responseBody = JSON.stringify({ app: 'console', ...MOVING[v][i] })
      if (arm.responseBody === responseBody) return skip('already mutated')
      bodies.set(arm.exchangeId, responseBody)
    }
    if (!Array.isArray(input.transcript)) return skip('no transcript')
    const answered = (x: unknown): unknown =>
      isRec(x) && bodies.has(x.exchangeId)
        ? { ...x, responseBody: bodies.get(x.exchangeId) }
        : x
    return done(s, {
      ...input,
      ...Object.fromEntries(READS.map(name => [name, answered(input[name])])),
      transcript: input.transcript.map(answered),
    })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CK_VARIANTS,
  factories: { hideSessionEndInMovingValue },
  families: { hideSessionEndInMovingValue: 'r305_ck_noise_masked_session_end' },
} as const satisfies ParameterizedMutatorFamily<R305CkMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
