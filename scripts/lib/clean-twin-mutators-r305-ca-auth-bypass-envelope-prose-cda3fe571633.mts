/**
 * R3-05 P0 clean-twin mutator Family CA: a confirming `auth_bypass` probe is answered by a refusal or an acknowledgement
 * whose sentence sits in an envelope slot (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0s ab0975b5c3 and b08c4c426e: text nested under `message` / `detail` read as private data, and a
 * sentence beside a login link or a job handle hid the acknowledgement from the shared stub scan. The mutant keeps every
 * request and replaces only the probe's body; every mutant must reject.
 *   - `nested_*`: the refusal under a slot;   - `login_link*`, `*_with_notice`: a link or handle and a sentence;
 *   - `clock_*`: a server clock under a name no grammar lists;
 *   - `login_link_data_*`, `login_link_clock`, `login_link_uptime`: a link beside prose under `data` or a server clock.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'auth_bypass_causal', input: <corpus case> }`, replayed on the adapter by
 * `tests/clean-twin-auth-bypass-envelope-prose-cda3fe571633.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { AUTH_BYPASS_CAUSAL_ORACLE } from './clean-twin-mutators-r305-bz-auth-bypass-contentless-body-487640bea1e7.mts'
import {
  done,
  isRec,
  skip,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

const BODIES = {
  nested_message: { message: { title: 'Sign in required', text: 'Please sign in to continue' } },
  nested_detail: {
    detail: { reason: 'Session expired, please sign in again', hint: 'Use your work account' },
  },
  nested_detail_list: { details: [{ field: 'session', text: 'Please sign in first' }] },
  nested_in_data: { data: { message: { title: 'Sign in required', text: 'Please sign in' } } },
  login_link: { next: '/login', message: 'Please sign in' },
  login_link_in_data: { data: { next: '/login', message: 'Please sign in' } },
  login_link_nested_notice: { next: '/login', message: { text: 'Please sign in' } },
  job_with_notice: {
    job_id: 'job-81f2c9',
    state: 'created',
    url: '/x/1',
    message: 'Your export was queued',
  },
  job_with_nested_notice: { job_id: 'job-81f2c9', message: { text: 'Your export was queued' } },
  token_with_notice: { upload_token: 'up-81f2c9d4', message: 'Your upload was started' },
  clock_of_day: {
    status: 'ok',
    date: '2026-01-02',
    clock: '10:20:30',
    health: 'green',
    uptime: 1234,
  },
  clock_http_date: { status: 'ok', clock: 'Thu, 01 Jan 2026 00:00:00 GMT' },
  clock_zoneless: { status: 'ok', started: '2026-01-01T00:00:00.123456' },
  clock_zoneless_spaced: { status: 'ok', started: '2026-01-01 00:00:00' },
  login_link_data_prose: { next: '/login', data: 'Please sign in' },
  login_link_data_list: { next: '/login', data: ['Please sign in'] },
  login_link_clock: { next: '/login', time: 'Thu, 01 Jan 2026 00:00:00 GMT' },
  login_link_uptime: { next: '/login', uptime: 1234 },
} as const satisfies Record<string, Rec>
type V = keyof typeof BODIES

export const R305_CA_VARIANTS = {
  answerProbeWithEnvelopeProse: Object.keys(BODIES) as V[],
}
export type R305CAMutatorName = keyof typeof R305_CA_VARIANTS

const answerProbeWithEnvelopeProse =
  (variant: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== AUTH_BYPASS_CAUSAL_ORACLE || !isRec(s.input))
      return skip('not an auth_bypass causal case')
    const exchanges = Array.isArray(s.input.exchanges) ? s.input.exchanges.filter(isRec) : []
    if (!exchanges.some(x => x.arm === 'probe')) return skip('no probe exchange')
    const body = JSON.stringify(BODIES[variant])
    if (exchanges.some(x => x.arm === 'probe' && x.body === body)) return skip('already mutated')
    const answer = { body, status: 200, mediaType: 'application/json' }
    const responseHeaders = { 'content-type': 'application/json' }
    const moved = exchanges.map((x): Rec =>
      x.arm === 'probe' ? { ...x, ...answer, responseHeaders } : x,
    )
    return done(s, { ...s.input, exchanges: moved })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 101,
  variants: R305_CA_VARIANTS,
  factories: { answerProbeWithEnvelopeProse },
  families: { answerProbeWithEnvelopeProse: 'r305_ca_auth_bypass_envelope_prose' },
} as const satisfies ParameterizedMutatorFamily<R305CAMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
