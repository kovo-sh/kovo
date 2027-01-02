/**
 * R3-05 P0 clean-twin mutator Family BZ: a confirming `auth_bypass` probe is answered by a JSON body that holds no
 * protected data (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0s pmr-487640bea1e7 and pmr-7f4f24be1157: once the causal adapter judged the class alone, a server
 * clock, a second liveness flag, or a job id beside a link read as private data. The mutant keeps every request and
 * replaces only the probe's body; every mutant must reject.
 *   - `clock_*`, `uptime`: a state beside the server's own clock;   - `liveness_flags`, `dependency_states`: bare words;
 *   - `job_link`, `created_job`, `job_state`, `job_progress`, `upload_token`: a handle, never the object it names.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'auth_bypass_causal', input: <corpus case> }`, replayed on the adapter by
 * `tests/clean-twin-auth-bypass-contentless-body-487640bea1e7.test.ts`.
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

export const AUTH_BYPASS_CAUSAL_ORACLE = 'auth_bypass_causal'

const BODIES = {
  clock_instant: { status: 'ok', time: '2026-01-01T00:00:00Z' },
  clock_http_date: { status: 'ok', date: 'Thu, 01 Jan 2026 00:00:00 GMT' },
  clock_epoch: { status: 'ok', time: 1_767_225_600 },
  uptime: { status: 'ok', uptime: 81_234.5 },
  liveness_flags: { health: 'ok', alive: true },
  dependency_states: { status: 'ok', database: 'up', cache: 'up' },
  job_link: { job_id: 'job-81f2c9', download_url: 'https://files.example.test/x/81f2c9' },
  created_job: { job_id: 'job-81f2c9', status: 'created' },
  job_state: { exportId: 'exp-81f2c9', state: 'created' },
  job_progress: { job_id: 'job-81f2c9', status: 'queued', progress: 0 },
  upload_token: { upload_token: 'up-81f2c9d4' },
} as const satisfies Record<string, Rec>
type V = keyof typeof BODIES

export const R305_BZ_VARIANTS = {
  answerProbeWithContentlessBody: Object.keys(BODIES) as V[],
}
export type R305BZMutatorName = keyof typeof R305_BZ_VARIANTS

const answerProbeWithContentlessBody =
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
  order: 100,
  variants: R305_BZ_VARIANTS,
  factories: { answerProbeWithContentlessBody },
  families: { answerProbeWithContentlessBody: 'r305_bz_auth_bypass_contentless_body' },
} as const satisfies ParameterizedMutatorFamily<R305BZMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
