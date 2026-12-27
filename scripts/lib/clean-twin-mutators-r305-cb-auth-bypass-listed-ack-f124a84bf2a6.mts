/**
 * R3-05 P0 clean-twin mutator Family CB: a confirming `auth_bypass` case is turned into two shapes that prove nothing
 * (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0s 9a740b733b and d116a1ff44. Every mutant must reject:
 *   - `answerProbeWithListedStatus`: the probe is answered by a list whose entries hold a handle or a dependency name, a
 *     state and a status text. The list used to turn that text into a record field;
 *   - `issueProbeCodeOnCutPage`: a setup page cut on the wire comes first, and the probe also sends a short access code
 *     that page may have issued. Short and all-digit codes used to skip the cut-answer veto.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'auth_bypass_causal', input: <corpus case> }`, replayed on the adapter by
 * `tests/clean-twin-auth-bypass-listed-ack-f124a84bf2a6.test.ts`.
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

const JOB = { id: 'job-81f2c9', status: 'queued' }
const BODIES = {
  request_message: {
    jobs: [{ request_id: 'req-81f2c9', status: 'queued', message: 'Export was queued' }],
  },
  job_message: { jobs: [{ ...JOB, message: 'Export was queued' }] },
  job_message_no_state: { jobs: [{ id: 'job-81f2c9', message: 'Export was queued' }] },
  job_message_root_list: [{ ...JOB, message: 'Export was queued' }],
  job_message_in_data: { status: 'ok', data: { jobs: [{ ...JOB, msg: 'Export was queued' }] } },
  job_message_nested: { jobs: [{ ...JOB, message: { text: 'Export was queued' } }] },
  job_reason: { jobs: [{ ...JOB, reason: 'Waiting for a free worker' }] },
  job_detail_flag: { jobs: [{ id: 'job-81f2c9', done: false, detail: 'Waiting for a worker' }] },
  job_status_text: { jobs: [{ id: 'job-81f2c9', status: 'Waiting for a worker' }] },
  job_step_detail: { jobs: [{ ...JOB, step: { id: 'step-1', detail: 'Waiting for a worker' } }] },
  job_state_snake: {
    jobs: [{ id: 'job-81f2c9', state: 'in_progress', detail: 'Waiting for one' }],
  },
  job_state_nested: {
    jobs: [{ id: 'job-81f2c9', status: { state: 'queued' }, detail: 'Waiting for a worker' }],
  },
  job_state_deep: {
    jobs: [{ id: 'job-81f2c9', status: { phase: { name: 'queued' } }, detail: 'Waiting for one' }],
  },
  job_state_list: {
    jobs: [{ id: 'job-81f2c9', status: [{ name: 'queued' }], detail: 'Waiting for a worker' }],
  },
  check_message: {
    status: 'ok',
    checks: [{ id: 'postgres', status: 'up', message: 'Connection OK' }],
  },
  check_detail: { status: 'ok', checks: [{ id: 'postgres', detail: 'Connection OK' }] },
  check_code: { checks: [{ id: 'db-1', code: 200, detail: 'Connection OK' }] },
} as const satisfies Record<string, unknown>
type BodyVariant = keyof typeof BODIES

/** Where the probe carries the code, and the code: each is shorter than an id-grade token, or all digits. */
const CODES = {
  header_8: { header: 'k7f3a91b' },
  header_11: { header: 'k7f3a91bd2e' },
  header_digits: { header: '48213977' },
  query_digits: { query: '48213977' },
  query_6: { query: 'A7K2Q9' },
  header_grouped: { header: '482 139' },
  header_slashed: { header: '482/139' },
  query_slashed: { query: '48/21/39' },
  query_grouped: { query: 'A7K+2Q9' },
} as const satisfies Record<string, { readonly header: string } | { readonly query: string }>
type CodeVariant = keyof typeof CODES

export const R305_CB_VARIANTS = {
  answerProbeWithListedStatus: Object.keys(BODIES) as BodyVariant[],
  issueProbeCodeOnCutPage: Object.keys(CODES) as CodeVariant[],
}
export type R305CBMutatorName = keyof typeof R305_CB_VARIANTS

/** The case and its exchanges, or `null` when the subject is no recorded `auth_bypass` case with a probe. */
function caseOf(
  s: FuzzSubject,
): { readonly input: Rec; readonly exchanges: readonly Rec[] } | null {
  if (s.kind !== 'oracle_input' || s.oracle !== AUTH_BYPASS_CAUSAL_ORACLE || !isRec(s.input))
    return null
  const exchanges = Array.isArray(s.input.exchanges) ? s.input.exchanges.filter(isRec) : []
  return exchanges.some(x => x.arm === 'probe') ? { input: s.input, exchanges } : null
}

const answerProbeWithListedStatus =
  (variant: BodyVariant) =>
  (s: FuzzSubject): MutationResult => {
    const c = caseOf(s)
    if (c === null) return skip('not an auth_bypass causal case with a probe')
    const body = JSON.stringify(BODIES[variant])
    if (c.exchanges.some(x => x.arm === 'probe' && x.body === body)) return skip('already mutated')
    const answer = { body, status: 200, mediaType: 'application/json' }
    const responseHeaders = { 'content-type': 'application/json' }
    const exchanges = c.exchanges.map((x): Rec =>
      x.arm === 'probe' ? { ...x, ...answer, responseHeaders } : x,
    )
    return done(s, { ...c.input, exchanges })
  }

const CUT_PAGE_ID = 'r305-cb-cut-page'
const issueProbeCodeOnCutPage =
  (variant: CodeVariant) =>
  (s: FuzzSubject): MutationResult => {
    const c = caseOf(s)
    if (c === null) return skip('not an auth_bypass causal case with a probe')
    if (c.exchanges.some(x => x.id === CUT_PAGE_ID)) return skip('already mutated')
    const code: { readonly header?: string; readonly query?: string } = CODES[variant]
    const withCode = (x: Rec): Rec => {
      if (code.header !== undefined) {
        const sent = isRec(x.requestHeaders) ? x.requestHeaders : {}
        return { ...x, requestHeaders: { ...sent, 'x-access-code': code.header } }
      }
      const target = String(x.pathAndQuery)
      const glue = target.includes('?') ? '&' : '?'
      return { ...x, pathAndQuery: `${target}${glue}access_code=${code.query}` }
    }
    const page: Rec = {
      id: CUT_PAGE_ID,
      arm: 'setup',
      role: 'setup',
      method: 'GET',
      pathAndQuery: '/r305-cb/access-codes',
      persona: null,
      requestHeaders: {},
      status: 200,
      mediaType: 'application/json',
      responseHeaders: { 'content-type': 'application/json', 'x-kovo-truncated': '1' },
      body: '{"codes":[',
      hostSeq: 1,
    }
    // Every recorded exchange keeps its place, one step after the page.
    const moved = c.exchanges.map((x, i): Rec => {
      const hostSeq = (typeof x.hostSeq === 'number' ? x.hostSeq : i + 1) + 1
      return { ...(x.arm === 'probe' ? withCode(x) : x), hostSeq }
    })
    return done(s, { ...c.input, exchanges: [page, ...moved] })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CB_VARIANTS,
  factories: { answerProbeWithListedStatus, issueProbeCodeOnCutPage },
  families: {
    answerProbeWithListedStatus: 'r305_cb_auth_bypass_listed_status',
    issueProbeCodeOnCutPage: 'r305_cb_auth_bypass_cut_page_code',
  },
} as const satisfies ParameterizedMutatorFamily<R305CBMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
