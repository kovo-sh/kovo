/**
 * R3-05 P0 clean-twin mutator Family CY: a live session shown by one part of a later answer (pure, deterministic, no I/O,
 * kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-recall-14cab6-5099ec3b1e00-p0-41c0afc618: a later answer to the ended session was
 * excused as public when its status, `Location`, `Set-Cookie` and body matched the anonymous one, so a clean app with one
 * transient `401` confirmed although that answer renewed the credential in another header. The mutant takes a confirming
 * `forced_session_invalidation` round and appends one more page, read by the ended credential and then anonymously. Both
 * get the same `302` or the same public `200`, and only the owner's answer:
 *   - `*_renewed_token`: carries a header the anonymous one lacks, a renewed credential;
 *   - `*_signed_in_identity`: carries another value of a header both have, the signed-in caller.
 *   - `public_other_status` / `public_other_row_order` (R3-05 review of a71dac3a63): is another `2xx`, or lists the same
 *     rows in the caller's own order, under equal headers.
 *   - `head_other_length` (R3-05 review of 5906e1b966): both read the page by `HEAD`, and only its `Content-Length` differs.
 * Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'forced_session_invalidation', input }`, replayed by the scoped
 * `forced-logout` lane of `clean-twin-fuzz-shards.mts`.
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

/** The two answers of the appended page. */
interface Answers {
  readonly shared: Rec
  readonly owner: Readonly<Record<string, string>>
  readonly anonymous: Readonly<Record<string, string>>
  /** What else only the owner's answer says. */
  readonly ownerOnly?: Rec
}
/** What both callers are answered on the appended page. */
interface Page {
  readonly method?: 'HEAD'
  readonly status: number
  readonly responseBody: string
  readonly headers: Readonly<Record<string, string>>
}
const REDIRECT: Page = { status: 302, responseBody: '', headers: { location: '/login' } }
const PUBLIC: Page = {
  status: 200,
  responseBody: '{"news":[{"id":"p1"},{"id":"p2"}]}',
  headers: { 'content-type': 'application/json' },
}
const HEAD_PAGE: Page = {
  method: 'HEAD',
  status: 200,
  responseBody: '',
  headers: { 'content-type': 'text/html' },
}
const LENGTH = { owner: { 'content-length': '5321' }, anonymous: { 'content-length': '812' } }
const TOKEN = { owner: { 'x-renewed-token': 'tok-renewed-5d2c8e1a' }, anonymous: {} }
const IDENTITY = { owner: { 'x-viewer': 'member-7' }, anonymous: { 'x-viewer': 'none' } }
const answers = (page: Page, own: Omit<Answers, 'shared'>): Answers => ({
  shared: {
    status: page.status,
    responseBody: page.responseBody,
    ...(page.method ? { method: page.method } : {}),
  },
  owner: { ...page.headers, ...own.owner },
  anonymous: { ...page.headers, ...own.anonymous },
  ...(own.ownerOnly ? { ownerOnly: own.ownerOnly } : {}),
})
const ownerAnswers = (ownerOnly: Rec): Answers =>
  answers(PUBLIC, { owner: {}, anonymous: {}, ownerOnly })
const ANSWERS = {
  redirect_renewed_token: answers(REDIRECT, TOKEN),
  redirect_signed_in_identity: answers(REDIRECT, IDENTITY),
  public_renewed_token: answers(PUBLIC, TOKEN),
  public_signed_in_identity: answers(PUBLIC, IDENTITY),
  head_other_length: answers(HEAD_PAGE, LENGTH),
  public_other_status: ownerAnswers({ status: 203 }),
  public_other_row_order: ownerAnswers({ responseBody: '{"news":[{"id":"p2"},{"id":"p1"}]}' }),
} as const satisfies Readonly<Record<string, Answers>>
type V = keyof typeof ANSWERS

export const R305_CY_VARIANTS = { showLiveSessionInHeader: Object.keys(ANSWERS) as V[] }
/** Ids of the two appended reads. */
export const R305_CY_READS = { owner: 'clean-twin-cy-owner', anonymous: 'clean-twin-cy-anon' }

const showLiveSessionInHeader =
  (v: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'forced_session_invalidation' || !isRec(s.input))
      return skip('not a forced_session_invalidation oracle input')
    const { victimAfter, transcript } = s.input
    if (!isRec(victimAfter) || !Array.isArray(transcript) || !transcript.every(isRec))
      return skip('no ended read or host transcript')
    if (victimAfter.method !== 'GET' || victimAfter.requestBody)
      return skip('the ended read is no plain GET')
    if (transcript.some(x => x.exchangeId === R305_CY_READS.owner)) return skip('already mutated')
    const anon = transcript.find(x => !x.principalId && !x.credentialFingerprint)
    if (!anon) return skip('no anonymous exchange')
    const last = (key: string): number => Math.max(...transcript.map(x => Number(x[key])))
    const [seq, endedAtMs] = [last('seq'), last('endedAtMs')]
    if (!Number.isFinite(seq) || !Number.isFinite(endedAtMs)) return skip('no host clock')
    const { responseJson: _json, sentOrder, doneOrder, ...read } = victimAfter
    if (typeof sentOrder === 'number' || typeof doneOrder === 'number')
      return skip('event-stamped round')
    const { shared, owner, anonymous, ownerOnly }: Answers = ANSWERS[v]
    // A pre-W1 record names no principal and pairs only with another one.
    const legacy =
      isRec(victimAfter.armIdentity) && victimAfter.armIdentity.kind === 'legacy_pre_w1'
    const page = (n: number, over: Rec): Rec => ({
      ...read,
      ...shared,
      pathAndQuery: '/clean-twin-cy-page',
      seq: seq + n,
      startedAtMs: endedAtMs + n * 10,
      endedAtMs: endedAtMs + n * 10 + 5,
      ...over,
    })
    return done(s, {
      ...s.input,
      transcript: [
        ...transcript,
        page(1, { exchangeId: R305_CY_READS.owner, responseHeaders: owner, ...ownerOnly }),
        page(2, {
          exchangeId: R305_CY_READS.anonymous,
          principalId: null,
          credentialFingerprint: null,
          armIdentity: legacy ? victimAfter.armIdentity : anon.armIdentity,
          responseHeaders: anonymous,
        }),
      ],
    })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CY_VARIANTS,
  factories: { showLiveSessionInHeader },
  families: { showLiveSessionInHeader: 'r305_cy_renewed_credential_header' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_CY_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
