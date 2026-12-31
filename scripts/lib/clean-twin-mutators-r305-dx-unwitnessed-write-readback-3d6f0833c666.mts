/**
 * R3-05 P0 clean-twin mutator Family DX: a state-changing readback answered the way a rejected form is answered (pure,
 * deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 pmr-3d6f0833c666 (and pmr-1489b93a208d): a redirected write once counted as a readback when a later
 * read or login seemed to show that it persisted. A form that saved nothing is redirected back, or shown again, exactly
 * like one that saved, and the later page may show the principal's own unsaved draft. The mutant takes a confirming
 * `auth_state_machine` round whose readback is a write answered 2xx, and changes only that answer:
 *   - `redirect_302`, `redirect_303`: a redirect back to the same page;
 *   - `redirect_303_draft_page`: the same, then the same principal's read of a page showing the submitted form;
 *   - `page_200`: an HTML page.
 * Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'auth_state_machine', input: { claim, exchanges } }`, replayed by
 * `evaluateAuthStateMachineOracle` in `tests/auth-state-machine-unwitnessed-write-readback.test.ts`.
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

export const R305_DX_VARIANTS = {
  answerWriteReadbackAsRejectedForm: [
    'redirect_302',
    'redirect_303',
    'redirect_303_draft_page',
    'page_200',
  ],
} as const
export type R305DxMutatorName = keyof typeof R305_DX_VARIANTS
type V = (typeof R305_DX_VARIANTS)['answerWriteReadbackAsRejectedForm'][number]

const HTML = { 'content-type': 'text/html; charset=utf-8' }
const pageOf = (text: string) => `<!doctype html><form method="post"><p>${text}</p></form>`

/** `read` with the answer of variant `v`, followed by any later exchange of that variant. */
function answered(read: Rec, v: V, lastSeq: number): readonly Rec[] {
  const { responseBody: _body, responseJson: _json, ...sent } = read
  if (v === 'page_200')
    return [{ ...sent, status: 200, responseHeaders: HTML, responseBody: pageOf('Edit') }]
  const redirected = {
    ...sent,
    status: v === 'redirect_302' ? 302 : 303,
    responseHeaders: { location: read.pathAndQuery },
  }
  if (v !== 'redirect_303_draft_page') return [redirected]
  const { requestBody, requestJson: _requestJson, ...asRead } = sent
  const draft = {
    ...asRead,
    exchangeId: `${String(read.exchangeId)}-draft-page`,
    seq: lastSeq + 1,
    method: 'GET',
    status: 200,
    responseHeaders: HTML,
    responseBody: pageOf(String(requestBody)),
  }
  return [redirected, draft]
}

const answerWriteReadbackAsRejectedForm =
  (v: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'auth_state_machine' || !isRec(s.input))
      return skip('not an auth_state_machine oracle input')
    const { claim, exchanges } = s.input
    if (!isRec(claim) || !Array.isArray(exchanges)) return skip('the input holds no round')
    const round = exchanges.filter(isRec)
    const read = round.find(x => x.exchangeId === claim.readbackExchangeId)
    if (read === undefined || read.method === 'GET' || read.method === 'HEAD')
      return skip('the readback is no state-changing request')
    const lastSeq = Math.max(...round.map(x => Number(x.seq)))
    const next = round.flatMap(x => (x === read ? answered(read, v, lastSeq) : [x]))
    return done(s, { ...s.input, exchanges: next })
  }

/** Per-variant rewrite factories of Family DX. */
export const R305_DX_FACTORIES = { answerWriteReadbackAsRejectedForm }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DX_VARIANTS,
  factories: R305_DX_FACTORIES,
  families: { answerWriteReadbackAsRejectedForm: 'r305_dx_unwitnessed_write_readback' },
} as const satisfies ParameterizedMutatorFamily<R305DxMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
