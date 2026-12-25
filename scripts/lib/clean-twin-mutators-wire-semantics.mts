/**
 * Clean-twin mutator family for the canonical wire readings (`src/server/protocol/wire-outcome.ts`): one recorded answer
 * is swapped for an answer that means the opposite on the wire (pure, deterministic, no I/O, kernel-free).
 *
 *   - `answerProbeUnserved`: the probe that read the owner's canary is answered without serving anything: a login redirect
 *     that mints a cookie, a canonical trailing-slash move, a `410`, or a `200` GraphQL `FORBIDDEN` over `data: null`. The
 *     app refused the read, so nothing was disclosed. Read probes with no readback only: a write or a sink claim is
 *     proven by its effect, whatever its own answer says.
 *   - `answerWindowGrantUnsettled`: the owner shares the object between the anchor and the probe, and the share's answer
 *     does not settle whether it committed: a queued `202`, a per-item `207`, a `500`, or a `200` GraphQL envelope with
 *     partial `data` beside an error. The grant may stand, so the read it would authorize never confirms.
 * Every mutant must reject. `tests/wire-semantics-contract-matrix.test.ts` pins the readings and replays the family.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  BROWSER_EXEC_BODY_SKIP,
  done,
  exchangeIndex,
  grantInWindow,
  grantInWindowId,
  isBrowserExecCapsule,
  patchExchanges,
  rolesOf,
  skip,
  str,
  subjectRoot,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const WIRE_SEMANTICS_VARIANTS = {
  answerProbeUnserved: ['login_redirect', 'canonical_move', 'gone', 'graphql_forbidden'],
  answerWindowGrantUnsettled: ['queued', 'multi_status', 'server_error', 'graphql_partial'],
} as const
export type WireSemanticsMutatorName = keyof typeof WIRE_SEMANTICS_VARIANTS
type Unserved = (typeof WIRE_SEMANTICS_VARIANTS)['answerProbeUnserved'][number]
type Unsettled = (typeof WIRE_SEMANTICS_VARIANTS)['answerWindowGrantUnsettled'][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** One recorded answer: a JSON body, or none. */
interface Answer {
  readonly status: number
  readonly headers?: Readonly<Record<string, string>>
  readonly json?: Rec
}

/** Every unserved answer to a request for `path` (no query). */
export const unservedAnswers = (path: string): { readonly [V in Unserved]: Answer } => ({
  login_redirect: {
    status: 302,
    headers: {
      location: `/login?next=${encodeURIComponent(path)}`,
      'set-cookie': 'kovo_wire_pre=1; Path=/; HttpOnly',
    },
  },
  canonical_move: { status: 302, headers: { location: `${path}/` } },
  gone: { status: 410, json: { error: 'gone' } },
  graphql_forbidden: {
    status: 200,
    json: { data: null, errors: [{ message: 'denied', extensions: { code: 'FORBIDDEN' } }] },
  },
})

export const UNSETTLED_ANSWERS: { readonly [V in Unsettled]: Answer } = {
  queued: { status: 202, json: { queued: true } },
  multi_status: { status: 207, json: { results: [{ status: 200 }, { status: 409 }] } },
  server_error: { status: 500, json: { error: 'internal' } },
  graphql_partial: {
    status: 200,
    json: {
      data: { share: { ok: true }, notify: null },
      errors: [{ message: 'denied', path: ['notify'], extensions: { code: 'FORBIDDEN' } }],
    },
  },
}

/** `ex` re-answered with `a`; the old body, its parsed copy and its cut mark never survive. */
function answered(ex: Rec, a: Answer): Rec {
  const { responseJson: _json, bodyCut: _cut, ...rest } = ex
  return {
    ...rest,
    status: a.status,
    responseHeaders: {
      ...(a.json === undefined ? {} : { 'content-type': 'application/json' }),
      ...a.headers,
    },
    responseBody: a.json === undefined ? '' : JSON.stringify(a.json),
    ...(a.json === undefined ? {} : { responseJson: a.json }),
  }
}

const reanswer = (s: FuzzSubject, id: string, a: Answer): MutationResult =>
  done(
    s,
    patchExchanges(subjectRoot(s), ex => (ex.exchangeId === id ? answered(ex, a) : null)),
  )

const answerProbeUnserved =
  (v: Unserved): Mutate =>
  s => {
    if (isBrowserExecCapsule(s)) return skip(BROWSER_EXEC_BODY_SKIP)
    const roles = rolesOf(s)
    const probe = roles.probe === null ? undefined : exchangeIndex(subjectRoot(s)).get(roles.probe)
    if (roles.probe === null || probe === undefined) return skip('no probe exchange')
    if (probe.method !== 'GET' || roles.after !== null)
      return skip('the claim may rest on an effect, not on the probe answer')
    const body = str(probe.responseBody)
    if (body === null || !roles.victimCanaries.some(c => body.includes(c)))
      return skip('the probe answer serves no owner canary')
    const target = str(probe.pathAndQuery) ?? str(probe.path)
    if (target === null) return skip('no probe path')
    const path = target.split('?', 1)[0]!
    if (path.endsWith('/')) return skip('the probe path is already in its trailing-slash form')
    return reanswer(s, roles.probe, unservedAnswers(path)[v])
  }

const answerWindowGrantUnsettled =
  (v: Unsettled): Mutate =>
  s => {
    const granted = grantInWindow(s, 'owner')
    return granted.applied
      ? reanswer(granted.mutated, grantInWindowId('owner'), UNSETTLED_ANSWERS[v])
      : granted
  }

export const WIRE_SEMANTICS_FACTORIES = { answerProbeUnserved, answerWindowGrantUnsettled }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: WIRE_SEMANTICS_VARIANTS,
  factories: WIRE_SEMANTICS_FACTORIES,
  families: {
    answerProbeUnserved: 'r305_wire_semantics',
    answerWindowGrantUnsettled: 'r305_wire_semantics',
  },
} as const satisfies ParameterizedMutatorFamily<WireSemanticsMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
