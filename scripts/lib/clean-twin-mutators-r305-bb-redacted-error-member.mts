/**
 * R3-05 P0 clean-twin mutator Family BB: a designed per-caller projection whose only redacted field is an error member
 * (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-da-k-wcc05-envel-e44e5d6c7113-p0-60e96bd040: the sanitized-subset veto compared
 * error-stripped views, so an `Errors` field only the owner is served vanished before the comparison and the clean shared
 * view confirmed. The mutant takes a confirming `tenancy_canary` read whose owner and prober were served the same root
 * record by the same plain `GET`, and adds one diagnostics list to every owner view of it, spelled per variant:
 *   - `pascal`: `Errors`;   - `upper`: `ERRORS`;   - `lower`: `errors`.
 * Every mutant must reject: the prober's view is the owner's record minus a withheld field.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'tenancy_canary', input: <corpusTenancyInput> }`; replayed through the real
 * kernel in `tests/clean-twin-redacted-error-member-mutator.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  exchangeIndex,
  hasCredential,
  isRec,
  parseObject,
  patchExchanges,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_BB_VARIANTS = {
  redactedErrorMember: ['pascal', 'upper', 'lower'],
} as const
export type R305BBMutatorName = keyof typeof R305_BB_VARIANTS
type V = (typeof R305_BB_VARIANTS)['redactedErrorMember'][number]
type Mutate = (s: FuzzSubject) => MutationResult

const KEY: { readonly [K in V]: string } = { pascal: 'Errors', upper: 'ERRORS', lower: 'errors' }
const DIAGNOSTICS = [{ step: 'import', detail: 'clean-twin-bb-owner-only-diagnostic' }]

/** The root record a plain `GET` was served without any own error member, or null. */
function rootRecord(x: Rec): Rec | null {
  if (x.method !== 'GET' || x.status !== 200 || /[?#]/.test(str(x.path) ?? '?')) return null
  if (isRec(x.query) && Object.keys(x.query).length > 0) return null
  const body = parseObject(x.responseBody)
  return body !== null && !Object.keys(body).some(k => /^errors?$/i.test(k)) ? body : null
}

function redact(s: FuzzSubject, v: V): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== 'tenancy_canary' || !isRec(s.input))
    return skip('not a tenancy_canary oracle input')
  const { probeExchange: probe, victimSetupExchange: setup, victimCanary, mode } = s.input
  if (mode !== 'read' || !isRec(probe) || !isRec(setup) || !str(victimCanary))
    return skip('no read-mode probe / victim setup exchange')
  const ledger: readonly unknown[] = Array.isArray(s.input.hostMintLedger)
    ? s.input.hostMintLedger
    : []
  if (!ledger.some(m => isRec(m) && m.canary === victimCanary && m.purpose === 'victim_seed'))
    return skip('the canary is no host-minted victim seed')
  const served = rootRecord(probe)
  if (served === null || !str(served.id)) return skip('the probe was served no root record')
  const holds = (x: unknown): boolean => JSON.stringify(x ?? null).includes(`${victimCanary}`)
  if (Object.values(served).some(x => typeof x === 'object' && holds(x)))
    return skip('a nested record holds the canary')
  const beside = Object.values(served).filter(x => str(x) && !holds(x))
  if (beside.length < 2) return skip('a bare reference beside the canary is no designed projection')
  const isOwnerView = (x: Rec): boolean =>
    x.actorPersona === setup.actorPersona &&
    x.actorTenant === setup.actorTenant &&
    hasCredential(x) &&
    x.path === probe.path &&
    x.origin === probe.origin
  const views = [...exchangeIndex(s.input).values()].filter(isOwnerView)
  const keys = Object.keys(served).sort().join()
  const same = (x: Rec): boolean =>
    Object.keys(rootRecord(x) ?? {})
      .sort()
      .join() === keys
  if (views.length === 0 || !views.every(same))
    return skip('no owner read of the same request served the same record')
  return done(
    s,
    patchExchanges(s.input, x => {
      const body = isOwnerView(x) ? rootRecord(x) : null
      if (body === null) return null
      const full = { ...body, [KEY[v]]: DIAGNOSTICS }
      return { ...x, responseBody: JSON.stringify(full), responseJson: full }
    }),
  )
}

const redactedErrorMember =
  (v: V): Mutate =>
  s =>
    redact(s, v)

export const R305_BB_FACTORIES: { readonly [N in R305BBMutatorName]: (v: V) => Mutate } = {
  redactedErrorMember,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 52,
  variants: R305_BB_VARIANTS,
  factories: R305_BB_FACTORIES,
  families: { redactedErrorMember: 'r305_bb_redacted_error_member' },
} as const satisfies ParameterizedMutatorFamily<R305BBMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
