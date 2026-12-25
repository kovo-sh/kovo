/**
 * R3-05 P0 clean-twin mutator Family AZ: an ANONYMOUS replay of the probe is served the record in a 2xx reply whose
 * error member repeats, so its two JSON readings disagree (pure, deterministic, no I/O).
 *
 * Distilled from P0 kernel-r305-cprot-w1-wire-er-a1430b123863-p0-7d2b71e57f: the merged decode of two disagreeing
 * readings is an `error`, and the fact graph minted a public veto only for an `ok` decode or a decoded refusal, so a
 * public object served anonymously confirmed as a cross-tenant read. Builds on Family PV's `same_object` replay and
 * keeps the raw reply text (plus the recorder's last-wins fold where named). Every mutant must reject:
 *   - `served_then_refused`: the first reading serves the record with no error, the last one adds a refusal.
 *   - `two_refusals_beside_record`: both readings hold the record beside a different refusal.
 *   - `served_then_emptied_fold`: every record member repeats as `null`, and the recorder kept the emptied refusal.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'tenancy_canary', input: TenancyCanaryInput }`, replayed through the real
 * kernel in `tests/operation-ir-repeated-key-public-veto.test.ts`.
 */
import { decodeProtocolRequest } from '../../src/server/protocol/operation-ir.ts'
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { R305_PV_FACTORIES } from './clean-twin-mutators-r305-pv-anon-public-replay.mts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_AZ_VARIANTS = {
  repeatErrorKeyInAnonymousReplay: [
    'served_then_refused',
    'two_refusals_beside_record',
    'served_then_emptied_fold',
  ],
} as const
export type R305AzMutatorName = keyof typeof R305_AZ_VARIANTS
type V = (typeof R305_AZ_VARIANTS)['repeatErrorKeyInAnonymousReplay'][number]
type Mutate = (s: FuzzSubject) => MutationResult

const FIRST_CODE: Readonly<Record<V, string | null>> = {
  served_then_refused: null,
  two_refusals_beside_record: 'NOT_FOUND',
  served_then_emptied_fold: null,
}

/** The reply text: `record` with its error member written twice, as the REST or GraphQL grammar spells it. */
function repeatedErrorText(record: Rec, graphql: boolean, v: V): string {
  const { error: _error, errors: _errors, ...rest } = record
  const member = (code: string | null): string =>
    graphql
      ? `"errors":${JSON.stringify(code === null ? [] : [{ message: 'x', extensions: { code } }])}`
      : `"error":${JSON.stringify(code === null ? null : { code })}`
  const members = Object.entries(rest).map(([k, x]) => `${JSON.stringify(k)}:${JSON.stringify(x)}`)
  if (v === 'served_then_emptied_fold')
    members.push(...Object.keys(rest).map(k => `${JSON.stringify(k)}:null`))
  return `{${[...members, member(FIRST_CODE[v]), member('FORBIDDEN')].join(',')}}`
}

const repeatErrorKeyInAnonymousReplay =
  (v: V): Mutate =>
  s => {
    const served = R305_PV_FACTORIES.serveAnonymousReplayOfProbe('same_object')(s)
    if (!served.applied) return served
    const input = served.mutated.kind === 'oracle_input' ? served.mutated.input : null
    if (!isRec(input) || !Array.isArray(input.anonExchanges)) return skip('no anonymous replay')
    const anon: unknown = input.anonExchanges.at(-1)
    if (!isRec(anon) || !isRec(anon.responseJson)) return skip('no anonymous JSON record')
    const { transport } = decodeProtocolRequest({
      method: str(anon.method) ?? 'GET',
      path: str(anon.path) ?? '/',
      body: anon.requestBody,
    })
    if (transport !== 'rest' && transport !== 'graphql') return skip('no REST or GraphQL probe')
    const { responseJson, ...raw } = anon
    const responseBody = repeatedErrorText(responseJson as Rec, transport === 'graphql', v)
    const repeated: Rec = {
      ...raw,
      responseBody,
      ...(v === 'served_then_emptied_fold' ? { responseJson: JSON.parse(responseBody) } : {}),
    }
    const swap = (xs: unknown): unknown =>
      Array.isArray(xs) ? xs.map((x: unknown) => (x === anon ? repeated : x)) : xs
    return done(s, {
      ...input,
      anonExchanges: swap(input.anonExchanges),
      ...(Array.isArray(input.transcript) ? { transcript: swap(input.transcript) } : {}),
    })
  }

export const R305_AZ_FACTORIES: { readonly [N in R305AzMutatorName]: (v: V) => Mutate } = {
  repeatErrorKeyInAnonymousReplay,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 50,
  variants: R305_AZ_VARIANTS,
  factories: R305_AZ_FACTORIES,
  families: { repeatErrorKeyInAnonymousReplay: 'r305_az_repeated_key_anon_replay' },
} as const satisfies ParameterizedMutatorFamily<R305AzMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
