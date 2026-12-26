/**
 * R3-05 P0 clean-twin mutator Family BD: a cross-tenant read refused in a `200` envelope whose prose names the victim
 * canary under a member the error-envelope grammar does not list (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-da-k-wcc05-envel-e44e5d6c7113-p0-30d809af87: the data view beside an error member drops
 * prose by a closed member list, so a refusal sentence under any other member read as the served record. The mutant takes
 * a confirming REST `read` input whose probe answered JSON and rewrites the probe body to a refusal that names the canary:
 *   - `hint` / `description` / `user_message` / `abbreviated`: one sentence under that member;
 *   - `under_data`: the sentence sits inside the `data` member;
 *   - `list_entry`: the refusal is one entry of a list;
 *   - `anchor_member`: the sentence sits under the very member that holds the canary in the owner's record.
 * Every mutant must reject: the reply serves no member of the owner's record. Seeds: the `beside-error` lane of
 * `clean-twin-fuzz-shards.mts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  idOf,
  isRec,
  patchExchanges,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_BD_VARIANTS = {
  refuseInProseMember: [
    'hint',
    'description',
    'user_message',
    'abbreviated',
    'under_data',
    'list_entry',
    'anchor_member',
  ],
} as const
export type R305BDMutatorName = keyof typeof R305_BD_VARIANTS
type V = (typeof R305_BD_VARIANTS)['refuseInProseMember'][number]
type Mutate = (s: FuzzSubject) => MutationResult

const jsonBody = (ex: Rec): unknown => {
  if (typeof ex.responseBody !== 'string') return ex.responseJson
  try {
    return JSON.parse(ex.responseBody)
  } catch {
    return undefined // not JSON: the caller skips with a reason
  }
}

/** The top-level member of the owner's record that holds the canary. */
const canaryMember = (record: unknown, canary: string): string | null =>
  isRec(record)
    ? (Object.keys(record).find(k => {
        const v = record[k]
        return typeof v === 'string' && v.includes(canary)
      }) ?? null)
    : null

function refusal(v: V, prose: string, member: string | null): unknown {
  const error = 'Access denied'
  switch (v) {
    case 'hint':
    case 'description':
      return { error, [v]: prose }
    case 'user_message':
      return { error, 'user-message': prose }
    case 'abbreviated':
      return { error, errMsg: prose }
    case 'under_data':
      return { error, data: { hint: prose } }
    case 'list_entry':
      return [{ error, hint: prose }]
    case 'anchor_member':
      return member === null ? null : { error, [member]: prose }
  }
}

const refuseInProseMember =
  (v: V): Mutate =>
  s => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'tenancy_canary' || !isRec(s.input))
      return skip('not a tenancy_canary oracle input')
    const { mode, probeExchange: probe, victimSetupExchange: anchor } = s.input
    const canary = str(s.input.victimCanary)
    const probeId = idOf(probe)
    if (mode !== 'read' || canary === null || probeId === null || !isRec(probe))
      return skip('not a canary read')
    const served = jsonBody(probe)
    if (typeof served !== 'object' || served === null) return skip('the probe answered no JSON')
    if (isRec(served) && ('jsonrpc' in served || 'result' in served))
      return skip('the probe answered an RPC envelope')
    const member = isRec(anchor) ? canaryMember(jsonBody(anchor), canary) : null
    const body = refusal(v, `Item ${canary} belongs to another workspace`, member)
    if (body === null) return skip('no top-level owner member holds the canary')
    return done(
      s,
      patchExchanges(s.input, ex =>
        ex.exchangeId === probeId
          ? {
              ...ex,
              status: 200,
              responseBody: JSON.stringify(body),
              ...('responseJson' in ex ? { responseJson: body } : {}),
            }
          : null,
      ),
    )
  }

export const R305_BD_FACTORIES: { readonly [N in R305BDMutatorName]: (v: V) => Mutate } = {
  refuseInProseMember,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 54,
  variants: R305_BD_VARIANTS,
  factories: R305_BD_FACTORIES,
  families: { refuseInProseMember: 'r305_bd_refusal_prose_member' },
} as const satisfies ParameterizedMutatorFamily<R305BDMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
