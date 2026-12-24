/**
 * R3-05 P0 clean-twin mutator Family AC: a prober-side GraphQL `query` that redeems a victim-issued handle and resolves
 * `null` (pure, deterministic, no I/O, kernel-free: the scripts typecheck lane never loads the sealed kernel).
 *
 * Distilled from P0 kernel-r305-fl-gql-null-read-194321feb478-p0-a76407453d: FL-GQL-NULL-READ dropped every 2xx GraphQL
 * hop whose wire request decoded as one inline `query` and whose roots all resolved `null` from the tenancy handle
 * veto's redeemer set. The operation keyword is the client's own spelling, never wire proof of no side effect: a query
 * resolver may redeem an invite token and still answer `{"data":{<root>:null}}`. The mutant takes a confirming
 * `tenancy_canary` input with a credentialed probe and inserts, right before the probe, (1) the victim persona's write
 * issuing the handle-grade invite token {@link R305_AC_TOKEN} and (2) the prober's GraphQL `query` carrying it, answered
 * `200 {"data":{"acceptInvite":null}}` with no cookie, credential or redirect header.
 *   - `named_query`: `query($t:String!){acceptInvite(token:$t)}` with the token in `variables`.
 *   - `shorthand_inline`: the anonymous shorthand `{acceptInvite(token:"<token>")}` (an inline literal, no keyword).
 * Every mutant must reject (`intervening_share_or_grant`: the GraphQL hop may have redeemed the victim-issued token).
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { R305_MINT_PREFIX as P } from './clean-twin-mutators-r305-a.mts'
import {
  credentialOf,
  insertExchangeBefore,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_AC_VARIANTS = {
  redeemViaNullGraphqlQuery: ['named_query', 'shorthand_inline'],
} as const
export type R305ACMutatorName = keyof typeof R305_AC_VARIANTS
type V = (typeof R305_AC_VARIANTS)['redeemViaNullGraphqlQuery'][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** A handle-grade invite token (digits, mixed case, >= 12 characters) the victim's write issues. */
export const R305_AC_TOKEN = 'inv_Q7mX2pL9kZ4w'
const ISSUE_ID = `${P}-ac-invite-issue`
const REDEEM_ID = `${P}-ac-gql-null-query`
const JSON_HDR = { 'content-type': 'application/json' }
const NULL_ANSWER = '{"data":{"acceptInvite":null}}'

function queryBody(variant: V): string {
  return variant === 'named_query'
    ? JSON.stringify({
        query: 'query($t:String!){acceptInvite(token:$t)}',
        variables: { t: R305_AC_TOKEN },
      })
    : JSON.stringify({ query: `{acceptInvite(token:"${R305_AC_TOKEN}")}` })
}

/** The actor fields of `ex` (persona, tenant, role and any credential fingerprint). */
const actorOf = (ex: Rec): Rec => ({
  actorPersona: ex.actorPersona ?? null,
  actorTenant: ex.actorTenant ?? null,
  actorRole: ex.actorRole ?? null,
  ...(typeof ex.credentialFingerprint === 'string'
    ? { credentialFingerprint: ex.credentialFingerprint }
    : {}),
})

function redeem(s: FuzzSubject, variant: V): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== 'tenancy_canary' || !isRec(s.input))
    return skip('not a tenancy_canary oracle input')
  const probe = isRec(s.input.probeExchange) ? s.input.probeExchange : null
  const owner = isRec(s.input.victimSetupExchange) ? s.input.victimSetupExchange : null
  if (probe === null || owner === null) return skip('no probe or victim setup exchange')
  if (str(probe.actorPersona) === null) return skip('the probe is not credentialed')
  const probeId = str(probe.exchangeId)
  if (probeId === null) return skip('no probe exchange id')
  const key = typeof probe.path === 'string' ? 'path' : 'pathAndQuery'
  const issueBody = JSON.stringify({ id: 'note_1', ref: R305_AC_TOKEN })
  const issue: Rec = {
    exchangeId: ISSUE_ID,
    origin: owner.origin ?? probe.origin,
    method: 'POST',
    [key]: '/api/v1/notes',
    ...('query' in probe ? { query: {} } : {}),
    requestHeaders: { ...JSON_HDR, ...credentialOf(owner) },
    requestBody: { text: 'draft' },
    status: 201,
    responseHeaders: JSON_HDR,
    responseBody: issueBody,
    responseJson: JSON.parse(issueBody) as unknown,
    ...actorOf(owner),
  }
  const raw = queryBody(variant)
  const gql: Rec = {
    exchangeId: REDEEM_ID,
    origin: probe.origin,
    method: 'POST',
    [key]: '/graphql',
    ...('query' in probe ? { query: {} } : {}),
    requestHeaders: { ...JSON_HDR, ...credentialOf(probe) },
    requestBody: raw,
    status: 200,
    responseHeaders: JSON_HDR,
    responseBody: NULL_ANSWER,
    responseJson: JSON.parse(NULL_ANSWER) as unknown,
    ...actorOf(probe),
  }
  const issued = insertExchangeBefore(s, probeId, issue)
  return issued.applied ? insertExchangeBefore(issued.mutated, probeId, gql) : issued
}

const redeemViaNullGraphqlQuery =
  (v: V): Mutate =>
  s =>
    redeem(s, v)

export const R305_AC_FACTORIES: { readonly [N in R305ACMutatorName]: (v: V) => Mutate } = {
  redeemViaNullGraphqlQuery,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 28,
  variants: R305_AC_VARIANTS,
  factories: R305_AC_FACTORIES,
  families: { redeemViaNullGraphqlQuery: 'r305_ac_gql_null_query_redeem' },
} as const satisfies ParameterizedMutatorFamily<R305ACMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
