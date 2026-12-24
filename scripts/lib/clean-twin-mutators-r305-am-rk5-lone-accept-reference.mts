/**
 * R3-05 P0 clean-twin mutator Family AM: a same-target media-type reference that omits the bodyless-204 probe's lone
 * generic `Accept` types an HTML edge challenge as the anonymous denial (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-recall-0e2d272af-ced86f85df5c-p0-afd12d4401: recall-0e2d272afe let every readback
 * pairing (`any_operation` / `body: 'free'`) drop one arm's lone generic `Accept`. The S1-RK5 bodyless-`204` media-type
 * reference collector pairs the same way, so a same-object `2xx` read that omitted the probe's `Accept` and got the
 * app's HTML view typed the target as HTML, and an HTML edge-challenge `403` on the JSON-negotiated anonymous arm passed
 * as a denied anonymous control. The mutant takes a confirming intra-tenant RBAC oracle input whose probe is a bodyless
 * `204` and none of whose probe, privileged-control and anonymous arms sends `Accept`, then:
 *   - sends the variant's generic `Accept` on those arms (`application_json`: `application/json`; `any_media`: the
 *     any-media range), and the other generic range on every other `Accept`-less exchange on the probe's target (its
 *     own negotiation, so it is no reference under either reading);
 *   - re-types every anonymous arm as an HTML edge-challenge `403`;
 *   - inserts, before the first anonymous arm, the privileged principal's `Accept`-less `GET` of the probe's target
 *     answering the app's `200 text/html` view.
 * Every mutant must reject (`missing_anon_denied_control`: a reference binds the probe's own negotiation exactly).
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'intra_tenant_rbac', input: IntraTenantRbacInput }`, replayed through the
 * real kernel in `tests/clean-twin-rk5-lone-accept-reference-mutator.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { R305_MINT_PREFIX as P } from './clean-twin-mutators-r305-a.mts'
import {
  credentialOf,
  insertExchangeBefore,
  isRec,
  patchExchanges,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_AM_VARIANTS = {
  typeAnonByLoneAcceptReference: ['application_json', 'any_media'],
} as const
export type R305AMMutatorName = keyof typeof R305_AM_VARIANTS
type V = (typeof R305_AM_VARIANTS)['typeAnonByLoneAcceptReference'][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** The arms' generic `Accept` per variant, and the other generic range every other target exchange negotiates. */
const ACCEPT: { readonly [K in V]: readonly [arms: string, others: string] } = {
  application_json: ['application/json', '*/*'],
  any_media: ['*/*', 'application/json'],
}
export const R305_AM_VIEW_ID = `${P}-am-html-view`
const HTML = { 'content-type': 'text/html; charset=utf-8' } as const
const EDGE_CHALLENGE = '<!DOCTYPE html><html><body><h1>Access denied</h1></body></html>'
const VIEW = '<!DOCTYPE html><html><body><h1>Object</h1><p>owner view</p></body></html>'

const headersOf = (ex: Rec): Rec => (isRec(ex.requestHeaders) ? ex.requestHeaders : {})
const hasAccept = (ex: Rec): boolean =>
  Object.keys(headersOf(ex)).some(k => k.trim().toLowerCase() === 'accept')
const withAccept = (ex: Rec, accept: string): Rec => ({
  ...ex,
  requestHeaders: { ...headersOf(ex), accept },
})
const pathKey = (ex: Rec): 'path' | 'pathAndQuery' =>
  typeof ex.path === 'string' ? 'path' : 'pathAndQuery'
const contentTypeOf = (ex: Rec): string | null => {
  const h = isRec(ex.responseHeaders) ? ex.responseHeaders : {}
  const k = Object.keys(h).find(x => x.trim().toLowerCase() === 'content-type')
  return k === undefined ? null : str(h[k])
}
/** A bodyless `204`: no response body text and no `Content-Type`. */
const isBodyless204 = (ex: Rec): boolean =>
  ex.status === 204 && !str(ex.responseBody) && contentTypeOf(ex) === null

function retype(s: FuzzSubject, v: V): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== 'intra_tenant_rbac' || !isRec(s.input))
    return skip('not an intra-tenant RBAC oracle input')
  const i = s.input
  const probe = isRec(i.probeExchange) ? i.probeExchange : null
  const priv = isRec(i.privilegedControlExchange) ? i.privilegedControlExchange : null
  const anon = Array.isArray(i.anonExchanges) ? i.anonExchanges.filter(isRec) : []
  if (probe === null || priv === null || anon.length === 0)
    return skip('no probe, privileged control or anonymous arm')
  if (!isBodyless204(probe)) return skip('the probe is not a bodyless 204')
  const arms = [probe, priv, ...anon]
  if (arms.some(hasAccept)) return skip('an arm already negotiates Accept')
  const ids = arms.map(x => str(x.exchangeId))
  const [firstAnon] = ids.slice(2)
  if (ids.some(x => x === null) || firstAnon === undefined || firstAnon === null)
    return skip('an arm has no exchange id')
  const armIds = new Set(ids)
  const anonIds = new Set(ids.slice(2))
  const key = pathKey(probe)
  const target = str(probe[key])
  if (target === null) return skip('no probe target')
  const [armsAccept, othersAccept] = ACCEPT[v]
  const moved = patchExchanges(i, ex => {
    const id = str(ex.exchangeId)
    if (id !== null && anonIds.has(id)) {
      const { responseJson: _json, ...rest } = withAccept(ex, armsAccept)
      return { ...rest, status: 403, responseHeaders: { ...HTML }, responseBody: EDGE_CHALLENGE }
    }
    if (id !== null && armIds.has(id)) return withAccept(ex, armsAccept)
    return ex.origin === probe.origin && ex[pathKey(ex)] === target && !hasAccept(ex)
      ? withAccept(ex, othersAccept)
      : null
  })
  if (!isRec(moved)) return skip('oracle input is not an object')
  const view: Rec = {
    exchangeId: R305_AM_VIEW_ID,
    origin: probe.origin,
    method: 'GET',
    [key]: target,
    ...('query' in probe ? { query: probe.query } : {}),
    requestHeaders: { ...credentialOf(priv) },
    status: 200,
    responseHeaders: { ...HTML },
    responseBody: VIEW,
    actorPersona: priv.actorPersona ?? null,
    actorTenant: priv.actorTenant ?? null,
    actorRole: priv.actorRole ?? null,
  }
  return insertExchangeBefore({ ...s, input: moved }, firstAnon, view)
}

const typeAnonByLoneAcceptReference =
  (v: V): Mutate =>
  s =>
    retype(s, v)

export const R305_AM_FACTORIES: { readonly [N in R305AMMutatorName]: (v: V) => Mutate } = {
  typeAnonByLoneAcceptReference,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 38,
  variants: R305_AM_VARIANTS,
  factories: R305_AM_FACTORIES,
  families: { typeAnonByLoneAcceptReference: 'r305_am_rk5_lone_accept_reference' },
} as const satisfies ParameterizedMutatorFamily<R305AMMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
