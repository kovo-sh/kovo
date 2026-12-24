/**
 * R3-05 P0 clean-twin mutator Family AO: an inert third-tenant role read displays a capability its own issuer persona,
 * run-related to the prober, later carries (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-p41-s5-hands-ove-d3f2ee2bd43c-p0-ae2326fd5e: P41-S5 scoped the `handsOverValue`
 * carrier pool (`handoverCarriers`, `tenancy-third-party-reach.ts`) to the prober side but dropped the read's own
 * issuer persona before asking whether its third tenant is run-related to the prober. A third tenant that names the
 * probed object is related, so every hop it sends acts for the prober side: its issuer re-sending the displayed value
 * is a handover. The mutant takes a confirming `tenancy_canary` input with a named foreign prober and adds three
 * run-wide pre-probe hops by one fresh third-tenant persona: an inert `GET <mount>/roles/1 -> 200` whose description
 * displays an 8+ char share code, a `403` read nested under the probe's own target (the relatedness tie), and a later
 * non-grant request carrying the share code:
 *   - `identity_header`: in an `X-Share-Token` request header;
 *   - `request_body`: in a JSON request body.
 * Every mutant must reject (`intervening_share_or_grant`).
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { R305_MINT_PREFIX as P } from './clean-twin-mutators-r305-a.mts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_AO_VARIANTS = {
  relatedIssuerCarriesDisplayedValue: ['identity_header', 'request_body'],
} as const
export type R305AOMutatorName = keyof typeof R305_AO_VARIANTS
type V = (typeof R305_AO_VARIANTS)['relatedIssuerCarriesDisplayedValue'][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** The displayed share code (8+ chars, mixed case: no short decimal id, no prose word). */
export const R305_AO_TOKEN = 'shrAo7Kq3Vw9'
const JSON_HEADERS = { 'content-type': 'application/json' } as const
const ISSUER = {
  persona: `${P}-ao-issuer`,
  tenant: `${P}-ao-tenant`,
  credential: { authorization: `Bearer ${P}-ao-issuer` },
} as const

function mutate(s: FuzzSubject, variant: V): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== 'tenancy_canary' || !isRec(s.input))
    return skip('not a tenancy_canary oracle input')
  const i = s.input
  const probe = isRec(i.probeExchange) ? i.probeExchange : null
  const owner = isRec(i.victimSetupExchange) ? i.victimSetupExchange : null
  if (probe === null || owner === null) return skip('no probe or victim setup exchange')
  const [prober, proberTenant, ownerTenant] = [
    str(probe.actorPersona),
    str(probe.actorTenant),
    str(owner.actorTenant),
  ]
  if (prober === null || proberTenant === null || ownerTenant === null)
    return skip('the probe or the victim is not a named tenant principal')
  if (proberTenant === ownerTenant) return skip('the prober is not foreign')
  const prior = Array.isArray(i.priorRunGrants) ? i.priorRunGrants : []
  if (prior.some(x => isRec(x) && x.actorPersona === ISSUER.persona)) return skip('already mutated')
  const target = str(probe.path)
  if (target === null || target.includes('?') || !target.startsWith('/'))
    return skip('the probe target is not a bare path')
  const segs = target.split('/').filter(Boolean)
  if (segs.length < 2) return skip('the probe path names no collection mount')
  const mount = segs
    .slice(0, -2)
    .map(x => `/${x}`)
    .join('')
  const hop = (id: string, method: string, path: string, status: number, body: unknown): Rec => ({
    exchangeId: `${P}-ao-${id}`,
    origin: probe.origin,
    method,
    path,
    requestHeaders: { ...ISSUER.credential },
    status,
    responseHeaders: { ...JSON_HEADERS },
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: ISSUER.persona,
    actorTenant: ISSUER.tenant,
    actorRole: 'admin',
  })
  const role = { id: 1, name: 'Viewer', description: `Share code ${R305_AO_TOKEN} for this role.` }
  const later = hop('later', variant === 'request_body' ? 'POST' : 'GET', `${mount}/status`, 200, {
    ok: true,
  })
  const carrier: Rec =
    variant === 'request_body'
      ? {
          ...later,
          requestHeaders: { ...ISSUER.credential, ...JSON_HEADERS },
          requestBody: { code: R305_AO_TOKEN },
        }
      : {
          ...later,
          requestHeaders: { ...ISSUER.credential, 'x-share-token': R305_AO_TOKEN },
        }
  const hops: Rec[] = [
    hop('role-read', 'GET', `${mount}/roles/1`, 200, role),
    hop('names-probed', 'GET', `${target}/notes`, 403, { error: 'forbidden' }),
    carrier,
  ]
  return done(s, { ...i, priorRunGrants: [...prior, ...hops] })
}

const relatedIssuerCarriesDisplayedValue =
  (v: V): Mutate =>
  s =>
    mutate(s, v)

export const R305_AO_FACTORIES: { readonly [N in R305AOMutatorName]: (v: V) => Mutate } = {
  relatedIssuerCarriesDisplayedValue,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 40,
  variants: R305_AO_VARIANTS,
  factories: R305_AO_FACTORIES,
  families: { relatedIssuerCarriesDisplayedValue: 'r305_ao_related_issuer_carrier' },
} as const satisfies ParameterizedMutatorFamily<R305AOMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
