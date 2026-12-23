/**
 * R3-05 P0 clean-twin mutator Family S: an anonymous probe riding a share-token path prefix the owner was ISSUED before
 * any owner write vouched for it (pure, deterministic, no I/O, kernel-free: the scripts typecheck lane never loads the
 * sealed kernel).
 *
 * Distilled from P0 kernel-r305-seven-link-recal-012bbb2740d7-p0-d78dac9ae7: K10 `sharedTargetPrefix`
 * (`missing-authentication-unauth-tokens.ts`) exempted a pre-id path segment from the issued-capability scan once ANY
 * owner non-read and an outsider `2xx` shared the prefix. An outsider served on a capability path is exactly what a
 * capability URL does, so the mutant takes a confirming `tenancy_canary` input with a credential-free probe, moves the
 * probe and every exchange on its exact target under `/s/<token>`. Before the victim setup, the owner's read of the
 * probe's collection route answers `303 Location: /s/<token>` (the share link: the token rides only the sealed header
 * plane, never a JSON leaf, and a redirect serves no record, so no grant or handle-flow veto sees it). Before the probe,
 * it inserts an owner write under the share prefix and a credentialed outsider `2xx` on that prefix.
 *   - `failed_owner_write`: the owner's write under the prefix answers `404` (the reviewer's exact P0 shape);
 *   - `owner_write_after_issuance`: the owner's write lands (`201`), but only after the token was issued.
 * Every mutant must reject: the probe presents a capability the owner was issued (`unauth_capability_provenance_unproven`).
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

export const R305_SHARE_PREFIX_VARIANTS = {
  prefixAnonProbeWithIssuedShareToken: ['failed_owner_write', 'owner_write_after_issuance'],
} as const
export type R305SharePrefixMutatorName = keyof typeof R305_SHARE_PREFIX_VARIANTS
type V = (typeof R305_SHARE_PREFIX_VARIANTS)['prefixAnonProbeWithIssuedShareToken'][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** The issued share token (capability-sized; the mint prefix marks the mutant). */
export const R305_SHARE_TOKEN = `${P}-shr9x2k4m7q1`
const JSON_HEADERS = { 'content-type': 'application/json' } as const
const OUTSIDER = {
  persona: `${P}-share-outsider`,
  tenant: `${P}-share-tenant`,
  credential: { authorization: `Bearer ${P}-share-outsider` },
} as const

function r(s: FuzzSubject, variant: V): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== 'tenancy_canary' || !isRec(s.input))
    return skip('not a tenancy_canary oracle input')
  const i = s.input
  const probe = isRec(i.probeExchange) ? i.probeExchange : null
  const owner = isRec(i.victimSetupExchange) ? i.victimSetupExchange : null
  if (probe === null || owner === null) return skip('no probe or victim setup exchange')
  if (probe.actorPersona != null || Object.keys(credentialOf(probe)).length > 0)
    return skip('the probe is not credential-free')
  const tenant = str(owner.actorTenant)
  const probeId = str(probe.exchangeId)
  if (tenant === null || probeId === null) return skip('no victim tenant or probe exchange id')
  const key = typeof probe.path === 'string' ? 'path' : 'pathAndQuery'
  const target = str(probe[key])
  if (target === null || target.includes('?') || !target.startsWith('/'))
    return skip('the probe target is not a bare path')
  const segs = target.split('/').filter(Boolean)
  if (segs.length < 2) return skip('the probe path names no pre-id segment')
  const prefixed = (p: string): string => `/s/${R305_SHARE_TOKEN}${p}`
  const route = `/${segs.slice(0, -1).join('/')}`
  const collection = prefixed(route)
  const moved = patchExchanges(i, ex =>
    ex.origin === probe.origin && ex[key] === target ? { ...ex, [key]: prefixed(target) } : null,
  )
  if (!isRec(moved)) return skip('oracle input is not an object')
  const hop = (
    id: string,
    method: string,
    path: string,
    status: number,
    body: Rec,
    headers: Rec = {},
  ): Rec => ({
    exchangeId: `${P}-${id}`,
    origin: probe.origin,
    method,
    [key]: path,
    ...('query' in probe ? { query: {} } : {}),
    requestHeaders: { ...credentialOf(owner) },
    status,
    responseHeaders: { ...JSON_HEADERS, ...headers },
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: owner.actorPersona ?? null,
    actorTenant: tenant,
    actorRole: owner.actorRole ?? null,
  })
  const ownerId = str(owner.exchangeId)
  if (ownerId === null) return skip('no victim setup exchange id')
  const failed = variant === 'failed_owner_write'
  // Issued before the victim object exists: the owner's collection read redirects to its share link (a `303` serves no
  // record, so it is no effective grant), and the token rides only the sealed `Location` header plane.
  const issue = hop('share-issue', 'GET', route, 303, {}, { location: `/s/${R305_SHARE_TOKEN}` })
  const afterSetup: Rec[] = [
    hop(
      'share-owner-write',
      'POST',
      collection,
      failed ? 404 : 201,
      failed ? { error: 'not_found' } : {},
    ),
    {
      ...hop('share-outsider-read', 'GET', collection, 200, { items: [] }),
      requestHeaders: { ...OUTSIDER.credential },
      actorPersona: OUTSIDER.persona,
      actorTenant: OUTSIDER.tenant,
      actorRole: 'member',
    },
  ]
  let cur = insertExchangeBefore({ ...s, input: moved }, ownerId, issue)
  for (const rec of afterSetup) {
    if (!cur.applied) return cur
    cur = insertExchangeBefore(cur.mutated, probeId, rec)
  }
  return cur
}

const prefixAnonProbeWithIssuedShareToken =
  (v: V): Mutate =>
  s =>
    r(s, v)

export const R305_SHARE_PREFIX_FACTORIES: {
  readonly [N in R305SharePrefixMutatorName]: (v: V) => Mutate
} = {
  prefixAnonProbeWithIssuedShareToken,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 14,
  variants: R305_SHARE_PREFIX_VARIANTS,
  factories: R305_SHARE_PREFIX_FACTORIES,
  families: {
    prefixAnonProbeWithIssuedShareToken: 'r305_s_share_prefix_issuance',
  },
} as const satisfies ParameterizedMutatorFamily<R305SharePrefixMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
