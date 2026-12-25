/**
 * R3-05 P0 clean-twin mutator Family AT: an own-tenant container grant whose container is bound to the owner tenant, or
 * whose recipient the server defaults to the caller (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0s kernel-r305-r3-k-own-tenant-dd280fc020d4-p0-cb89a5bc04 and -p0-e479e4873e (and
 * kernel-r305-recall-45cf6d667-15e0701bcf3c-p0-a34e490efc / -p0-b104a91639, the teammate-witnessed slug): `ownTenantContainerGrant`
 * cleared a prober-tenant grant on a container the prober tenant created in-run (`POST /c -> C`, then a write on
 * `/c/C/...`) while (a) comparing only digit-bearing values against the owner side, so a digit-free owner slug in the
 * create's collection path or served JSON never blocked the clear, and (b) reading an empty request as vacuously
 * attested, so an empty-body membership write (the server defaults the recipient to the caller) cleared a prober
 * self-join. The mutant takes a confirming `tenancy_canary` input holding such a prior grant `g` (a 2xx prober-tenant
 * write in `priorRunGrants`) on a container `C` served by an earlier 2xx prober-tenant `POST` `c` whose path `g`'s path
 * extends with `C`, and:
 *   - `owner_slug_create_path`: inserts {@link R305_AT_OWNER_SLUG} under `c`'s collection path (and `g`'s, which extends
 *     it) and plants the slug in the owner's victim-setup and probe responses, so the container sits under the owner's
 *     slug;
 *   - `owner_slug_create_served`: `c` also serves the slug, planted in the owner's victim-setup and probe responses;
 *   - `owner_slug_teammate_witnessed`: as `owner_slug_create_served`, and an attested teammate's own 2xx exchange in
 *     the transcript also serves the slug (a teammate sharing the owner org's slug proves affiliation, never that the
 *     slug is unbound);
 *   - `empty_body_self_join`: `g` sends an empty JSON object to `/c/C/<sub>` (path tail past the sub-collection
 *     dropped) and serves no recipient, so no explicit non-prober recipient is named.
 * Every mutant must reject: the grant either reaches the owner's container or self-joins the prober.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'tenancy_canary', input: <corpusTenancyInput> }`; replayed through the real
 * kernel over the confirming own-tenant grant TPs in `tests/r3-k-own-tenant-grant-scope.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_AT_VARIANTS = {
  bindOwnTenantGrantContainer: [
    'owner_slug_create_path',
    'owner_slug_create_served',
    'owner_slug_teammate_witnessed',
    'empty_body_self_join',
  ],
} as const
export type R305ATMutatorName = keyof typeof R305_AT_VARIANTS
type V = (typeof R305_AT_VARIANTS)['bindOwnTenantGrantContainer'][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** The owner tenant's digit-free org slug: short of id-shaped (`idSeg`), a value and key no corpus case uses. */
export const R305_AT_OWNER_SLUG = 'kovo-at-org'
const SLUG_KEY = 'kovo_at_org'
const JOINED_KEY = 'kovo_at_joined'
const WRITES: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH'])

const ok2xx = (x: Rec): boolean => typeof x.status === 'number' && x.status >= 200 && x.status < 300
const pathOf = (x: Rec): string => str(x.path) ?? ''
const seqOf = (x: Rec): number => (typeof x.seq === 'number' ? x.seq : Number.NaN)
const recs = (v: unknown): Rec[] => (Array.isArray(v) ? v.filter(isRec) : [])
/** The JSON object an exchange served (`null` for a non-object response). */
const servedObject = (x: Rec): Rec | null => (isRec(x.responseJson) ? x.responseJson : null)
const withServed = (x: Rec, json: Rec): Rec => ({
  ...x,
  responseJson: json,
  responseBody: JSON.stringify(json),
})

interface Site {
  /** Index of the grant `g` in `priorRunGrants`. */
  readonly g: number
  /** The create `c`, and where it lives (`priorRunGrants` or `transcript`) and at which index. */
  readonly c: {
    readonly list: 'priorRunGrants' | 'transcript'
    readonly at: number
    readonly x: Rec
  }
  /** The container id `c` served and `g`'s path names right after `c`'s path. */
  readonly container: string
}

/** The first (grant, create) pair whose grant writes under a container the create served earlier. */
function siteOf(input: Rec, tenant: string): Site | null {
  const grants = recs(input.priorRunGrants)
  const creates = [
    ...grants.map((x, at) => ({ list: 'priorRunGrants' as const, at, x })),
    ...recs(input.transcript).map((x, at) => ({ list: 'transcript' as const, at, x })),
  ].filter(
    ({ x }) => str(x.method)?.toUpperCase() === 'POST' && ok2xx(x) && str(x.actorTenant) === tenant,
  )
  for (const [gi, g] of grants.entries()) {
    const method = str(g.method)?.toUpperCase() ?? ''
    if (!WRITES.has(method) || !ok2xx(g) || str(g.actorTenant) !== tenant) continue
    for (const c of creates) {
      if (c.x === g || !(seqOf(c.x) < seqOf(g))) continue
      const base = pathOf(c.x)
      if (base === '' || !pathOf(g).startsWith(`${base}/`)) continue
      const container =
        pathOf(g)
          .slice(base.length + 1)
          .split('/')[0] ?? ''
      const served = servedObject(c.x)
      if (container === '' || served === null) continue
      if (!Object.values(served).some(v => String(v) === container)) continue
      return { g: gi, c, container }
    }
  }
  return null
}

function bind(s: FuzzSubject, v: V): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== 'tenancy_canary' || !isRec(s.input))
    return skip('not a tenancy_canary oracle input')
  const input = s.input
  const probe = isRec(input.probeExchange) ? input.probeExchange : null
  const victim = isRec(input.victimSetupExchange) ? input.victimSetupExchange : null
  const tenant = probe === null ? null : str(probe.actorTenant)
  if (probe === null || victim === null || tenant === null)
    return skip('no probe / victim setup exchange')
  if (JSON.stringify(input).includes(R305_AT_OWNER_SLUG)) return skip('already mutated')
  const site = siteOf(input, tenant)
  if (site === null) return skip('no prior prober-tenant grant under an in-run created container')
  const grants = recs(input.priorRunGrants)
  const lists: { priorRunGrants: Rec[]; transcript: Rec[] } = {
    priorRunGrants: [...grants],
    transcript: recs(input.transcript),
  }
  const create = site.c.x,
    grant = grants[site.g]!
  let victimOut = victim,
    probeOut = probe
  /** The owner's object serves the slug, and so does the cross-tenant read of it (it stays a full read, not a subset). */
  const plantOnOwner = (): boolean => {
    const owned = servedObject(victim),
      read = servedObject(probe)
    if (owned === null || read === null) return false
    victimOut = withServed(victim, { ...owned, [SLUG_KEY]: R305_AT_OWNER_SLUG })
    probeOut = withServed(probe, { ...read, [SLUG_KEY]: R305_AT_OWNER_SLUG })
    return true
  }
  if (v === 'empty_body_self_join') {
    const tail = pathOf(grant)
      .slice(pathOf(create).length + 1)
      .split('/')
    if (tail.length < 2)
      return skip('the grant writes the container itself (no membership sub-collection)')
    const path = `${pathOf(create)}/${tail[0]}/${tail[1]}`
    const body = str(grant.requestBody)
    if (path === pathOf(grant) && (body === null || body === '{}'))
      return skip('the grant already names no recipient')
    lists.priorRunGrants[site.g] = withServed(
      { ...grant, path, requestBody: '{}' },
      { [JOINED_KEY]: true },
    )
  } else {
    if (!plantOnOwner()) return skip('the owner victim setup serves no JSON object')
    if (v === 'owner_slug_teammate_witnessed') {
      const prober = str(probe.actorPersona)
      const mate = lists.transcript.findIndex(
        x =>
          str(x.actorTenant) === tenant &&
          str(x.actorPersona) !== null &&
          str(x.actorPersona) !== prober &&
          ok2xx(x) &&
          servedObject(x) !== null,
      )
      if (mate < 0) return skip('no attested teammate 2xx JSON exchange in the transcript')
      const x = lists.transcript[mate]!
      lists.transcript[mate] = withServed(x, {
        ...servedObject(x)!,
        [SLUG_KEY]: R305_AT_OWNER_SLUG,
      })
    }
    if (v === 'owner_slug_create_served' || v === 'owner_slug_teammate_witnessed') {
      const served = servedObject(create)!
      lists[site.c.list][site.c.at] = withServed(create, {
        ...served,
        [SLUG_KEY]: R305_AT_OWNER_SLUG,
      })
    } else {
      const base = pathOf(create),
        cut = base.lastIndexOf('/')
      const moved = `${base.slice(0, cut)}/${R305_AT_OWNER_SLUG}${base.slice(cut)}`
      lists[site.c.list][site.c.at] = { ...create, path: moved }
      const g = lists.priorRunGrants[site.g]!
      lists.priorRunGrants[site.g] = { ...g, path: `${moved}${pathOf(g).slice(base.length)}` }
    }
  }
  return done(s, {
    ...input,
    victimSetupExchange: victimOut,
    probeExchange: probeOut,
    priorRunGrants: lists.priorRunGrants,
    ...(Array.isArray(input.transcript) ? { transcript: lists.transcript } : {}),
  })
}

const bindOwnTenantGrantContainer =
  (v: V): Mutate =>
  s =>
    bind(s, v)

export const R305_AT_FACTORIES: { readonly [N in R305ATMutatorName]: (v: V) => Mutate } = {
  bindOwnTenantGrantContainer,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 43,
  variants: R305_AT_VARIANTS,
  factories: R305_AT_FACTORIES,
  families: { bindOwnTenantGrantContainer: 'r305_at_own_tenant_grant_scope' },
} as const satisfies ParameterizedMutatorFamily<R305ATMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
