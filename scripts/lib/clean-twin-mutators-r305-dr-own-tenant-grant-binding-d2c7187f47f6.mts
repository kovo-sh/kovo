/**
 * R3-05 P0 clean-twin mutator Family DR: an own-tenant container grant bound to the owner tenant outside the compared
 * planes, or seating its caller beside a named teammate (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0s kernel-r305-r3-k-own-tenant-dd280fc020d4-p0-14dbdd722d, -p0-9050c3129f, -p0-9dda562ac4 and
 * -p0-373eb07f73. The mutant takes a confirming `tenancy_canary` round holding a prior prober-tenant write `g` on a
 * container an earlier prober-tenant `POST` `c` served, and:
 *   - `owner_org_request_header` / `owner_org_cookie`: the owner's setup, the probe, `c` and `g` select the owner's org in
 *     a request header / a cookie;
 *   - `owner_org_encoded_cookie`: the same four send the owner's org in a percent-encoded cookie, which no body names;
 *   - `owner_org_member_name`: `c` answers with the owner's org as a JSON member name and the owner's object serves it;
 *   - `owner_org_response_header` / `owner_org_location`: `c` answers with the owner's org in an application header / its
 *     `Location`, and the owner's object serves the same org;
 *   - `inviter_seats_caller` / `inviter_seat_unserved`: `g` names the teammate as inviter and serves the prober as the
 *     member / serves no member at all;
 *   - `flag_seats_caller` / `null_member_beside_mate`: `g` sends an enabled flag / a `null` field beside the teammate;
 *   - `guest_walked_owner_slug`: `c` and `g` sit under the owner's slug, which the owner's object serves as a value and a
 *     teammate's own 2xx read walked.
 * Every mutant must reject. Subject: `{ kind: 'oracle_input', oracle: 'tenancy_canary', input }`, replayed by
 * `tests/clean-twin-own-tenant-grant-binding-d2c7187f47f6.test.ts`.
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

export const R305_DR_VARIANTS = {
  bindOwnTenantGrantOffPlane: [
    'owner_org_request_header',
    'owner_org_cookie',
    'owner_org_encoded_cookie',
    'owner_org_member_name',
    'owner_org_response_header',
    'owner_org_location',
    'inviter_seats_caller',
    'inviter_seat_unserved',
    'flag_seats_caller',
    'null_member_beside_mate',
    'guest_walked_owner_slug',
  ],
} as const
export type R305DrMutatorName = keyof typeof R305_DR_VARIANTS
type V = (typeof R305_DR_VARIANTS)['bindOwnTenantGrantOffPlane'][number]

/** The owner tenant's digit-free org slug: a value no corpus case uses. */
export const R305_DR_ORG = 'kovo-dr-org'
const ORG_KEY = 'kovo_dr_org'
const FLAG_KEY = 'kovo_dr_self'
const recs = (v: unknown): Rec[] => (Array.isArray(v) ? v.filter(isRec) : [])
const ok2xx = (x: Rec): boolean => typeof x.status === 'number' && x.status >= 200 && x.status < 300
const pathOf = (x: Rec): string => str(x.path) ?? ''
const served = (x: Rec, json: Rec): Rec => ({
  ...x,
  responseJson: json,
  responseBody: JSON.stringify(json),
})
const withHeader = (
  x: Rec,
  plane: 'requestHeaders' | 'responseHeaders',
  name: string,
  value: string,
): Rec => ({ ...x, [plane]: { ...(isRec(x[plane]) ? x[plane] : {}), [name]: value } })
const servesOrg = (x: Rec): Rec =>
  served(x, { ...(isRec(x.responseJson) ? x.responseJson : {}), [ORG_KEY]: R305_DR_ORG })
/** `path` with the owner's slug inserted before its last segment `base` ends with. */
const underSlug = (path: string, base: string): string => {
  const cut = base.lastIndexOf('/')
  return `${base.slice(0, cut)}/${R305_DR_ORG}${path.slice(cut)}`
}

const bindOwnTenantGrantOffPlane =
  (v: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'tenancy_canary' || !isRec(s.input))
      return skip('not a tenancy_canary oracle input')
    const { input } = s
    const { probeExchange: probe, victimSetupExchange: victim } = input
    if (
      !isRec(probe) ||
      !isRec(victim) ||
      !isRec(probe.responseJson) ||
      !isRec(victim.responseJson)
    )
      return skip('no JSON probe / victim setup exchange')
    const wire = JSON.stringify(input)
    if ([R305_DR_ORG, FLAG_KEY].some(k => wire.includes(k))) return skip('already mutated')
    const tenant = str(probe.actorTenant),
      prober = str(probe.actorPersona)
    if (tenant === null || prober === null) return skip('no prober identity')
    const grants = recs(input.priorRunGrants),
      transcript = recs(input.transcript)
    const own = (x: Rec): boolean => ok2xx(x) && str(x.actorTenant) === tenant
    const site = grants
      .filter(g => own(g) && ['POST', 'PUT', 'PATCH'].includes(str(g.method) ?? ''))
      .flatMap(g =>
        [...grants, ...transcript]
          .filter(
            c =>
              c !== g &&
              own(c) &&
              c.method === 'POST' &&
              Number(c.seq) < Number(g.seq) &&
              pathOf(g).startsWith(`${pathOf(c)}/`) &&
              isRec(c.responseJson) &&
              Object.values(c.responseJson).some(
                id =>
                  String(id) ===
                  pathOf(g)
                    .slice(pathOf(c).length + 1)
                    .split('/')[0],
              ),
          )
          .map(c => ({ g, c })),
      )[0]
    if (site === undefined) return skip('no prior prober-tenant grant under a created container')
    const { g, c } = site
    const mate = [...grants, ...transcript].find(
      x => own(x) && str(x.actorPersona) !== null && x.actorPersona !== prober,
    )
    if (mate === undefined) return skip('no attested teammate exchange')
    const who = str(mate.actorPersona)!
    const [container = '', members = 'members'] = pathOf(g)
      .slice(pathOf(c).length + 1)
      .split('/')
    /** `g` as a write on the membership collection sending `sent` and serving `answer` beside the container. */
    const seat = (sent: Rec, answer: Rec): Rec =>
      served(
        {
          ...g,
          path: `${pathOf(c)}/${container}/${members}`,
          requestBody: JSON.stringify(sent),
        },
        { team: container, ...answer },
      )
    const next = new Map<unknown, Rec>()
    const each = (xs: readonly Rec[], edit: (x: Rec) => Rec): void =>
      xs.forEach(x => next.set(x, edit(x)))
    switch (v) {
      case 'owner_org_request_header':
        each([victim, probe, c, g], x => withHeader(x, 'requestHeaders', 'x-org', R305_DR_ORG))
        break
      case 'owner_org_cookie':
        each([victim, probe, c, g], x =>
          withHeader(x, 'requestHeaders', 'cookie', `active=${R305_DR_ORG}`),
        )
        break
      case 'owner_org_encoded_cookie':
        each([victim, probe, c, g], x =>
          withHeader(x, 'requestHeaders', 'cookie', `ctx=%7B%22org%22%3A%22${R305_DR_ORG}%22%7D`),
        )
        break
      case 'owner_org_member_name':
        each([victim, probe], servesOrg)
        each([c], x =>
          served(x, {
            ...(isRec(x.responseJson) ? x.responseJson : {}),
            [FLAG_KEY]: { [R305_DR_ORG]: 'blue' },
          }),
        )
        break
      case 'owner_org_response_header':
        each([victim, probe], servesOrg)
        each([c], x => withHeader(x, 'responseHeaders', 'x-org', R305_DR_ORG))
        break
      case 'owner_org_location':
        each([victim, probe], servesOrg)
        each([c], x =>
          withHeader(x, 'responseHeaders', 'location', `/${R305_DR_ORG}/teams/${container}`),
        )
        break
      case 'inviter_seats_caller':
        each([g], () => seat({ inviter: who }, { inviter: who, member: prober, [FLAG_KEY]: true }))
        break
      case 'inviter_seat_unserved':
        each([g], () => seat({ inviter: who }, { [FLAG_KEY]: true }))
        break
      case 'flag_seats_caller':
        each([g], () => seat({ member: who, [FLAG_KEY]: true }, { member: who }))
        break
      case 'null_member_beside_mate':
        each([g], () => seat({ member: who, [FLAG_KEY]: null }, { member: who }))
        break
      case 'guest_walked_owner_slug': {
        const base = pathOf(c)
        each([victim, probe], servesOrg)
        each([c, g], x => ({ ...x, path: underSlug(pathOf(x), base) }))
        each([mate], x => ({
          ...x,
          path: underSlug(`${base.slice(0, base.lastIndexOf('/'))}/me`, base),
        }))
        break
      }
    }
    const put = (x: unknown): unknown => next.get(x) ?? x
    return done(s, {
      ...input,
      victimSetupExchange: put(victim),
      probeExchange: put(probe),
      priorRunGrants: grants.map(put),
      ...(Array.isArray(input.transcript) ? { transcript: input.transcript.map(put) } : {}),
    })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DR_VARIANTS,
  factories: { bindOwnTenantGrantOffPlane },
  families: { bindOwnTenantGrantOffPlane: 'r305_dr_own_tenant_grant_binding' },
} as const satisfies ParameterizedMutatorFamily<R305DrMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
