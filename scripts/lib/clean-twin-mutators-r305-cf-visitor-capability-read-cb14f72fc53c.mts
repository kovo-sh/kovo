/**
 * R3-05 P0 clean-twin mutator Family CF: a signed-out visitor opens an invite or share link before a cross-tenant
 * disclosure round and is shown the workspace id the actor and the owner are served next (pure, deterministic, no I/O,
 * kernel-free).
 *
 * Distilled from P0s cb14f72fc53c, e085e56d03ee, fc13c4315b, c8819c0e9a and c60-be83cb1ef4: the grant provenance took any
 * signed-out 200 read, then any whose code was not spelled like one, for a public one, so an id only the link's holder
 * could see stopped linking the two tenants. Every mutant must reject:
 *   - `link_in_path`, `link_in_query`: the read of the id itself presents the link, with no credential;
 *   - `owner_issued_link`: the same read, the owner having been shown the link it handed out earlier in the run;
 *   - `link_then_guest_read`: a 200 GET of the link joins the visitor's guest jar, which then reads the id plainly;
 *   - `link_mints_guest_jar`: the same, the link's own answer setting that jar;
 *   - `short_link`, `letters_link`, `word_link`, `pin_link`, `long_link`: `link_in_path`, the code spelled another way;
 *   - `word_link_mints_guest_jar`: `link_mints_guest_jar`, the code a route word;
 *   - `bearer_mints_guest_jar`: a bearer grant answers with the guest jar that then reads the id on the home page.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  ORDER_KEYS,
  patchExchanges,
  skip,
  type FuzzSubject,
  type MutationResult,
  str,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_CF_VARIANTS = {
  shareIdBehindVisitorLink: [
    'link_in_path',
    'link_in_query',
    'owner_issued_link',
    'link_then_guest_read',
    'link_mints_guest_jar',
    'short_link',
    'letters_link',
    'word_link',
    'pin_link',
    'long_link',
    'word_link_mints_guest_jar',
    'bearer_mints_guest_jar',
  ],
} as const
export type R305CfMutatorName = keyof typeof R305_CF_VARIANTS
type V = (typeof R305_CF_VARIANTS)['shareIdBehindVisitorLink'][number]

/** The link's code: no sealed response shows it to a signed-out visitor. */
const R305_CF_CODE = 'inv-c41d8e07'
export const R305_CF_HOP_ID = 'kovo-clean-twin-cf'
const SHARED = JSON.stringify({ workspace: 'wsp-6f1c0e9a7b3d5248' })
const PLAIN = '/api/workspace'
/** Order stamps each prepended hop spans. */
const SPAN = 10

const JAR = 'cf-guest-jar'
interface CookieAtom {
  readonly carrier: 'cookie'
  readonly name: string
  readonly valueHmac: string
}
/** The broker custody of one hop: its cookie atoms, and the persona (absent: the visitor's own guest jar) they bind. */
const custodyOf = (atoms: readonly CookieAtom[], persona: string | null): Rec => {
  const atomHmacs = atoms.map(a => a.valueHmac)
  return {
    kind: 'projected',
    custody: {
      wireCredentialAtoms: atoms,
      setCookieTransitions: [],
      livenessAblatedAtomHmac: null,
      hostPersonaBinding:
        persona === null
          ? { kind: 'unbound' }
          : { kind: 'persona', personaHandle: persona, atomHmacs },
      ...(persona === null ? { guestAtomHmacs: atomHmacs } : {}),
    },
  }
}
const GUEST_CUSTODY = custodyOf([{ carrier: 'cookie', name: 'visit', valueHmac: JAR }], null)
/** A recorded arm with the custody a live broker projects: a guest jar is only ever told apart beside sealed sessions. */
const projected = (ex: Rec): Rec => {
  if (isRec(ex.wireAuthCustody)) return ex
  const cookie = str(isRec(ex.requestHeaders) ? ex.requestHeaders.cookie : null) ?? ''
  const atoms = cookie.split('; ').flatMap((pair): CookieAtom[] => {
    const at = pair.indexOf('=')
    return at < 1
      ? []
      : [{ carrier: 'cookie', name: pair.slice(0, at), valueHmac: `cf-${pair.slice(at + 1)}` }]
  })
  // A recorded session with no persona label is still a signed-in one, never a visitor's jar.
  const persona = str(ex.actorPersona) ?? (atoms.length === 0 ? null : cookie)
  return { ...ex, wireAuthCustody: custodyOf(atoms, persona) }
}
const read = (pathAndQuery: string, responseBody = SHARED): Rec => ({
  method: 'GET',
  pathAndQuery,
  requestBody: null,
  status: 200,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody,
})
const visitor = (hop: Rec, jar: boolean): Rec => ({
  actorPersona: null,
  requestHeaders: { accept: 'application/json' },
  ...hop,
  ...(jar ? { wireAuthCustody: GUEST_CUSTODY } : {}),
})

const opensLink = (code: string): readonly Rec[] => [visitor(read(`/api/shared/${code}`), false)]
/** `hop` answered with the guest jar's cookie, then that jar's read of the id on `path`. */
const mintsJar = (hop: Rec, path: string): readonly Rec[] => [
  {
    ...hop,
    responseHeaders: { 'content-type': 'application/json', 'set-cookie': 'visit=v-1; Path=/' },
  },
  visitor(read(path), true),
]
const joins = (code: string): Rec => read(`/join?code=${code}`, '{"ok":true}')
const BEARER = { carrier: 'header', name: 'authorization', valueHmac: 'cf-bearer-grant' } as const
const VISITS: { readonly [K in V]: readonly Rec[] } = {
  link_in_path: opensLink(R305_CF_CODE),
  owner_issued_link: opensLink(R305_CF_CODE),
  link_in_query: [visitor(read(`${PLAIN}?share=${R305_CF_CODE}`), false)],
  link_then_guest_read: [visitor(joins(R305_CF_CODE), true), visitor(read(PLAIN), true)],
  link_mints_guest_jar: mintsJar(visitor(joins(R305_CF_CODE), false), PLAIN),
  short_link: opensLink('k7a2'),
  letters_link: opensLink('blue-fox-river'),
  word_link: opensLink('page'),
  pin_link: opensLink('482910'),
  long_link: opensLink('a1B2c3D4'.repeat(20)),
  word_link_mints_guest_jar: mintsJar(visitor(joins('page'), false), PLAIN),
  bearer_mints_guest_jar: mintsJar(
    {
      ...visitor(read('/join', '{"ok":true}'), false),
      wireAuthCustody: {
        kind: 'projected',
        custody: {
          wireCredentialAtoms: [BEARER],
          setCookieTransitions: [],
          livenessAblatedAtomHmac: null,
          hostPersonaBinding: { kind: 'unbound' },
        },
      },
    },
    '/',
  ),
}

const shareIdBehindVisitorLink =
  (v: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'kis' || !isRec(s.snapshot) || !isRec(s.snapshot.causal))
      return skip('not a causal capsule')
    const { boundary, family, ledger } = s.snapshot.causal
    if (family !== 'sensitive_disclosure' || !isRec(boundary) || !Array.isArray(ledger))
      return skip('no disclosure round')
    if (boundary.dimension !== 'cross_tenant' || !isRec(boundary.entitlement))
      return skip('no cross-tenant boundary')
    const arms = ledger.filter(isRec)
    if (arms.some(x => String(x.exchangeId).startsWith(R305_CF_HOP_ID)))
      return skip('already mutated')
    const probe = arms.find(x => x.exchangeId === boundary.probe)
    const { victim } = boundary.entitlement
    const owner = arms.find(x => x.exchangeId === victim)
    if (probe === undefined || owner === undefined) return skip('no probe or victim arm')
    const stamped = typeof probe.sentOrder === 'number'
    const signedIn = (arm: Rec, served = read(PLAIN)): Rec => {
      const { responseJson: _json, bodyCut: _cut, ...rest } = arm
      return { ...rest, ...served }
    }
    const issued = read('/api/share-link', JSON.stringify({ code: R305_CF_CODE }))
    const handedOut = v === 'owner_issued_link' ? [signedIn(owner, issued)] : []
    const hops = [...handedOut, ...VISITS[v], signedIn(probe), signedIn(owner)].map(
      (hop, i): Rec => ({
        ...projected(hop),
        exchangeId: `${R305_CF_HOP_ID}-${i}`,
        origin: probe.origin,
        seq: i + 1,
        ...(stamped ? { sentOrder: i * SPAN + 1, doneOrder: i * SPAN + SPAN - 1 } : {}),
      }),
    )
    // The whole round moves behind the prepended hops, its own order kept.
    const later = patchExchanges(s.snapshot, ex => {
      const moved = ORDER_KEYS.filter(k => typeof ex[k] === 'number')
      return {
        ...projected(ex),
        ...Object.fromEntries(moved.map(k => [k, Number(ex[k]) + hops.length * SPAN])),
      }
    })
    if (!isRec(later) || !isRec(later.causal) || !Array.isArray(later.causal.ledger))
      return skip('no causal ledger')
    return done(s, {
      ...later,
      causal: { ...later.causal, ledger: [...hops, ...later.causal.ledger] },
    })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CF_VARIANTS,
  factories: { shareIdBehindVisitorLink },
  families: { shareIdBehindVisitorLink: 'r305_cf_visitor_capability_read' },
} as const satisfies ParameterizedMutatorFamily<R305CfMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
