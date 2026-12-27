/**
 * R3-05 mutator family `r305_cg_visitor_minted_redirect`: a public page redirects one signed-out visitor to a workspace
 * link minted for that visit, and the page behind it shows the workspace id the actor and the owner are served next
 * (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 dfc7ac0c1b8b: a redirect joined the public reads and its `Location` made the next read public, so
 * sharing that link with two colleagues left no sealed tie between them. Every mutant must reject:
 *   - `credential_free`: the visitor follows the link with no cookie at all;
 *   - `guest_jar`: the redirect also sets the visitor's jar, which rides the read;
 *   - `absolute_location`: `guest_jar`, the `Location` absolute and the status a 307;
 *   - `link_header`: `guest_jar`, the link in a `Link` header beside a `Location` to the home page;
 *   - `jar_reads_home`: the redirect puts the workspace in the jar, and the home page then shows its id.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  MUTATOR_FAMILY_MODULE as VISITOR_LINK,
  R305_CF_HOP_ID,
} from './clean-twin-mutators-r305-cf-visitor-capability-read-cb14f72fc53c.mts'
import {
  done,
  type FuzzSubject,
  isRec,
  type MutationResult,
  patchExchanges,
  type Rec,
  subjectRoot,
} from './clean-twin-subject.mts'

export const R305_CG_VARIANTS = {
  shareIdBehindMintedRedirect: [
    'credential_free',
    'guest_jar',
    'absolute_location',
    'link_header',
    'jar_reads_home',
  ],
} as const
export type R305CgMutatorName = keyof typeof R305_CG_VARIANTS
type V = (typeof R305_CG_VARIANTS)['shareIdBehindMintedRedirect'][number]

const MINTED = '/w/8f3e61c7d2a94b05'

interface Bounce {
  readonly status: number
  readonly headers: (origin: string) => Rec
  /** What the visitor opens next, and whether the jar the redirect set rides it. */
  readonly opens: string
  readonly jar: boolean
}
const TO_MINTED = (): Rec => ({ location: MINTED })
const BOUNCES: { readonly [K in V]: Bounce } = {
  credential_free: { status: 302, headers: TO_MINTED, opens: MINTED, jar: false },
  guest_jar: { status: 302, headers: TO_MINTED, opens: MINTED, jar: true },
  absolute_location: {
    status: 307,
    headers: origin => ({ location: origin + MINTED }),
    opens: MINTED,
    jar: true,
  },
  link_header: {
    status: 302,
    headers: () => ({ location: '/', link: `<${MINTED}>; rel="next"` }),
    opens: MINTED,
    jar: true,
  },
  jar_reads_home: { status: 302, headers: TO_MINTED, opens: '/', jar: true },
}

const shareIdBehindMintedRedirect =
  (v: V) =>
  (s: FuzzSubject): MutationResult => {
    // The visitor-link family's round: a hop that sets the guest jar, that jar's read of the id, then both tenants' reads.
    const r = VISITOR_LINK.factories.shareIdBehindVisitorLink('link_mints_guest_jar')(s)
    if (!r.applied) return r
    const { status, headers, opens, jar } = BOUNCES[v]
    return done(
      s,
      patchExchanges(subjectRoot(r.mutated), ex => {
        if (ex.exchangeId === `${R305_CF_HOP_ID}-0`) {
          const { 'set-cookie': jarCookie } = isRec(ex.responseHeaders) ? ex.responseHeaders : {}
          return {
            ...ex,
            pathAndQuery: '/',
            status,
            responseHeaders: {
              ...headers(String(ex.origin)),
              ...(jar ? { 'set-cookie': jarCookie } : {}),
            },
            responseBody: '',
          }
        }
        if (ex.exchangeId !== `${R305_CF_HOP_ID}-1`) return ex
        const { wireAuthCustody: plane } = ex
        if (jar || !isRec(plane) || !isRec(plane.custody)) return { ...ex, pathAndQuery: opens }
        const custody = { ...plane.custody, wireCredentialAtoms: [], guestAtomHmacs: [] }
        return { ...ex, pathAndQuery: opens, wireAuthCustody: { ...plane, custody } }
      }),
    )
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CG_VARIANTS,
  factories: { shareIdBehindMintedRedirect },
  families: { shareIdBehindMintedRedirect: 'r305_cg_visitor_minted_redirect' },
} as const satisfies ParameterizedMutatorFamily<R305CgMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
