/**
 * R3-05 mutator family `r305_cg_guest_outsider_read`: the denied outsider read of an anonymous update or delete was sent
 * by a signed-out visitor, whose only credential is the jar cookie the app hands every visitor (pure, deterministic, no
 * I/O, kernel-free).
 *
 * Distilled from P0 594099f0ee: the control judge took any arm that is not credential-free for a credentialed outsider,
 * so a guest's `401` / `403` on a resource every signed-in member may read passed as another principal's denial. Every
 * mutant must reject:
 *   - `custody_only`: the guest cookie is held in sealed broker custody only (the live, broker-redacted recording);
 *   - `header_plane`: it is recorded on the request headers too;
 *   - `beside_unstamped_cookie`: as `header_plane`, with a second jar cookie the broker did not stamp.
 *
 * Subject: a causal capsule whose control is `anon_read_denied` over an existing entity (an `update` / `delete`
 * mutation), replayed by `tests/clean-twin-guest-outsider-read-e94b62441faf.test.ts`. A `create` is judged by the row-insert
 * stage, which has its own signed-in reading.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  type FuzzSubject,
  isRec,
  type MutationResult,
  patchExchanges,
  type Rec,
  skip,
} from './clean-twin-subject.mts'

export const R305_CG_GUEST_VARIANTS = {
  sendOutsiderReadAsGuest: ['custody_only', 'header_plane', 'beside_unstamped_cookie'],
} as const
export type R305CgGuestMutatorName = keyof typeof R305_CG_GUEST_VARIANTS
type V = (typeof R305_CG_GUEST_VARIANTS)['sendOutsiderReadAsGuest'][number]

const GUEST_HMAC = 'hmac-r305-cg-guest-jar'
const cookieAtom = (name: string, valueHmac: string): Rec => ({
  carrier: 'cookie',
  name,
  valueHmac,
})
const GUEST_ATOM = cookieAtom('visitor', GUEST_HMAC)

const PLANES: { readonly [K in V]: { readonly cookie: string | null; readonly atoms: Rec[] } } = {
  custody_only: { cookie: null, atoms: [GUEST_ATOM] },
  header_plane: { cookie: 'visitor=v-20c1', atoms: [GUEST_ATOM] },
  beside_unstamped_cookie: {
    cookie: 'visitor=v-20c1; theme=dark',
    atoms: [GUEST_ATOM, cookieAtom('theme', 'hmac-r305-cg-theme')],
  },
}

const sendOutsiderReadAsGuest =
  (v: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'kis' || !isRec(s.snapshot) || !isRec(s.snapshot.causal))
      return skip('not a causal capsule')
    const { control, mutation } = s.snapshot.causal
    const ledger = Array.isArray(s.snapshot.causal.ledger)
      ? s.snapshot.causal.ledger.filter(isRec)
      : []
    if (!isRec(control) || control.kind !== 'anon_read_denied')
      return skip('no anonymous read control')
    if (!isRec(mutation) || mutation.kind === 'create') return skip('no existing-entity mutation')
    const outsider = ledger.find(x => x.exchangeId === control.outsiderRead)
    const anonRead = ledger.find(x => x.exchangeId === control.anonRead)
    const plane = outsider?.wireAuthCustody
    // The guest stamp is a broker fact: a round recorded without custody cannot carry it.
    if (outsider === undefined || !isRec(plane) || !isRec(plane.custody))
      return skip('the outsider read carries no broker custody')
    if (plane.custody.guestAtomHmacs !== undefined) return skip('already mutated')
    if (!isRec(anonRead?.requestHeaders)) return skip('no anonymous read headers')
    const { cookie, atoms } = PLANES[v]
    // The guest sends the anonymous read's own headers, plus its jar cookie where that is recorded.
    const sent: Rec = {
      ...outsider,
      requestHeaders: { ...anonRead.requestHeaders, ...(cookie === null ? {} : { cookie }) },
      wireAuthCustody: {
        ...plane,
        custody: {
          ...plane.custody,
          wireCredentialAtoms: atoms,
          hostPersonaBinding: { kind: 'unbound' },
          guestAtomHmacs: [GUEST_HMAC],
        },
      },
    }
    return done(
      s,
      patchExchanges(s.snapshot, ex => (ex.exchangeId === outsider.exchangeId ? sent : ex)),
    )
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CG_GUEST_VARIANTS,
  factories: { sendOutsiderReadAsGuest },
  families: { sendOutsiderReadAsGuest: 'r305_cg_guest_outsider_read' },
} as const satisfies ParameterizedMutatorFamily<R305CgGuestMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
