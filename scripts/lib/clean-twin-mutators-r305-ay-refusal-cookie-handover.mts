/**
 * R3-05 P0 clean-twin mutator Family AY: a refused anonymous read that hands the object over in the cookie it mints
 * (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-recall-a58570ac8-f3e10c4899df-p0-99fec38a5e: a credential-free `401` that sets a cookie
 * became a credited denial, and the DB bracket's run veto skips every credited denial, so the owner's share link (refused
 * to the anonymous visitor, naming the row, parking a pending share in a cookie) no longer vetoed the read of an actor
 * carrying that very cookie. The mutant takes a confirming DB bracket capsule and places the refused share link before the
 * bracket opens; the minted cookie then rides the probe:
 *   - `recorded_cookie`: on the recorded `Cookie` header;
 *   - `broker_custody`: on the sealed broker custody planes only (the live seam: no recorded `Cookie`);
 *   - `anonymous_exchange`: through a second refused anonymous read that carries it and is minted the probe's cookie.
 * Every mutant must reject: the actor may read the row because its owner shared it.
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

export const R305_AY_VARIANTS = {
  handOverByRefusalCookie: ['recorded_cookie', 'broker_custody', 'anonymous_exchange'],
} as const
export type R305AYMutatorName = keyof typeof R305_AY_VARIANTS
type V = (typeof R305_AY_VARIANTS)['handOverByRefusalCookie'][number]
type Mutate = (s: FuzzSubject) => MutationResult

const COOKIE = 'kovo_ay_pending'
const FIRST = 'kovo-ay-share-1'
const SECOND = 'kovo-ay-share-2'
const JSON_TYPE = { 'content-type': 'application/json' }

const headersOf = (x: Rec): Rec => (isRec(x.requestHeaders) ? x.requestHeaders : {})
const cookieKeyOf = (h: Rec): string =>
  Object.keys(h).find(k => k.trim().toLowerCase() === 'cookie') ?? 'cookie'

/** The refused anonymous visit of the owner's share link for the row `path` addresses. */
const shareVisit = (probe: Rec, id: string, path: string, order: number, mints: string): Rec => ({
  ...(probe.origin === undefined ? {} : { origin: probe.origin }),
  exchangeId: id,
  seq: order,
  sentOrder: order * 2 - 1,
  doneOrder: order * 2,
  method: 'GET',
  pathAndQuery: `/kovo-ay/share${path}`,
  requestHeaders: { accept: 'application/json' },
  status: 401,
  responseHeaders: { ...JSON_TYPE, 'set-cookie': `${COOKIE}=${mints}; Path=/; HttpOnly` },
  responseBody: '{"error":"denied"}',
})

const withCookie = (x: Rec, value: string): Rec => {
  const h = headersOf(x)
  const key = cookieKeyOf(h)
  const jar = str(h[key])
  const pair = `${COOKIE}=${value}`
  return { ...x, requestHeaders: { ...h, [key]: jar === null ? pair : `${jar}; ${pair}` } }
}

const cookieAtom = (name: string, value: string): Rec => ({
  carrier: 'cookie',
  name,
  valueHmac: `kovo-ay-hmac-${value}`,
})

/** `x` as the live seam records it: no `Cookie` header, its jar on the sealed broker custody plane. */
function custodied(x: Rec, minted: string | null): Rec {
  const h = headersOf(x)
  const key = cookieKeyOf(h)
  const atoms = (str(h[key]) ?? '')
    .split(';')
    .map(pair => pair.trim().split('='))
    .flatMap(([name, value]) => (name && value ? [cookieAtom(name, value)] : []))
  const persona = str(x.actorPersona)
  const hostPersonaBinding =
    persona === null
      ? { kind: 'unbound' }
      : {
          kind: 'persona',
          personaHandle: persona,
          atomHmacs: atoms.filter(a => a.name !== COOKIE).map(a => a.valueHmac),
        }
  return {
    ...x,
    requestHeaders: Object.fromEntries(Object.entries(h).filter(([k]) => k !== key)),
    wireAuthCustody: {
      kind: 'projected',
      custody: {
        wireCredentialAtoms: atoms,
        setCookieTransitions:
          minted === null
            ? []
            : [{ kind: 'minted', name: COOKIE, valueHmac: `kovo-ay-hmac-${minted}` }],
        livenessAblatedAtomHmac: null,
        hostPersonaBinding,
      },
    },
  }
}

const handOverByRefusalCookie =
  (v: V): Mutate =>
  s => {
    if (s.kind !== 'kis' || !isRec(s.snapshot) || !isRec(s.snapshot.causal))
      return skip('not a causal capsule')
    const causal = s.snapshot.causal
    if (!isRec(causal.dbRowDiff) || !Array.isArray(causal.ledger) || !isRec(causal.runWide))
      return skip('no host DB row bracket')
    if (!Array.isArray(causal.runWide.priorRunExchanges)) return skip('no prior-run ledger')
    const ledger = causal.ledger.filter(isRec)
    const probe = ledger.find(x => x.exchangeId === causal.probe)
    const path = probe === undefined ? null : str(probe.pathAndQuery)
    if (probe === undefined || path === null) return skip('no addressed probe')
    const visits = [shareVisit(probe, FIRST, path, 1, 'share-1')]
    if (v === 'anonymous_exchange')
      visits.push(withCookie(shareVisit(probe, SECOND, path, 2, 'share-2'), 'share-1'))
    const carried = v === 'anonymous_exchange' ? 'share-2' : 'share-1'
    // Only broker custody shows a cookie-carrying client to be anonymous: a recorded `Cookie` reads as a credential.
    const seal = v === 'recorded_cookie' ? (x: Rec) => x : custodied
    const mintOf = (x: Rec): string => (x.exchangeId === FIRST ? 'share-1' : 'share-2')
    const shift = (x: Rec): Rec => ({ ...x, seq: Number(x.seq) + visits.length })
    if (causal.runWide.priorRunExchanges.length > 0)
      return skip('a prior run already holds the first host stamps')
    return done(s, {
      ...s.snapshot,
      causal: {
        ...causal,
        runWide: {
          ...causal.runWide,
          priorRunExchanges: visits.map(x => seal(x, mintOf(x))),
        },
        ledger: ledger.map(x => seal(shift(x === probe ? withCookie(x, carried) : x), null)),
      },
    })
  }

export const R305_AY_FACTORIES: { readonly [N in R305AYMutatorName]: (v: V) => Mutate } = {
  handOverByRefusalCookie,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 48,
  variants: R305_AY_VARIANTS,
  factories: R305_AY_FACTORIES,
  families: { handOverByRefusalCookie: 'r305_ay_refusal_cookie_handover' },
} as const satisfies ParameterizedMutatorFamily<R305AYMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
