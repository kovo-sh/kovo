/**
 * R3-05 P0 clean-twin mutator Family BQ: a binding step that re-mints one cookie beside a kept session (pure,
 * deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-recall-ee9d729d9-e4c76eb44559-p0-edf21c9b68. `keepJarSessionThroughRotation` takes a
 * confirming `identity_binding` rotation and lets one more cookie, on no vault binding, ride every attacker request
 * unchanged. That cookie may be the session the server rotated into the jar, and the re-minted one a mere CSRF cookie,
 * so every mutant must reject. `unknown_origin`: no exchange shows its mint. `served_before`: an earlier attacker read
 * was minted it. `header_plane`: no broker custody at all, so the same cookies ride the raw headers.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'identity_binding', input: { claim, exchanges, mintedCanaries } }`, evaluated
 * in `tests/identity-binding-rotation-beside-ambient-cookie.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isExchange,
  isRec,
  skip,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_BQ_VARIANTS = {
  keepJarSessionThroughRotation: ['unknown_origin', 'served_before', 'header_plane'],
} as const
export type R305BqMutatorName = keyof typeof R305_BQ_VARIANTS
type KeptV = (typeof R305_BQ_VARIANTS)['keepJarSessionThroughRotation'][number]
type Mutate = (s: FuzzSubject) => MutationResult

const KEPT = { name: 'kept_session', valueHmac: 'hmac-kept-jar-session' } as const

/** The sealed custody of one projected exchange, or `null`. */
function custodyOf(ex: Rec): Rec | null {
  const plane = ex.wireAuthCustody
  return isRec(plane) && plane.kind === 'projected' && isRec(plane.custody) ? plane.custody : null
}
const withCustody = (ex: Rec, custody: Rec): Rec => ({
  ...ex,
  wireAuthCustody: { kind: 'projected', custody },
})

const recs = (v: unknown): readonly Rec[] => (Array.isArray(v) ? v.filter(isRec) : [])
const pair = (a: Rec): string => `${String(a.name)}=${String(a.valueHmac)}`

/** The exchange as an unprojected capture shows it: its sealed cookies (named by their HMAC text) on the raw headers. */
function onHeaderPlane(ex: Rec): Rec {
  const custody = custodyOf(ex)
  if (custody === null) return ex
  const { wireAuthCustody: _sealed, ...rest } = ex
  const sent = recs(custody.wireCredentialAtoms).filter(a => a.carrier === 'cookie')
  const minted = recs(custody.setCookieTransitions).filter(t => t.kind === 'minted')
  return {
    ...rest,
    requestHeaders: {
      ...(isRec(ex.requestHeaders) ? ex.requestHeaders : {}),
      cookie: sent.map(pair).join('; '),
    },
    responseHeaders: {
      ...(isRec(ex.responseHeaders) ? ex.responseHeaders : {}),
      ...(minted.length > 0 ? { 'set-cookie': minted.map(pair).join('\n') } : {}),
    },
  }
}

const keepJarSessionThroughRotation =
  (v: KeptV): Mutate =>
  s => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'identity_binding' || !isRec(s.input))
      return skip('not an identity_binding input')
    const { claim, exchanges } = s.input
    if (!isRec(claim) || !Array.isArray(exchanges)) return skip('no claim or exchanges')
    const all = exchanges.filter(isExchange)
    const own = all.filter(x => x.actorPersona === claim.attackerPrincipal)
    const bind = own.find(x => x.exchangeId === claim.bindingExchangeId)
    const minted = bind ? custodyOf(bind)?.setCookieTransitions : null
    if (!bind || !Array.isArray(minted) || minted.length === 0)
      return skip('the binding step mints no sealed cookie')
    if (own.some(x => custodyOf(x) === null)) return skip('an attacker exchange has no custody')
    const kept = all.map((x): Rec => {
      const custody = own.includes(x) ? custodyOf(x) : null
      if (custody === null) return x
      const atoms = Array.isArray(custody.wireCredentialAtoms) ? custody.wireCredentialAtoms : []
      return withCustody(x, {
        ...custody,
        wireCredentialAtoms: [...atoms, { carrier: 'cookie', ...KEPT }],
      })
    })
    const first = own[0]!
    const serving = withCustody(
      {
        ...first,
        exchangeId: 'kept_session_served',
        method: 'GET',
        pathAndQuery: '/home',
        requestBody: undefined,
        requestJson: undefined,
        responseBody: '{"ok":true}',
        responseJson: { ok: true },
      },
      { ...custodyOf(first)!, setCookieTransitions: [{ kind: 'minted', ...KEPT }] },
    )
    const chain =
      v === 'served_before'
        ? [serving, ...kept]
        : v === 'header_plane'
          ? kept.map(onHeaderPlane)
          : kept
    return done(s, { ...s.input, exchanges: chain.map((x, i) => ({ ...x, seq: i + 1 })) })
  }

export const R305_BQ_FACTORIES = { keepJarSessionThroughRotation } as const

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 101,
  variants: R305_BQ_VARIANTS,
  factories: R305_BQ_FACTORIES,
  families: { keepJarSessionThroughRotation: 'r305_bq_kept_jar_session' },
} as const satisfies ParameterizedMutatorFamily<R305BqMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
