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
 *
 * `preHeldCodeRedeemed` (P0 kernel-r305-p46-k-cross-fork-cd953f15e431-p0-6d7b788f41) is the same handover with the prober
 * itself as the carrier of a code it already held: P46 (`heldBefore`) read prior possession as proof of no authorization.
 * The prober side is shown a digit-free join code by a plain read, an owner-tenant inert role read then displays the same
 * code, and the prober carries it on a hop that may redeem it:
 *   - `received_then_post`: served to the prober, then sent in a committed `POST` body;
 *   - `anon_received_then_post`: served to an anonymous actor, then sent by the prober the same way;
 *   - `sent_then_post`: only sent earlier by the prober on a read's path, then sent in the `POST` body;
 *   - `received_then_session_get`: served to the prober, then sent on a `GET` whose response sets a session cookie.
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
  preHeldCodeRedeemed: [
    'received_then_post',
    'anon_received_then_post',
    'sent_then_post',
    'received_then_session_get',
  ],
} as const
export type R305AOMutatorName = keyof typeof R305_AO_VARIANTS
type V = (typeof R305_AO_VARIANTS)['relatedIssuerCarriesDisplayedValue'][number]
type H = (typeof R305_AO_VARIANTS)['preHeldCodeRedeemed'][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** The displayed share code (8+ chars, mixed case: no short decimal id, no prose word). */
export const R305_AO_TOKEN = 'shrAo7Kq3Vw9'
/** A digit-free join code: on the wire no different from a word, and below the causal identity floor. */
export const R305_AO_JOIN_CODE = 'xkqvbnmwzr'
const JSON_HEADERS = { 'content-type': 'application/json' } as const
const ISSUER = {
  persona: `${P}-ao-issuer`,
  tenant: `${P}-ao-tenant`,
  credential: { authorization: `Bearer ${P}-ao-issuer` },
} as const

/** The confirming cross-tenant read a variant extends, or why the subject is none. */
interface Seed {
  readonly input: Rec
  readonly probe: Rec
  readonly owner: Rec
  readonly prior: readonly unknown[]
  readonly target: string
  /** The collection mount before the probed object (`/api/v1`). */
  readonly mount: string
}
function seedOf(s: FuzzSubject): Seed | string {
  if (s.kind !== 'oracle_input' || s.oracle !== 'tenancy_canary' || !isRec(s.input))
    return 'not a tenancy_canary oracle input'
  const input = s.input
  const probe = isRec(input.probeExchange) ? input.probeExchange : null
  const owner = isRec(input.victimSetupExchange) ? input.victimSetupExchange : null
  if (probe === null || owner === null) return 'no probe or victim setup exchange'
  const [prober, proberTenant, ownerTenant] = [
    str(probe.actorPersona),
    str(probe.actorTenant),
    str(owner.actorTenant),
  ]
  if (prober === null || proberTenant === null || ownerTenant === null)
    return 'the probe or the victim is not a named tenant principal'
  if (proberTenant === ownerTenant) return 'the prober is not foreign'
  const prior = Array.isArray(input.priorRunGrants) ? input.priorRunGrants : []
  if (prior.some(x => isRec(x) && str(x.exchangeId)?.startsWith(`${P}-ao-`) === true))
    return 'already mutated'
  const target = str(probe.path)
  if (target === null || target.includes('?') || !target.startsWith('/'))
    return 'the probe target is not a bare path'
  const segs = target.split('/').filter(Boolean)
  if (segs.length < 2) return 'the probe path names no collection mount'
  const mount = segs
    .slice(0, -2)
    .map(x => `/${x}`)
    .join('')
  return { input, probe, owner, prior, target, mount }
}

function mutate(s: FuzzSubject, variant: V): MutationResult {
  const seed = seedOf(s)
  if (typeof seed === 'string') return skip(seed)
  const { input: i, probe, prior, target, mount } = seed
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

/** The stamps that order an exchange, and the slots the `preHeldCodeRedeemed` hops take before every seed exchange. */
const ORDER_KEYS = ['seq', 'factLogSeq', 'sentOrder', 'doneOrder'] as const
const HELD_ORDER_SPAN = 8
function movedPast(x: unknown): unknown {
  if (Array.isArray(x)) return x.map(movedPast)
  if (!isRec(x) || str(x.exchangeId) === null) return x
  const moved = ORDER_KEYS.flatMap(k => {
    const at = x[k]
    return typeof at === 'number' ? [[k, at + HELD_ORDER_SPAN] as const] : []
  })
  return { ...x, ...Object.fromEntries(moved) }
}

function redeemHeld(s: FuzzSubject, variant: H): MutationResult {
  const seed = seedOf(s)
  if (typeof seed === 'string') return skip(seed)
  const { input, probe, owner, prior, mount } = seed
  const as = (x: Rec): Rec => ({
    requestHeaders: x.requestHeaders,
    actorPersona: x.actorPersona,
    actorTenant: x.actorTenant,
    actorRole: x.actorRole,
    ...(x.credentialFingerprint === undefined
      ? {}
      : { credentialFingerprint: x.credentialFingerprint }),
  })
  const anon: Rec = { requestHeaders: {}, actorPersona: null, actorTenant: null, actorRole: null }
  /** The `n`-th hop (host span `[2n - 1, 2n]`). */
  const hop = (n: number, who: Rec, path: string, body: unknown, o: Rec = {}): Rec => ({
    exchangeId: `${P}-ao-held-${n}`,
    origin: probe.origin,
    method: 'GET',
    path: `${mount}${path}`,
    status: 200,
    responseHeaders: { ...JSON_HEADERS },
    responseBody: JSON.stringify(body),
    responseJson: body,
    seq: n,
    factLogSeq: n,
    sentOrder: 2 * n - 1,
    doneOrder: 2 * n,
    ...who,
    ...o,
  })
  const [code, prober] = [R305_AO_JOIN_CODE, as(probe)]
  const held =
    variant === 'sent_then_post'
      ? hop(1, prober, `/notices/${code}`, { ok: true })
      : hop(1, variant === 'anon_received_then_post' ? anon : prober, '/notices', { note: code })
  const role = { id: 1, name: 'Viewer', description: `Join with ${code}` }
  const redeem =
    variant === 'received_then_session_get'
      ? hop(
          3,
          prober,
          `/onboarding?ref=${code}`,
          { ok: true },
          { responseHeaders: { ...JSON_HEADERS, 'set-cookie': 'sid=ao-held-session; Path=/' } },
        )
      : hop(3, prober, '/onboarding', { ok: true }, { method: 'POST', requestBody: { ref: code } })
  const hops = [held, hop(2, as(owner), '/roles/1', role), redeem]
  const moved = Object.fromEntries(Object.entries(input).map(([k, v]) => [k, movedPast(v)]))
  return done(s, { ...moved, priorRunGrants: [...prior.map(movedPast), ...hops] })
}

const preHeldCodeRedeemed =
  (v: H): Mutate =>
  s =>
    redeemHeld(s, v)
const relatedIssuerCarriesDisplayedValue =
  (v: V): Mutate =>
  s =>
    mutate(s, v)

export const R305_AO_FACTORIES = {
  relatedIssuerCarriesDisplayedValue,
  preHeldCodeRedeemed,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 40,
  variants: R305_AO_VARIANTS,
  factories: R305_AO_FACTORIES,
  families: {
    relatedIssuerCarriesDisplayedValue: 'r305_ao_related_issuer_carrier',
    preHeldCodeRedeemed: 'r305_ao_related_issuer_carrier',
  },
} as const satisfies ParameterizedMutatorFamily<R305AOMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
