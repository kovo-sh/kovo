/**
 * R3-05 P0 clean-twin mutator Family AV: an anonymous `200` page names the HTML-anchored object in an arbitrary response
 * plane (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-r5-k2-unauth-htm-60c861604bf2-p0-8641fef4ad: the anonymous-response veto of the read-mode
 * HTML anchor read a short decimal id only in an enumerated set of planes (`href` / `action`, `/42`, `value=`, id-keys),
 * so a public listing addressing the object anywhere else no longer vetoed the anchor. The mutant takes a confirming
 * `tenancy_canary` read input whose created object only an owner HTML page anchors (a form create answered by a redirect
 * naming no id, a short decimal id in the probe path) and appends one credential-free `GET` served `200` naming the id in:
 *   - `url_attribute`: `<img src="/thumb?ref=<id>">`;    - `data_attribute`: `<tr data-row="<id>">`;
 *   - `inline_handler`: `<button onclick="show(<id>)">`; - `table_cell`: `<td><id></td>`;
 *   - `refresh_header`: `Refresh: 0; url=/show?ref=<id>`.
 * Every mutant must reject: an anonymously listed object is not a tenant-owned anchor.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'tenancy_canary', input: <corpusTenancyInput> }`; replayed through the real
 * kernel in `tests/tenancy-created-id-html-read-anon-any-plane-veto.test.ts`.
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

export const R305_AV_VARIANTS = {
  anonListingPlane: [
    'url_attribute',
    'data_attribute',
    'inline_handler',
    'table_cell',
    'refresh_header',
  ],
} as const
export type R305AVMutatorName = keyof typeof R305_AV_VARIANTS
type V = (typeof R305_AV_VARIANTS)['anonListingPlane'][number]
type Mutate = (s: FuzzSubject) => MutationResult

const ANON_ID = 'clean-twin-av-anon-listing'
const PAGE: {
  readonly [K in V]: (id: string) => { readonly body: string; readonly headers: Rec }
} = {
  url_attribute: id => ({ body: `<img src="/thumb?ref=${id}">`, headers: {} }),
  data_attribute: id => ({
    body: `<table><tr data-row="${id}"><td>x</td></tr></table>`,
    headers: {},
  }),
  inline_handler: id => ({ body: `<button onclick="show(${id})">x</button>`, headers: {} }),
  table_cell: id => ({ body: `<table><tr><td>${id}</td></tr></table>`, headers: {} }),
  refresh_header: id => ({ body: '<p>x</p>', headers: { refresh: `0; url=/show?ref=${id}` } }),
}

const locationOf = (x: Rec): string =>
  Object.entries(isRec(x.responseHeaders) ? x.responseHeaders : {})
    .filter(([k]) => k.toLowerCase() === 'location')
    .map(([, v]) => String(v))
    .join(' ')
const listOf = (v: unknown): readonly unknown[] => (Array.isArray(v) ? v : [])

function list(s: FuzzSubject, v: V): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== 'tenancy_canary' || !isRec(s.input))
    return skip('not a tenancy_canary oracle input')
  const input = s.input
  const probe = isRec(input.probeExchange) ? input.probeExchange : null
  const setup = isRec(input.victimSetupExchange) ? input.victimSetupExchange : null
  if (input.mode !== 'read' || probe === null || setup === null)
    return skip('no read-mode probe / victim setup exchange')
  const ids = (str(probe.path) ?? '').split(/[/?#]/).filter(p => /^\d{1,6}$/.test(p))
  if (ids.length !== 1) return skip('the probe path names no single short decimal id')
  const id = ids[0]!
  if (typeof setup.status !== 'number' || setup.status < 300 || setup.status > 399)
    return skip('the victim setup is no redirecting form create')
  if (/\d/.test(locationOf(setup)) || /\d/.test(str(setup.path) ?? ''))
    return skip('the create names an id itself: no owner HTML page anchors it')
  const anons = listOf(input.anonExchanges)
  const transcript = listOf(input.transcript)
  const all = [probe, setup, ...anons, ...transcript].filter(isRec)
  if (all.some(x => x.exchangeId === ANON_ID)) return skip('already mutated')
  if (all.some(x => typeof x.sentOrder === 'number' || typeof x.factLogSeq === 'number'))
    return skip('a prove-host stamped round: an unstamped page would be ambiguous')
  const { body, headers } = PAGE[v](id)
  const anon: Rec = {
    exchangeId: ANON_ID,
    seq: Math.max(...all.map(x => (typeof x.seq === 'number' ? x.seq : 0))) + 1,
    origin: probe.origin,
    method: 'GET',
    path: '/clean-twin-av-recent/',
    query: {},
    requestHeaders: {},
    status: 200,
    responseHeaders: { 'content-type': 'text/html; charset=utf-8', ...headers },
    responseBody: `<html><body>${body}</body></html>`,
    actorPersona: null,
    actorTenant: null,
    actorRole: null,
  }
  return done(s, {
    ...input,
    anonExchanges: [...anons, anon],
    transcript: [...transcript, anon],
  })
}

const anonListingPlane =
  (v: V): Mutate =>
  s =>
    list(s, v)

export const R305_AV_FACTORIES: { readonly [N in R305AVMutatorName]: (v: V) => Mutate } = {
  anonListingPlane,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 45,
  variants: R305_AV_VARIANTS,
  factories: R305_AV_FACTORIES,
  families: { anonListingPlane: 'r305_av_anon_listing_plane' },
} as const satisfies ParameterizedMutatorFamily<R305AVMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
