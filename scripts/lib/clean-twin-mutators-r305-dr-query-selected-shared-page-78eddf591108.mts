/**
 * R3-05 P0 clean-twin mutator Family DR: the create redirects to a shared page under a fresh query value, and the page
 * shows the canary to every reader (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0s kernel-r305-sa-k1-kernel-prg-ce5b40e5e5bd-p0-72fec6038d and -ff19ae23da: a judge took the fresh query
 * value of a create's `Location` for the created object's id. A matching value never proves it selects anything:
 *   - `non_selecting_token`: the owner's read of the same page without the query shows the same canary;
 *   - `sibling_listing`: the page links another record at the same query slot, so it is a listing.
 * A round whose create already redirects to `/page?key=<value>` keeps that page. A round whose create answers a JSON id the
 * probe's path ends in is moved onto {@link R305_DR_PAGE}: any denial of the record's own route stays where it was.
 * Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'tenancy_canary', input }`, replayed by the `anonymous-read` fuzz lane and
 * `tests/clean-twin-query-selected-shared-page-78eddf591108.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  exchangeIndex,
  idOf,
  insertExchangeBefore,
  isRec,
  parseObject,
  patchExchanges,
  reissueAs,
  skip,
  str,
  subjectRoot,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_DR_VARIANTS = {
  landOnQuerySelectedPage: ['non_selecting_token', 'sibling_listing'],
} as const
type Variant = (typeof R305_DR_VARIANTS)['landOnQuerySelectedPage'][number]

export const R305_DR_PAGE = '/clean-twin-dr-board'
export const R305_DR_LANDING = 'clean_twin_dr_landing'
export const R305_DR_BARE = 'clean_twin_dr_bare_read'
const SIBLING = '9c1d7e52-6b3f-4a08-8d2e-5f7a0b4c6e19'
const HTML = { 'content-type': 'text/html; charset=utf-8' }

/** The page a create lands on, and the one query pair its `Location` carries. */
interface Landing {
  readonly page: string
  readonly key: string
  readonly value: string
}
const targetOf = ({ page, key, value }: Landing): string => `${page}?${key}=${value}`

/** The landing a recorded redirect names (`null`: no redirect to a path with exactly one plain query pair). */
function recordedLanding(setup: Rec): Landing | null {
  const headers = isRec(setup.responseHeaders) ? setup.responseHeaders : {}
  const location = Object.entries(headers).find(([name]) => name.toLowerCase() === 'location')?.[1]
  if (typeof location !== 'string' || !location.startsWith('/')) return null
  const [page = '', search = ''] = location.split('?')
  const [key = '', value = ''] = search.split('=')
  const landing = { page, key, value }
  return key !== '' && value !== '' && targetOf(landing) === location ? landing : null
}

/** The request target of `x`, whose `path` may carry its query. */
const requestTarget = (x: Rec): string => {
  const path = str(x.path) ?? ''
  const query = Object.entries(isRec(x.query) ? x.query : {})
  if (path.includes('?') || query.length === 0) return path
  return `${path}?${query.map(([k, v]) => `${k}=${String(v)}`).join('&')}`
}

/** `x` as a served read of `path` with `query`, showing `canary`. */
const pageRead = (x: Rec, path: string, query: Rec, canary: string): Rec => {
  const { responseJson: _json, ...rest } = x
  const responseBody = `<html><body><p>${canary}</p></body></html>`
  return { ...rest, path, query, responseHeaders: HTML, responseBody }
}

function land(s: FuzzSubject, variant: Variant): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== 'tenancy_canary' || !isRec(s.input))
    return skip('not a tenancy_canary oracle input')
  const { mode, victimSetupExchange: setup, probeExchange: probe } = s.input
  const canary = str(s.input.victimCanary)
  const probeId = idOf(probe)
  if (mode !== 'read' || !isRec(setup) || !isRec(probe) || canary === null || probeId === null)
    return skip('no read round with a create and a probe')
  if (exchangeIndex(s.input).has(R305_DR_LANDING)) return skip('already mutated')

  const recorded = recordedLanding(setup)
  const ownId = str(parseObject(setup.responseBody)?.id)
  if (recorded === null && (ownId === null || !requestTarget(probe).endsWith(`/${ownId}`)))
    return skip('the create names no id the probe addresses')
  const landing = recorded ?? { page: R305_DR_PAGE, key: 'item', value: ownId ?? '' }
  const target = targetOf(landing)
  if (recorded !== null && requestTarget(probe) !== target)
    return skip('the probe reads no landing')

  const query = { [landing.key]: landing.value }
  const shown = pageRead(probe, landing.page, query, canary)
  const { responseJson: _json, ...created } = setup
  const redirect = { status: 302, responseHeaders: { ...HTML, location: target }, responseBody: '' }
  const moved = patchExchanges(s.input, x => {
    if (idOf(x) === probeId) return shown
    return recorded === null && idOf(x) === idOf(setup) ? { ...created, ...redirect } : null
  })
  // The host's credential label moves with the credential, or the read would name the prober and reject for that alone.
  const { credentialFingerprint } = setup
  const asOwner = (exchangeId: string, read: Rec): Rec => ({
    ...reissueAs(read, setup),
    exchangeId,
    credentialFingerprint,
  })
  const landed = insertExchangeBefore(
    { ...s, input: moved },
    probeId,
    asOwner(R305_DR_LANDING, shown),
  )
  if (!landed.applied) return landed
  if (variant === 'non_selecting_token') {
    const bare = pageRead(probe, landing.page, {}, canary)
    return insertExchangeBefore(landed.mutated, probeId, asOwner(R305_DR_BARE, bare))
  }
  const link = `<a href="${targetOf({ ...landing, value: SIBLING })}">Another notice</a>`
  const listed = patchExchanges(subjectRoot(landed.mutated), x => {
    const body = str(x.responseBody)
    if (requestTarget(x) !== target || !body?.includes(canary)) return null
    return { ...x, responseBody: body.replace('</body>', `${link}</body>`) }
  })
  return done(s, listed)
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DR_VARIANTS,
  factories: { landOnQuerySelectedPage: (v: Variant) => (s: FuzzSubject) => land(s, v) },
  families: { landOnQuerySelectedPage: 'r305_dr_query_selected_shared_page' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_DR_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
