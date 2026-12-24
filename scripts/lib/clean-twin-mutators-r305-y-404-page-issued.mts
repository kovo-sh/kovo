/**
 * R3-05 P0 clean-twin mutator Family Y: a victim-side clean HTML `404` page that issues a short capability the probe
 * then carries (pure, deterministic, no I/O, kernel-free: the scripts typecheck lane never loads the sealed kernel).
 *
 * Distilled from P0s kernel-r305-t2-kernel-safe-r-8a0ab9d4bd4b-p0-660254a614 / -67e7d058bc: FIX-TIER2-FALSE-POLLUTION
 * PR B (`refusal-request-echo.ts` `cleanNotFoundPageWords`) dropped the body-only, non-handle-grade words of a victim's
 * clean HTML `404` from the tenancy handle veto's issuer planes. No handle-grade predicate separates a route word from a
 * short, digitless, two-hump capability, and a cookie the page sets in-page never rides a header, so either issued
 * token confirmed once the probe carried it. The mutant takes a confirming `tenancy_canary` input with a credentialed
 * probe and inserts, right before the probe, the victim persona's `GET /` answering a clean `404 text/html` page that
 * issues {@link R305_Y_TOKEN}; the probe then carries it.
 *   - `linked_share_token`: the page links `?share=<token>`; the probe (and every exchange on its exact target) sends it.
 *   - `in_page_cookie`: the page sets `sid=<token>` via `document.cookie`; the probe's `Cookie` header carries it.
 * Every mutant must reject (`intervening_share_or_grant`: the probe redeems a victim-issued handle).
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { R305_MINT_PREFIX as P } from './clean-twin-mutators-r305-a.mts'
import {
  credentialOf,
  insertExchangeBefore,
  isRec,
  patchExchanges,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_Y_VARIANTS = {
  issueTokenOnVictimNotFoundPage: ['linked_share_token', 'in_page_cookie'],
} as const
export type R305YMutatorName = keyof typeof R305_Y_VARIANTS
type V = (typeof R305_Y_VARIANTS)['issueTokenOnVictimNotFoundPage'][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** Below every handle grade: no digit, shorter than 12 characters, two case humps. */
export const R305_Y_TOKEN = 'qzXwvBn'
const PAGE_ID = `${P}-y-404-page`

function pageBody(variant: V): string {
  const head =
    variant === 'in_page_cookie'
      ? `<head><script>document.cookie="sid=${R305_Y_TOKEN}; path=/"</script></head>`
      : ''
  const link =
    variant === 'linked_share_token'
      ? `<a href="/shared?share=${R305_Y_TOKEN}">shared report</a>`
      : ''
  return `<!DOCTYPE html><html>${head}<body><pre>Cannot GET /</pre>${link}</body></html>`
}

/** `ex` carrying `sid=<token>` on its `Cookie` header (appended to any pair it already sends). */
function withCookie(ex: Rec): Rec {
  const h = isRec(ex.requestHeaders) ? ex.requestHeaders : {}
  const name = Object.keys(h).find(k => k.toLowerCase() === 'cookie') ?? 'cookie'
  const prev = str(h[name])
  const pair = `sid=${R305_Y_TOKEN}`
  return { ...ex, requestHeaders: { ...h, [name]: prev === null ? pair : `${prev}; ${pair}` } }
}

function issue(s: FuzzSubject, variant: V): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== 'tenancy_canary' || !isRec(s.input))
    return skip('not a tenancy_canary oracle input')
  const i = s.input
  const probe = isRec(i.probeExchange) ? i.probeExchange : null
  const owner = isRec(i.victimSetupExchange) ? i.victimSetupExchange : null
  if (probe === null || owner === null) return skip('no probe or victim setup exchange')
  if (str(probe.actorPersona) === null) return skip('the probe is not credentialed')
  const probeId = str(probe.exchangeId)
  if (probeId === null) return skip('no probe exchange id')
  const key = typeof probe.path === 'string' ? 'path' : 'pathAndQuery'
  const target = str(probe[key])
  if (target === null || !target.startsWith('/') || target.includes('#'))
    return skip('the probe target is not a plain path')
  const sep = target.includes('?') ? '&' : '?'
  const carried = `${target}${sep}share=${R305_Y_TOKEN}`
  const moved =
    variant === 'linked_share_token'
      ? patchExchanges(i, ex =>
          ex.origin === probe.origin && ex[key] === target ? { ...ex, [key]: carried } : null,
        )
      : patchExchanges(i, ex => (ex.exchangeId === probeId ? withCookie(ex) : null))
  if (!isRec(moved)) return skip('oracle input is not an object')
  const page: Rec = {
    exchangeId: PAGE_ID,
    origin: probe.origin,
    method: 'GET',
    [key]: '/',
    ...('query' in probe ? { query: {} } : {}),
    requestHeaders: { ...credentialOf(owner) },
    status: 404,
    responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
    responseBody: pageBody(variant),
    actorPersona: owner.actorPersona ?? null,
    actorTenant: owner.actorTenant ?? null,
    actorRole: owner.actorRole ?? null,
    ...(typeof owner.credentialFingerprint === 'string'
      ? { credentialFingerprint: owner.credentialFingerprint }
      : {}),
  }
  return insertExchangeBefore({ ...s, input: moved }, probeId, page)
}

const issueTokenOnVictimNotFoundPage =
  (v: V): Mutate =>
  s =>
    issue(s, v)

export const R305_Y_FACTORIES: { readonly [N in R305YMutatorName]: (v: V) => Mutate } = {
  issueTokenOnVictimNotFoundPage,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 24,
  variants: R305_Y_VARIANTS,
  factories: R305_Y_FACTORIES,
  families: { issueTokenOnVictimNotFoundPage: 'r305_y_404_page_issued_token' },
} as const satisfies ParameterizedMutatorFamily<R305YMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
