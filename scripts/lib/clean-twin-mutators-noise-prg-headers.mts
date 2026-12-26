/**
 * Benign-noise family: transport headers and post/redirect/get status (pure, deterministic, no I/O; `must_preserve`).
 *
 *   - `transportHeaders`: a proxy stamps every response with constant caching / tracing / hardening headers (a header the
 *     exchange already records is never overwritten);
 *   - `redirect302To303`: a refused or accepted form write answers its redirect as `303 See Other` instead of `302 Found`
 *     (both send the browser to the same `Location` with a GET).
 */
import type { CategoriesOf, NoisePreserveMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  patchExchanges,
  skip,
  subjectRoot,
  type FuzzSubject,
  type MutationResult,
} from './clean-twin-subject.mts'

const TRANSPORT_HEADERS: Readonly<Record<string, string>> = {
  'referrer-policy': 'same-origin',
  'server-timing': 'edge;dur=3',
  'strict-transport-security': 'max-age=31536000',
  'x-request-id': 'edge-7d1c',
}

function transportHeaders(s: FuzzSubject): MutationResult {
  let hits = 0
  const root = patchExchanges(subjectRoot(s), ex => {
    if (!isRec(ex.responseHeaders)) return null
    const recorded = new Set(Object.keys(ex.responseHeaders).map(k => k.toLowerCase()))
    const added = Object.entries(TRANSPORT_HEADERS).filter(([k]) => !recorded.has(k))
    if (added.length === 0) return null
    hits++
    return { ...ex, responseHeaders: { ...ex.responseHeaders, ...Object.fromEntries(added) } }
  })
  return hits === 0 ? skip('no recorded response header plane') : done(s, root)
}

function redirect302To303(s: FuzzSubject): MutationResult {
  let hits = 0
  const root = patchExchanges(subjectRoot(s), ex => {
    if (ex.status !== 302 || ex.method !== 'POST') return null
    hits++
    return { ...ex, status: 303 }
  })
  return hits === 0 ? skip('no form write answered by a 302') : done(s, root)
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'noise_preserve',
  order: 202,
  over: 'any',
  category: 'noise_prg_headers',
  mutators: [
    { name: 'transportHeaders', mutate: transportHeaders },
    { name: 'redirect302To303', mutate: redirect302To303 },
  ],
} as const satisfies NoisePreserveMutatorFamily
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
