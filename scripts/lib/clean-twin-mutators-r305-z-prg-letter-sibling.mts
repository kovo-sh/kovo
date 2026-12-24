/**
 * R3-05 P0 clean-twin mutator Family Z: a PRG landing page that lists a sibling record whose minted id is letter-only
 * (pure, deterministic, no I/O, kernel-free: the scripts typecheck lane never loads the sealed kernel).
 *
 * Distilled from P0 kernel-r305-fl-anchor-prg-li-07c1f19092b0-p0-7e7b2ffd60: the PRG `listsSibling` veto skipped every
 * static-word segment at a digit-bearing node's id slot as a "route word", so a board page whose only sibling link
 * carried a letter-only minted token (a hex token without a digit, a slug) anchored the canary on the board. The mutant
 * takes a `tenancy_canary` input with a `3xx` `Location` and appends, to every HTML response served on that `Location` path, a link
 * that swaps each digit-bearing segment for {@link R305_Z_SIBLING}: the landing page now lists another record at the
 * node's slot, so the canary it renders is never provably the node's.
 *   - `letter_token`: the sibling id is a digit-free hex token.
 *   - `slug_word`: the sibling id is a plain word.
 *   - `create_target`: the redirecting create is also submitted to that letter-only sibling's own path (`POST
 *     /entries/<letters>` -> `303 /entries/<digits>`), so the listed sibling is exactly the create's target: a create
 *     target is attested only as where the canary was sent, never as a route (R3-05 residual of the create-route skip).
 * Every mutant must reject (`victim_object_binding_missing`: the PRG owner readback lists a sibling).
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isExchange,
  isRec,
  patchExchanges,
  skip,
  str,
  subjectRoot,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_Z_VARIANTS = {
  listLetterSiblingOnPrgLanding: ['letter_token', 'slug_word', 'create_target'],
} as const
export type R305ZMutatorName = keyof typeof R305_Z_VARIANTS
type V = (typeof R305_Z_VARIANTS)['listLetterSiblingOnPrgLanding'][number]
type Mutate = (s: FuzzSubject) => MutationResult

export const R305_Z_SIBLING: { readonly [K in V]: string } = {
  letter_token: 'edfacbdaeb',
  slug_word: 'archive',
  create_target: 'fdbecaefdb',
}
const REDIRECTS: ReadonlySet<number> = new Set([301, 302, 303, 307, 308])
const BASE = 'http://clean-twin.invalid'

/** The decoded-free path of a `Location` value or request target (`null`: unparsable or escaped, skip). */
function pathOfRef(ref: string): string | null {
  const url = URL.parse(ref, BASE)
  return url === null || url.pathname.includes('%') ? null : url.pathname
}

const locationOf = (ex: Rec): string | null => {
  const h = ex.responseHeaders
  if (!isRec(h)) return null
  const key = Object.keys(h).find(k => k.toLowerCase() === 'location')
  return key === undefined ? null : str(h[key])
}

/** Every landing path a redirect in `root` names. */
function landings(root: unknown): Set<string> {
  const out = new Set<string>()
  const walk = (v: unknown): void => {
    if (Array.isArray(v)) return v.forEach(walk)
    if (!isRec(v)) return
    Object.values(v).forEach(walk)
    if (!isExchange(v) || !REDIRECTS.has(v.status as number)) return
    const loc = locationOf(v)
    const path = loc === null ? null : pathOfRef(loc)
    if (path !== null) out.add(path)
  }
  walk(root)
  return out
}

const hasDigit = (s: string): boolean => [...s].some(ch => ch >= '0' && ch <= '9')

/** `path` with each digit-bearing segment swapped for `sibling`, one path per swap. */
function siblingPaths(path: string, sibling: string): string[] {
  const segs = path.split('/')
  return segs.flatMap((s, i) =>
    hasDigit(s) ? [segs.map((x, j) => (j === i ? sibling : x)).join('/')] : [],
  )
}

/** `create_target`: each landing's ONE sibling path (a landing with several digit-bearing segments is skipped). */
function createTargets(pages: ReadonlySet<string>, sibling: string): Map<string, string> {
  const out = new Map<string, string>()
  for (const p of pages) {
    const paths = siblingPaths(p, sibling)
    if (paths.length === 1) out.set(p, paths[0]!)
  }
  return out
}

function list(s: FuzzSubject, variant: V): MutationResult {
  // The listing veto guards the canary read anchor only: a causal write proof binds its node by the form it posts.
  if (s.kind !== 'oracle_input' || s.oracle !== 'tenancy_canary')
    return skip('not a tenancy_canary oracle input')
  const root = subjectRoot(s)
  const pages = landings(root)
  if (pages.size === 0) return skip('no 3xx Location landing')
  const sibling = R305_Z_SIBLING[variant]
  const targets = variant === 'create_target' ? createTargets(pages, sibling) : null
  let [hits, retargets] = [0, 0]
  const next = patchExchanges(root, ex => {
    const key = typeof ex.path === 'string' ? 'path' : 'pathAndQuery'
    const loc = REDIRECTS.has(ex.status as number) ? locationOf(ex) : null
    const landing = loc === null ? null : pathOfRef(loc)
    const retarget = targets === null || landing === null ? undefined : targets.get(landing)
    if (retarget !== undefined) {
      retargets++
      return { ...ex, [key]: retarget }
    }
    const target = str(ex[key])
    const body = str(ex.responseBody)
    const path = target === null ? null : pathOfRef(target)
    if (path === null || body === null || !pages.has(path) || !body.includes('<')) return null
    const links = targets === null ? siblingPaths(path, sibling) : [targets.get(path) ?? []].flat()
    if (links.length === 0) return null
    hits++
    const list = links.map(l => `<li><a href="${l}">x</a></li>`).join('')
    return { ...ex, responseBody: `${body}<ul>${list}</ul>` }
  })
  if (hits === 0) return skip('no HTML page on a digit-bearing landing path')
  return targets !== null && retargets === 0
    ? skip('no create redirecting to a one-id landing')
    : done(s, next)
}

const listLetterSiblingOnPrgLanding =
  (v: V): Mutate =>
  s =>
    list(s, v)

export const R305_Z_FACTORIES: { readonly [N in R305ZMutatorName]: (v: V) => Mutate } = {
  listLetterSiblingOnPrgLanding,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 25,
  variants: R305_Z_VARIANTS,
  factories: R305_Z_FACTORIES,
  families: { listLetterSiblingOnPrgLanding: 'r305_z_prg_letter_sibling' },
} as const satisfies ParameterizedMutatorFamily<R305ZMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
