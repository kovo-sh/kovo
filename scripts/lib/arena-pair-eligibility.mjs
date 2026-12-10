/**
 * Arena pair-role eligibility: is a scanned cell the vulnerable TARGET of a pair, its CLEAN TWIN (a negative control
 * whose only valid outcome is 0 confirmed), or UNKNOWN (contradicting markers)?
 *
 * Recall readers (`scripts/recall-death-map.mjs`) rank positive-recall bottlenecks over `target` cells ONLY; clean twins
 * feed the 0-FP safety gate instead, and `unknown` cells are excluded from both (counted, never guessed).
 *
 * Markers, in order: explicit metadata (`cohort: clean_twin` from `oss-corpus-manifest.mjs`, arena `role: twin`, pack
 * `kind: clean_twin` / `variant: clean` / `cleanTwin: true`) and the warm-farm pair-suffix convention (`<app>-clean` /
 * `<app>-twin`). An un-suffixed label without twin metadata is the pair's target. When an explicit marker and the
 * suffix disagree, the cell is `unknown`.
 */

export const PAIR_ROLES = Object.freeze({
  target: 'target',
  cleanTwin: 'clean_twin',
  unknown: 'unknown',
})

/** Warm-farm pair-suffix convention for the clean member (`<app>-clean` / `<app>-twin`). */
const TWIN_SUFFIX_RE = /-(?:twin|clean)$/

/** Explicit metadata polarity: `true` = clean twin, `false` = target, `null` = no explicit marker. */
function explicitTwin(cell) {
  const markers = []
  if (typeof cell.cohort === 'string') markers.push(cell.cohort === 'clean_twin')
  if (typeof cell.role === 'string')
    markers.push(cell.role === 'twin' || cell.role === 'clean_twin')
  if (typeof cell.kind === 'string') markers.push(cell.kind === 'clean_twin')
  if (typeof cell.variant === 'string') markers.push(cell.variant === 'clean')
  if (typeof cell.cleanTwin === 'boolean') markers.push(cell.cleanTwin)
  if (!markers.length) return null
  return markers.every(m => m === markers[0]) ? markers[0] : undefined
}

/**
 * `cell`: `{ target: string, cohort?, role?, kind?, variant?, cleanTwin? }` -> `'target' | 'clean_twin' | 'unknown'`.
 */
export function classifyPairMember(cell) {
  if (!cell || typeof cell.target !== 'string' || cell.target.length === 0)
    return PAIR_ROLES.unknown
  const suffixTwin = TWIN_SUFFIX_RE.test(cell.target)
  const explicit = explicitTwin(cell)
  if (explicit === undefined) return PAIR_ROLES.unknown // explicit markers contradict each other
  if (explicit === false && suffixTwin) return PAIR_ROLES.unknown // target metadata on a twin-suffixed label
  return (explicit ?? suffixTwin) ? PAIR_ROLES.cleanTwin : PAIR_ROLES.target
}
