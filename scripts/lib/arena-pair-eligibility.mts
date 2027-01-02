/**
 * Arena pair-role eligibility: is a scanned cell the vulnerable TARGET of a pair, its CLEAN TWIN (a negative control
 * whose only valid outcome is 0 confirmed), or UNKNOWN (contradicting markers)?
 *
 * Recall readers (`scripts/recall-death-map.mjs`) rank positive-recall bottlenecks over `target` cells ONLY; clean twins
 * feed the 0-FP safety gate instead, and `unknown` cells are excluded from both (counted, never guessed).
 *
 * Markers, in order: explicit metadata (`cohort: clean_twin` from `oss-corpus-manifest.mjs`, arena `role: twin`, pack
 * `kind: clean_twin` / `variant: clean` / `cleanTwin: true`) and the copy's name suffix
 * ({@link isCleanTwin}). `cleanTwin: true` wins over the cohort, which is only a split: a declared twin can be pinned
 * `held_out_*` or `graduated_eval`. An un-suffixed label without twin metadata is the pair's target. When an explicit
 * marker and the suffix disagree, the cell is `unknown`.
 */

export const PAIR_ROLES = Object.freeze({
  target: 'target',
  cleanTwin: 'clean_twin',
  unknown: 'unknown',
} as const)

export type PairRole = (typeof PAIR_ROLES)[keyof typeof PAIR_ROLES]

export interface PairCell {
  readonly target: string
  readonly cohort?: string | null
  readonly role?: string | null
  readonly kind?: string | null
  readonly variant?: string | null
  readonly cleanTwin?: boolean | null
}

/**
 * The ONE rule for the name of an app's repaired copy (its clean twin), over every spelling our own runners write:
 * `<app>` + `-` or `_` + `clean-twin` / `clean_twin` / `clean` / `twin`.
 */
const TWIN_SUFFIX_RE = /[-_](?:clean[-_]twin|clean|twin)$/

/** Whether `name` is the repaired copy of an app, by its suffix alone. */
export const isCleanTwin = (name: string): boolean => TWIN_SUFFIX_RE.test(name)

/** The app `name` belongs to, the same for the app and its repaired copy: `app-a_clean_twin` -> `app-a`. */
export const baseApp = (name: unknown): string => String(name).replace(TWIN_SUFFIX_RE, '')

/** Explicit metadata polarity: `true` = clean twin, `false` = target, `null` = none, `undefined` = contradiction. */
function explicitTwin(cell: PairCell): boolean | null | undefined {
  const markers: boolean[] = []
  // A cohort names the split, so it never contradicts a declared clean twin.
  if (typeof cell.cohort === 'string' && cell.cleanTwin !== true)
    markers.push(cell.cohort === 'clean_twin')
  if (typeof cell.role === 'string')
    markers.push(cell.role === 'twin' || cell.role === 'clean_twin')
  if (typeof cell.kind === 'string') markers.push(cell.kind === 'clean_twin')
  if (typeof cell.variant === 'string') markers.push(cell.variant === 'clean')
  if (typeof cell.cleanTwin === 'boolean') markers.push(cell.cleanTwin)
  const first = markers[0]
  if (first === undefined) return null
  return markers.every(m => m === first) ? first : undefined
}

export function classifyPairMember(cell: PairCell | null | undefined): PairRole {
  if (!cell || typeof cell.target !== 'string' || cell.target.length === 0)
    return PAIR_ROLES.unknown
  const suffixTwin = isCleanTwin(cell.target)
  const explicit = explicitTwin(cell)
  if (explicit === undefined) return PAIR_ROLES.unknown // explicit markers contradict each other
  if (explicit === false && suffixTwin) return PAIR_ROLES.unknown // target metadata on a twin-suffixed label
  return (explicit ?? suffixTwin) ? PAIR_ROLES.cleanTwin : PAIR_ROLES.target
}
