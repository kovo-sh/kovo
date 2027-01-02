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
 *
 * The folder name of a cell our runners scan is written ({@link cellName}) and read here, from the same tables.
 */
import type { GauntletTopology, GauntletVariant } from './flash-gauntlet/types.mts'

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

/** The folder in a cell that our runners pass to the scan as `--output-dir`; it never names the run. */
export const SCAN_OUT_DIR = 'out'

/** Whether a cell of this variant is the repaired copy. */
const VARIANT_IS_COPY = {
  vulnerable: false,
  clean_twin: true,
} as const satisfies Record<GauntletVariant, boolean>

/** What each worker set-up adds to the end of a cell's folder name. */
const TOPOLOGY_ENDING = {
  solo: '',
  multi_worker: '-multi_worker',
  burn_sized: '-burn_sized',
} as const satisfies Record<GauntletTopology, string>

const cellEnding = (variant: string, topologyEnding: string): string =>
  `-${variant}${topologyEnding}`

/** The folder name of one scanned cell: `<case>-<variant>`, plus `-<topology>` unless solo. */
export const cellName = (
  caseId: string,
  variant: GauntletVariant,
  topology: GauntletTopology,
): string => `${caseId}${cellEnding(variant, TOPOLOGY_ENDING[topology])}`

/** Every ending {@link cellName} writes. */
const CELL_ENDINGS = Object.entries(VARIANT_IS_COPY).flatMap(([variant, isCopy]) =>
  Object.values(TOPOLOGY_ENDING).map(t => ({ ending: cellEnding(variant, t), isCopy })),
)

/** The other spellings of a repaired copy: `<app>` + `-` or `_` + `clean-twin` / `clean_twin` / `clean` / `twin`. */
const TWIN_SUFFIX_RE = /[-_](?:clean[-_]twin|clean|twin)$/

/** The ONE rule for the name of an app or its repaired copy (its clean twin), over every spelling our runners write. */
function readName(name: string): { readonly app: string; readonly isCopy: boolean } {
  const cell = CELL_ENDINGS.find(({ ending }) => name.endsWith(ending))
  if (cell !== undefined) return { app: name.slice(0, -cell.ending.length), isCopy: cell.isCopy }
  const app = name.replace(TWIN_SUFFIX_RE, '')
  return { app, isCopy: app !== name }
}

/** Whether `name` is the repaired copy of an app, by its ending alone. */
export const isCleanTwin = (name: string): boolean => readName(name).isCopy

/** The app `name` belongs to, the same for the app and its repaired copy: `app-a_clean_twin` -> `app-a`. */
export const baseApp = (name: unknown): string => readName(String(name)).app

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
