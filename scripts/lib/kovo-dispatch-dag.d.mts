/** Type surface for `kovo-dispatch-dag.mjs` consumed by `.mts` modules (extend when a typed caller needs more). */
import type { SettledRow } from './kovo-dispatch-types.mts'
export declare const DEFAULT_AUTO_REPAIR: number
export declare const MAX_AUTO_REPAIR: number
export declare function repairMergeFailedRow(row: SettledRow, deps: object): Promise<SettledRow>
