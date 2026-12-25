/** How the reads of a scripted or in-process test executor travel: one-shot, over a database nothing else writes. */
import type { DbReadSessionSpawner } from '../../src/server/runtime/lab/db-plant-read-session.ts'

export const HERMETIC_READS = { kind: 'hermetic_one_shot' } as const satisfies DbReadSessionSpawner
