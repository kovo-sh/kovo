/** The per-file Bitter-Lesson debt counts of one checkout (bl-audit-debt.mts). Run through pool-op.mts by bl-debt-ask.mts. */
import { resolve } from 'node:path'
import { scanBlHeuristicFiles } from './bl-audit-debt.mts'
import type { BlDebtRow } from './bl-debt-ask.mts'
import { poolOpMain } from './pool-op-main.mts'

export const blDebtRows = (root: string, scanRoot: string): BlDebtRow[] =>
  scanBlHeuristicFiles(resolve(root, scanRoot)).map(({ file, loc, regexHits, wordlistSets }) => ({
    file,
    loc,
    regexHits,
    wordlistSets,
  }))

poolOpMain(import.meta.url, blDebtRows)
