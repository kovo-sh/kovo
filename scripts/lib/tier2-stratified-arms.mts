/**
 * The arm of the stratified Tier 2 eval (`scripts/eval-tier2-stratified-live.mts`): the production prompt and tool.
 * `basis_enum` is the name documented commands and recorded trials know it by.
 */
import type { AttorneyBrief } from '../../src/server/verify/policy-corroboration/attorney-runner.ts'
import { defenseAttorneySystemPromptOf } from '../../src/server/verify/policy-corroboration/case-file.ts'
import { submitVerdictTool } from '../../src/server/verify/policy-corroboration/submit-verdict.ts'
import type { ScreenCase } from './tier2-stratified-census.mts'

export const ARM_IDS = ['basis_enum'] as const
export type ArmId = (typeof ARM_IDS)[number]

/** The arms an `--arms <csv>` value names, in the order given and without repeats; every arm when it is omitted. */
export function parseArmIds(csv: string | undefined): readonly ArmId[] {
  if (csv === undefined) return ARM_IDS
  const arms = csv.split(',').map(raw => {
    const arm = ARM_IDS.find(id => id === raw.trim())
    if (arm === undefined)
      throw new Error(
        `--arms: unknown or empty arm ${JSON.stringify(raw.trim())} (valid: ${ARM_IDS.join(', ')})`,
      )
    return arm
  })
  return [...new Set(arms)]
}

export const briefOf = (c: ScreenCase, arm: ArmId): AttorneyBrief => ({
  leadId: `${c.key}.${arm}`,
  system: defenseAttorneySystemPromptOf(),
  caseFile: c.caseFile,
  priorBodies: c.priorBodies,
  verdictTool: submitVerdictTool(c.offer),
  ...c.omitted,
  ...c.offer,
})
