/** What a run without calls under way or findings to judge answers for its main part (`mainPartMoney`): `budgetUsd` less spent. */
import type { MainPartMoney } from '../../src/server/core/ports/llm-spend.ts'

export const moneyLeft = (budgetUsd: number, spentUsd: number): MainPartMoney =>
  budgetUsd > 0
    ? { kind: 'limited', leftUsd: Math.max(0, budgetUsd - spentUsd), budgetUsd }
    : { kind: 'unlimited' }
