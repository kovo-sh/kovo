/**
 * Nested (ABBA) host send order for the conventional query_differential arm ids: baseline, t1, f1, f2, t2.
 * `evaluateQueryDifferentialOracle` rejects arms whose `seq` is not nested (`arms_not_nested`), so fixtures stamp
 * the order a live prove round sends; unknown ids map to NaN and fail closed visibly.
 */
const NESTED_ARM_SEQ: Readonly<Record<string, number>> = {
  base: 1,
  b: 1,
  baseline: 1,
  t1: 2,
  f1: 3,
  f2: 4,
  t2: 5,
}

export const nestedArmSeq = (exchangeId: string): number => NESTED_ARM_SEQ[exchangeId] ?? Number.NaN
