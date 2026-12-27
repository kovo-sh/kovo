/**
 * merge-batch.mjs `test()`: who a `branch_defect` generated-reset verdict (merge-train-generated-reset.mts) blames.
 * The synthetic `origin/<base>` carry member (`carry: true`, origin's own landings riding first after a base move) is
 * never a branch: it is never blamed `GATE_FAILED`. When the carry is the only culprit the defect is origin's own, so
 * the group settles as a retriable infra fault instead (`carry_only`), never a bogus branch reject.
 */
export type BatchMember = { name: string; sha: string; carry?: boolean }

export type DefectBlame<B extends BatchMember> =
  | { kind: 'blame'; blamed: B[]; rest: B[] }
  | { kind: 'carry_only' }

export function blameBranchDefect<B extends BatchMember>(
  included: readonly B[],
  culprits: readonly string[],
): DefectBlame<B> {
  const named = new Set(culprits)
  const blamed = included.filter(b => !b.carry && named.has(b.name))
  if (!blamed.length) return { kind: 'carry_only' }
  return { kind: 'blame', blamed, rest: included.filter(b => !named.has(b.name)) }
}
