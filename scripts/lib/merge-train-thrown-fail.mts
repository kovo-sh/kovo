/**
 * A resolution step of the merge train's generated-JSON conflict resolver (merge-train-manifest-conflict.mts,
 * merge-train-plans-append.mts) that THROWS. Only a throw that is itself the conflict verdict (a merge stage absent
 * on an add/add or delete conflict, a side that is not a parseable registry file) is a `violation`; it is thrown as
 * `MergeContentConflict`. Every other throw (mkdtemp ENOSPC / EACCES, a failed `git diff` / `git show`, a write that
 * failed) named no verdict on the branch: it is an `infra_fault` (merge-infra-verdict.mts, CLI exit INFRA_FAULT_EXIT),
 * retried, never settled as the branch's conflict.
 */
import { type FaultOutcome, faultOutcome, type InfraFault } from './merge-infra-verdict.mts'

/** A throw that IS the conflict verdict on the branch's content (never an environment fault). */
export class MergeContentConflict extends Error {}

/** A throw from a git run that named no verdict (merge-infra-git.mts): settles as an infra fault of kind `fault`. */
export class MergeInfraFault extends Error {
  readonly fault: InfraFault
  constructor(fault: InfraFault, detail: string) {
    super(detail)
    this.fault = fault
  }
}

/** A caught resolution-step throw -> its typed outcome (first line of its message as the reason). */
export function thrownMergeFail(err: unknown): FaultOutcome {
  const text = String((err as Error)?.message ?? err).split('\n')[0]!
  if (err instanceof MergeContentConflict) return { kind: 'violation', note: text }
  return faultOutcome(err instanceof MergeInfraFault ? err.fault : 'crash', text)
}
