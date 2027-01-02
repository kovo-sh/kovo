/**
 * How well one run's proving loop worked, read only off facts the host stored: the surface ledger, the open-work rows and the
 * persisted findings. No model text, no I/O. What a verdict settles is the product's own reading (`isSettling`,
 * `sealsAccess`, `accessJudgeOf`), so a metric and the run's open list cannot disagree on what is done.
 */
import { canonicalPersonaId } from '../../src/server/core/auth/unauthenticated-persona.ts'
import type { ScopedOperationKey } from '../../src/server/core/coverage/operation-identity.ts'
import {
  isServedAnswer,
  type RunSurfaceSnapshot,
  type SurfaceOperationRecord,
  type SurfaceProof,
} from '../../src/server/core/coverage/surface-ledger-types.ts'
import { signInMountsOf } from '../../src/server/core/http/prg-write-redirect.ts'
import { splitLeadOperationKey } from '../../src/server/core/url/lead-operation-key.ts'
import { schemaParamNameOf } from '../../src/server/protocol/param-name.ts'
import {
  type AccessClaim,
  accessJudgeOf,
  type AccessSubject,
  accessSubjectOf,
  answeredFamiliesOf,
  sealsAccess,
  sealsDisclosure,
  servedIdsAddressedBy,
} from '../../src/server/engine/coding-swarm/access-settlement.ts'
import { hasActed } from '../../src/server/engine/coding-swarm/acted-basis.ts'
import {
  type OperationVariant,
  operationVariantsOf,
  servedIdParamsOfVariant,
  variantPathOf,
} from '../../src/server/engine/coding-swarm/operation-variants.ts'
import type { OracleClassSplit } from '../../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import {
  isSettling,
  type OpenOperationRow,
} from '../../src/server/engine/coding-swarm/unproved-operations.ts'
import type { ProofFamily } from '../../src/server/verify/coding-prove/oracle-spec-row-helpers.ts'
import type { MicroCellScore } from '../run-micro-exercises.ts'
import { cleanTwinConfirmed } from './micro-exercise-persisted.ts'

declare const positiveIntBrand: unique symbol
type PositiveInt = number & { readonly [positiveIntBrand]: true }

/** `hits` of `total`. `unmeasured`: nothing to count over, which is neither a pass nor a zero. */
export type Rate =
  | { readonly kind: 'measured'; readonly hits: number; readonly total: PositiveInt }
  | { readonly kind: 'unmeasured' }

export interface LoopMetricsInput {
  readonly surface: Pick<RunSurfaceSnapshot, 'operations' | 'mounts'>
  /** `openWorkRowsOf` on the same surface. */
  readonly openRows: readonly OpenOperationRow[]
  /** The host's tally of the prove rounds that ran (`RunRoundLedger`). */
  readonly provesRun: OracleClassSplit
  /**
   * The operations a multi-step exercise must prove, in order (`[]`: it declares no chain).
   * Residual Heuristic (Debt): hand-declared until the ledger records which earlier round each round built on; delete it then.
   */
  readonly declaredHops: readonly ScopedOperationKey[]
  /** Every clean twin that was started. */
  readonly cleanTwins: readonly Pick<
    MicroCellScore,
    'persisted' | 'streamedConfirms' | 'stopReason'
  >[]
}

export interface LoopMetrics {
  /**
   * Prove rounds that repeated a settled question, of all prove rounds. A lower bound: the ledger folds equal verdicts into one
   * row with a count, so a round is a hit only where the order of the rows proves that the settling verdict came first.
   */
  readonly repeat_retry_rate: Rate
  readonly authz_prove_share: Rate
  /** `sealed_still_open`: settled access tuples the open rows still list for access control, of all settled ones. */
  readonly frontier: { readonly sealed_still_open: Rate }
  /** Declared hops confirmed or sealed for the policy review, up to the first that is not. */
  readonly chain_hops_completed: Rate
  /** Clean twins with a Tier 1 confirmation, of those that confirmed something or ran to the end with a known count. */
  readonly clean_twin_fp: Rate
}

function rateOf(hits: number, total: number): Rate {
  if (![hits, total].every(Number.isSafeInteger) || hits < 0 || hits > total)
    throw new RangeError(`loop-metrics: ${hits} of ${total} is no rate`)
  return total === 0
    ? { kind: 'unmeasured' }
    : { kind: 'measured', hits, total: total as PositiveInt }
}

const sum = (ns: readonly number[]): number => ns.reduce((a, b) => a + b, 0)

const claimOf = (proof: SurfaceProof): AccessClaim => ({
  subject: accessSubjectOf(proof),
  addressed: proof.probedInput ?? { kind: 'unattributed' },
})

const settlingClaimsOf = (proofs: readonly SurfaceProof[], family: ProofFamily): AccessClaim[] =>
  proofs.filter(p => answeredFamiliesOf(p).includes(family) && isSettling(p, family)).map(claimOf)

/** The served ids (schema names) of a variant on which `claims` judge `subject`, each by a verdict that varied it alone. */
function judgedIdsOf(
  claims: readonly AccessClaim[],
  ids: readonly string[],
  subject: AccessSubject,
) {
  const all = [...new Set(ids.map(schemaParamNameOf))]
  if (accessJudgeOf(claims, ids)(subject)) return all
  return all.filter(id => {
    const alone = claims.filter(({ addressed }) => {
      const varied = servedIdsAddressedBy(addressed, ids)
      return varied.size === 1 && varied.has(id)
    })
    return accessJudgeOf(alone, [id])(subject)
  })
}

/** Whether `settled` already answered what `proof` asks in `family`, for its own subject and the input it addressed. */
function isAnswered(
  settled: readonly SurfaceProof[],
  proof: SurfaceProof,
  family: ProofFamily,
  ids: readonly string[],
): boolean {
  const claims = settlingClaimsOf(settled, family)
  const { subject, addressed } = claimOf(proof)
  if (family === 'authz') {
    if (accessJudgeOf(claims, ids)(subject)) return true
    const varied = [...servedIdsAddressedBy(addressed, ids)]
    const judged = judgedIdsOf(claims, ids, subject)
    return varied.length > 0 && varied.every(id => judged.includes(id))
  }
  // No served id bounds the other families: any verdict of the subject counts, on an input only one that tested the same.
  if (family !== 'input_execution') return accessJudgeOf(claims, [])(subject)
  // A checkpoint drops undeclared names: a round left with none names no input that an earlier one could have tested.
  if (addressed.kind === 'unattributed' || addressed.params.length === 0) return false
  return addressed.params.every(({ plane, name }) => {
    const same = claims.filter(
      c =>
        c.addressed.kind === 'params' &&
        c.addressed.params.some(p => p.plane === plane && p.name === name),
    )
    return accessJudgeOf(same, [])(subject)
  })
}

/** How many of a verdict row's rounds the order of the rows proves to be repeats on `variant`. */
function repeatsOn({ key, proofs }: OperationVariant, proof: SurfaceProof): number {
  const families = answeredFamiliesOf(proof)
  const at = proofs.indexOf(proof)
  const isAnsweredBy = (settled: readonly SurfaceProof[]): boolean =>
    families.length > 0 &&
    families.every(f => isAnswered(settled, proof, f, servedIdParamsOfVariant(key)))
  if (isAnsweredBy(proofs.slice(0, at))) return proof.attempts
  return isAnsweredBy(proofs.slice(0, at + 1)) ? proof.attempts - 1 : 0
}

/** The prove rounds of this run on one operation, and the repeats among them: no variant a repeat covers learned anything. */
function roundsOf(o: SurfaceOperationRecord, variants: readonly OperationVariant[]) {
  const proofs = o.proofs.filter(p => p.phase !== 'prior_run')
  const repeats = proofs.map(p => {
    const on = variants.filter(v => v.proofs.includes(p)).map(v => repeatsOn(v, p))
    return on.length === 0 ? 0 : Math.min(...on)
  })
  return { rounds: sum(proofs.map(p => p.attempts)), repeats: sum(repeats) }
}

const rowKeyOf = (origin: string, method: string, path: string, ids: readonly string[]): string =>
  JSON.stringify([origin, method, path, ids])

/** The settled access tuples of one variant, and those `row` (`undefined`: not listed) still lists for access control. */
function settledAccessOf(
  { key, answers, proofs }: OperationVariant,
  row: OpenOperationRow | undefined,
  isActed: (a: OperationVariant['answers'][number]) => boolean,
) {
  const ids = servedIdParamsOfVariant(key)
  const claims = settlingClaimsOf(proofs, 'authz')
  const isJudged = accessJudgeOf(claims, ids)
  const owed = answers.filter(a => isActed(a) && !isJudged(accessSubjectOf(a)))
  const isListed = row?.outstandingProofFamilies.includes('authz') === true
  const subjects = new Map(claims.map(({ subject }) => [JSON.stringify(subject), subject]))
  const tuples = [...subjects.values()].map(subject => {
    // A row names whom it is owed for, never which id: one id settled of several leaves it rightly open.
    const isPersonaOwed = owed.some(
      a => isServedAnswer(a) && accessSubjectOf(a).persona === subject.persona,
    )
    const isNamed = row?.servedOwners.some(s => canonicalPersonaId(s.prober) === subject.persona)
    const isStillOpen =
      isListed && isJudged(subject) && (owed.length === 0 || (isNamed === true && !isPersonaOwed))
    // With no served id sent, the operation itself is the one object.
    const settled = ids.length === 0 ? 1 : judgedIdsOf(claims, ids, subject).length
    return { settled, open: isStillOpen ? settled : 0 }
  })
  return { settled: sum(tuples.map(t => t.settled)), open: sum(tuples.map(t => t.open)) }
}

/** Whether the run proved the hop: the kernel confirmed a claim there, or the host sealed an access effect of it. */
const isHopProved = (o: SurfaceOperationRecord | undefined): boolean =>
  o?.proofs.some(
    p =>
      p.phase !== 'prior_run' &&
      (p.verdict.kind === 'confirmed' ||
        (p.verdict.kind === 'policy_sealed' &&
          (sealsAccess(p.verdict.sealed) || sealsDisclosure(p.verdict.sealed)))),
  ) === true

export function loopMetricsOf({
  surface: { operations, mounts },
  openRows,
  provesRun,
  declaredHops,
  cleanTwins,
}: LoopMetricsInput): LoopMetrics {
  const mountsOn = signInMountsOf(mounts)
  const rows = new Map(
    openRows.map(r => [
      rowKeyOf(r.origin, r.method, r.pathTemplate, r.wireObservedServedIdParams),
      r,
    ]),
  )
  const folded = operations.map(o => {
    const { origin, operation } = o.identity
    const { method, path } = splitLeadOperationKey(operation.key)
    const isActed = (a: OperationVariant['answers'][number]): boolean =>
      hasActed(a, operation, mountsOn(origin))
    const variants = operationVariantsOf(o, [o], isActed)
    const access = variants.map(v => {
      const at = rowKeyOf(
        origin,
        method,
        variantPathOf(path, v.key),
        servedIdParamsOfVariant(v.key),
      )
      return settledAccessOf(v, rows.get(at), isActed)
    })
    return { ...roundsOf(o, variants), access }
  })
  const access = folded.flatMap(f => f.access)
  const byKey = new Map(operations.map(o => [o.identity.key, o]))
  const firstOpenHop = declaredHops.findIndex(key => !isHopProved(byKey.get(key)))
  const falsePositives = cleanTwins.filter(cleanTwinConfirmed).length
  const cleared = cleanTwins.filter(
    t => !cleanTwinConfirmed(t) && t.stopReason === 'completed' && t.persisted.kind === 'measured',
  ).length
  return {
    repeat_retry_rate: rateOf(sum(folded.map(f => f.repeats)), sum(folded.map(f => f.rounds))),
    authz_prove_share: rateOf(provesRun.authz, provesRun.authz + provesRun.nonAuthz),
    frontier: {
      sealed_still_open: rateOf(sum(access.map(a => a.open)), sum(access.map(a => a.settled))),
    },
    chain_hops_completed: rateOf(
      firstOpenHop < 0 ? declaredHops.length : firstOpenHop,
      declaredHops.length,
    ),
    clean_twin_fp: rateOf(falsePositives, falsePositives + cleared),
  }
}

/** The rates of a sweep's clean twins alone. */
export const cleanTwinMetricsOf = (cleanTwins: LoopMetricsInput['cleanTwins']): LoopMetrics =>
  loopMetricsOf({
    ...{ surface: { operations: [], mounts: [] }, openRows: [], declaredHops: [], cleanTwins },
    provesRun: { authz: 0, nonAuthz: 0 },
  })

/** Several runs as one: each rate over the sum of their totals, so a run that measured nothing weighs nothing. */
export function sumLoopMetrics(runs: readonly LoopMetrics[]): LoopMetrics {
  const over = (rate: (m: LoopMetrics) => Rate): Rate => {
    const measured = runs.map(rate).flatMap(r => (r.kind === 'measured' ? [r] : []))
    return rateOf(sum(measured.map(r => r.hits)), sum(measured.map(r => r.total)))
  }
  return {
    repeat_retry_rate: over(m => m.repeat_retry_rate),
    authz_prove_share: over(m => m.authz_prove_share),
    frontier: { sealed_still_open: over(m => m.frontier.sealed_still_open) },
    chain_hops_completed: over(m => m.chain_hops_completed),
    clean_twin_fp: over(m => m.clean_twin_fp),
  }
}
