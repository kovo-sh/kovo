/**
 * Post-confirm escalation facts + `--parent-receipt` preflight (C82 W1-E / W1-F; Harness Law 3: raw host facts, never
 * a cage or a verdict). Wraps the seam `kernel` port exactly like `seam-confirmed-duplicates.ts`:
 *
 *   - every confirmed `runProofScript` receipt id of THIS run is remembered (one entry per confirmed receipt,
 *     released by `dispose()` at bridge close);
 *   - a real (non `--dry-run`) proof naming a `--parent-receipt` id this run never confirmed is refused BEFORE any round
 *     (`invalid_parent_receipt`, zero requests, `kovo-run` exit 2). The run FindingSink re-resolves every id against
 *     its confirmed findings at persistence (the authority), so lineage never rests on this preflight alone, and it
 *     never feeds the confirmation kernel;
 *   - a confirmed proof that carried validated parents persisted its lineage with the receipt: `finding.chain_promoted`;
 *   - every confirmed proof carries ONE fixed-shape `escalation` block: the sink's calibration, counts of host-observed
 *     role denials on routes no confirmed proof covers and of named operations no request reached, the sibling
 *     receipt count, runway (spend / budget / elapsed / remaining), JSON-pointer PATHS (never values) of binding-token
 *     leaves in the confirming rounds' response bodies, and the run-shared confirmed-findings / receipt-capsule /
 *     scratch pointers;
 *   - a proof whose live effect the host sealed for the policy review (`effect_policy_open`) carries its own block
 *     (`sealedEscalation`), keyed on its board round id. Those ids are kept apart from the confirmed receipts: a later
 *     block lists them as `footholdRoundIds`, and one named as a `--parent-receipt` is refused like any unconfirmed id.
 *
 * No byte cap of its own: the pointer walk reads each cited fact-log body (already bounded by the registered capture
 * budgets) once; a body that is not one unambiguous JSON document (truncated, HTML, repeated key) adds no pointer.
 */
import type { SurfaceOperationRecord } from '../../core/coverage/surface-ledger-types.ts'
import type { ProofScriptInput, ProofScriptOutcome } from '../../core/ports/kovo-scan-runtime.ts'
import type {
  PolicySealedEscalation,
  ProofConfirmEscalation,
  ProofConfirmRunway,
} from '../../core/ports/prove-confirm-escalation.ts'
import { posix } from 'node:path'
import { OperationTemplateIndex } from '../../core/coverage/operation-identity.ts'
import { proofSettlementStateOf } from '../../core/coverage/prove-outcome-classifier.ts'
import { surfaceOperationOf } from '../../core/url/lead-operation-key.ts'
import { bindingLeafPointersOf } from '../../verify/coding-prove/binding-leaf-pointers.ts'
import { WORKER_SCRATCH_MOUNT_TARGET } from '../../runtime/sandbox/worker-backend-mounts.ts'
import { declaredNamesReader } from './param-frontier.ts'
import { attestedOperationOf } from './prove-rejection-disposition.ts'
import {
  CONFIRMED_FINDINGS_FILE,
  KOVO_SHARED_DIR,
  RECEIPT_CAPSULES_SUBDIR,
} from './shared-plane-readme.ts'

interface EscalationKernel {
  runProofScript(input: ProofScriptInput): Promise<ProofScriptOutcome>
}

/** Live host reads the bridge binds (every one a read of run state the host already owns). */
interface ConfirmedEscalationDeps {
  readonly bump: (name: string) => void
  /** Host-observed role-denial pairs (method + query-stripped path). */
  readonly roleDenials: () => readonly { readonly method: string; readonly path: string }[]
  /** The run surface ledger's operations. */
  readonly operations: () => readonly SurfaceOperationRecord[]
  readonly runway: () => ProofConfirmRunway
  /** The fact log's recorded response body of a cited exchange (`null`: none / not recorded). */
  readonly responseBodyOf: (exchangeId: string) => string | null
}

interface ConfirmedEscalation {
  /** Wrap the kernel port: parent preflight, confirmed-receipt memory, `escalation` on every confirmed proof. */
  observeKernel<K extends EscalationKernel>(kernel: K): K
  dispose(): void
}

const INVALID_PARENT_RECEIPT = 'invalid_parent_receipt'
/** `planePath(plane, RECEIPT_CAPSULES_SUBDIR)` of the seam plane (`seam-workspace.ts` mounts it at `KOVO_SHARED_DIR`). */
const SHARED_RECEIPTS_DIR = posix.join(KOVO_SHARED_DIR, RECEIPT_CAPSULES_SUBDIR)

/** `METHOD /template` of one denied request, as the surface ledger spells its operations (`null`: it names none). */
function routeKeyReader(
  operations: readonly SurfaceOperationRecord[],
): (method: string, path: string) => string | null {
  const templates = new OperationTemplateIndex()
  for (const { identity } of operations) {
    // A denial carries no dispatch query or protocol op, so it is read against the bare templates.
    const { method, template } = identity.operation
    const bare = surfaceOperationOf(method, template, 'template')
    if (bare !== null) templates.add(bare)
  }
  return (method, path) => {
    const operation = templates.resolve(method, path)
    return operation === null ? null : `${operation.method} ${operation.template}`
  }
}

/** Host exchange ids both confirming rounds cited (`receipt.round1` / `round2`), first-seen order. */
function citedExchangeIdsOf(outcome: ProofScriptOutcome): string[] {
  const rounds = [outcome.receipt?.['round1'], outcome.receipt?.['round2']]
  const ids = rounds.flatMap(r => {
    const cited = r && typeof r === 'object' ? (r as Record<string, unknown>)['exchangeIds'] : null
    return Array.isArray(cited) ? cited.filter((x): x is string => typeof x === 'string') : []
  })
  return [...new Set(ids)]
}

/** The declared parameters the latest sealed proof on `outcome`'s operation tested, as the surface ledger recorded them. */
function sealedMutationOf(
  operations: readonly SurfaceOperationRecord[],
  outcome: ProofScriptOutcome,
): string | null {
  const key = attestedOperationOf(outcome)
  const operation = operations.find(
    ({ identity: { operation: o, origin } }) => o.key === key && origin === outcome.probeOrigin,
  )
  if (operation === undefined) return null
  const proof = declaredNamesReader(operations)(operation).proofs.findLast(
    p => p.verdict.kind === 'policy_sealed',
  )
  if (proof?.probedInput?.kind !== 'params') return null
  return proof.probedInput.params.map(p => p.name).join(',') || null
}

export function createConfirmedEscalation(deps: ConfirmedEscalationDeps): ConfirmedEscalation {
  // kovo-cap: physical: one entry per confirmed receipt of the run, cleared at bridge close.
  const confirmed = new Set<string>()
  // kovo-cap: physical: one entry per sealed proof of the run, cleared at bridge close. Never joined with `confirmed`.
  const footholds = new Set<string>()
  const refuseParents = (input: ProofScriptInput): ProofScriptOutcome | null => {
    const parents = input.parentReceiptIds ?? []
    if (input.dryRun === true || parents.length === 0) return null
    const unknown = parents.filter(id => !confirmed.has(id))
    if (unknown.length === 0) return null
    deps.bump('kernel.invalid_parent_receipt')
    return {
      confirmed: false,
      oracle: input.oracle,
      round: 1,
      failedStage: 'parent_receipt',
      reasonCode: INVALID_PARENT_RECEIPT,
      preflightRefused: true,
      hint:
        `--parent-receipt: ${unknown.length} id(s) name no confirmed receipt of this run (no round ran). ` +
        `Cite a receiptId from ${KOVO_SHARED_DIR}/${CONFIRMED_FINDINGS_FILE}.`,
    }
  }

  const leafPathsOf = (exchangeIds: readonly string[]): string[] =>
    exchangeIds.flatMap(id =>
      bindingLeafPointersOf(deps.responseBodyOf(id)).map(p => `${id}#${p}`),
    )

  /** A sealed proof's outcome with its facts; any other unconfirmed one as it came. */
  const withSealedFacts = (
    { roundId }: ProofScriptInput,
    outcome: ProofScriptOutcome,
  ): ProofScriptOutcome => {
    if (roundId === undefined || proofSettlementStateOf(outcome).kind !== 'policy_sealed')
      return outcome
    const exchangeIds = new Set((outcome.timeline ?? []).map(x => x.exchangeId))
    const sealedEscalation: PolicySealedEscalation = {
      kind: 'policy_sealed',
      roundId,
      footholdRoundIds: [...footholds].filter(id => id !== roundId),
      mutation: sealedMutationOf(deps.operations(), outcome),
      bindingLeafPaths: leafPathsOf([...exchangeIds]),
      scratch: WORKER_SCRATCH_MOUNT_TARGET,
    }
    footholds.add(roundId)
    deps.bump('coding_prove.policy_sealed_escalation_attached')
    return { ...outcome, sealedEscalation }
  }

  const escalationOf = (outcome: ProofScriptOutcome, receiptId: string): ProofConfirmEscalation => {
    const operations = deps.operations()
    const covered = new Set(
      operations
        .filter(o => o.proofs.some(p => p.verdict.kind === 'confirmed'))
        .map(({ identity: { operation } }) => `${operation.method} ${operation.template}`),
    )
    const unsent = operations.filter(o => o.answers.length === 0 && o.proofs.length === 0)
    const routeKey = routeKeyReader(operations)
    const denials = deps.roleDenials().filter(d => {
      const route = routeKey(d.method, d.path)
      return route === null || !covered.has(route)
    })
    return {
      calibration: outcome.calibration ?? null,
      unconfirmedRoleDenials: denials.length,
      unsentOperations: unsent.length,
      siblingReceipts: [...confirmed].filter(id => id !== receiptId).length,
      footholdRoundIds: [...footholds],
      runway: deps.runway(),
      bindingLeafPaths: leafPathsOf(citedExchangeIdsOf(outcome)),
      confirmedFindings: `${KOVO_SHARED_DIR}/${CONFIRMED_FINDINGS_FILE}`,
      receiptsDir: SHARED_RECEIPTS_DIR,
      scratch: WORKER_SCRATCH_MOUNT_TARGET,
    }
  }

  const settle = (input: ProofScriptInput, outcome: ProofScriptOutcome): ProofScriptOutcome => {
    const receiptId = outcome.receiptId
    if (!outcome.confirmed) return withSealedFacts(input, outcome)
    if (receiptId === undefined || receiptId.length === 0) return outcome
    confirmed.add(receiptId)
    for (const c of outcome.additionalConfirmations ?? [])
      if (c.receiptId !== undefined) confirmed.add(c.receiptId)
    if ((input.parentReceiptIds ?? []).length > 0) deps.bump('finding.chain_promoted')
    deps.bump('coding_prove.confirm_escalation_attached')
    return { ...outcome, escalation: escalationOf(outcome, receiptId) }
  }

  return {
    observeKernel(kernel) {
      return {
        ...kernel,
        async runProofScript(input: ProofScriptInput): Promise<ProofScriptOutcome> {
          const refused = refuseParents(input)
          if (refused !== null) return refused
          return settle(input, await kernel.runProofScript(input))
        },
      }
    },
    dispose() {
      confirmed.clear()
      footholds.clear()
    },
  }
}
