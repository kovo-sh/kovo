/**
 * Post-confirm escalation facts + `--parent-receipt` preflight (C82 W1-E / W1-F; Harness Law 3: raw host facts, never
 * a cage or a verdict). Wraps the seam `kernel` port exactly like `seam-confirmed-duplicates.ts`:
 *
 *   - every confirmed `prove` / `runProofScript` receipt id of THIS run is remembered (one entry per confirmed receipt,
 *     released by `dispose()` at bridge close);
 *   - a real (non `--dry-run`) proof naming a `--parent-receipt` id this run never confirmed is refused BEFORE any round
 *     (`invalid_parent_receipt`, zero requests, `kovo-run` exit 2). The run FindingSink re-resolves every id against
 *     its confirmed findings at persistence (the authority), so lineage never rests on this preflight alone, and it
 *     never feeds the confirmation kernel;
 *   - a confirmed proof that carried validated parents persisted its lineage with the receipt: `finding.chain_promoted`;
 *   - every confirmed proof carries ONE fixed-shape `escalation` block: the sink's calibration, counts of host-observed
 *     role denials on routes no confirmed obligation covers and of still-owed tier-0 frontier routes, the sibling
 *     receipt count, runway (spend / budget / elapsed / remaining), JSON-pointer PATHS (never values) of binding-token
 *     leaves in the confirming rounds' response bodies, and the run-shared confirmed-findings / receipt-capsule /
 *     scratch pointers.
 *
 * No byte cap of its own: the pointer walk reads each cited fact-log body (already bounded by the registered capture
 * budgets) once; a body that is not one unambiguous JSON document (truncated, HTML, repeated key) adds no pointer.
 */
import { confirmedHostSideReceiptIdsOf } from '../../core/ports/host-side-confirmations.ts'
import type {
  ExploreScriptOutcome,
  KernelExploreInput,
  ObligationOutcome,
  ObligationTier,
  ProofScriptInput,
  ProofScriptOutcome,
  RuntimeProveInput,
  RuntimeProveResult,
} from '../../core/ports/kovo-scan-runtime.ts'
import type {
  ProofConfirmEscalation,
  ProofConfirmRunway,
} from '../../core/ports/prove-confirm-escalation.ts'
import { posix } from 'node:path'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { bindingLeafPointersOf } from '../../verify/coding-prove/binding-leaf-pointers.ts'
import { WORKER_SCRATCH_MOUNT_TARGET } from '../../runtime/sandbox/worker-backend-mounts.ts'
import {
  CONFIRMED_FINDINGS_FILE,
  KOVO_SHARED_DIR,
  RECEIPT_CAPSULES_SUBDIR,
} from './shared-plane-readme.ts'

interface EscalationKernel {
  prove(input: RuntimeProveInput): Promise<RuntimeProveResult>
  runProofScript(input: ProofScriptInput): Promise<ProofScriptOutcome>
  runExploreScript(input: KernelExploreInput): Promise<ExploreScriptOutcome>
}

/** One coverage obligation as the escalation counts it (route, tier, outcome). */
interface EscalationObligation {
  readonly method: string
  readonly pathTemplate: string
  readonly tier: ObligationTier
  readonly outcome: ObligationOutcome
}

/** Live host reads the bridge binds (every one a read of run state the host already owns). */
interface ConfirmedEscalationDeps {
  readonly bump: (name: string) => void
  /** Host-observed role-denial pairs (method + query-stripped path). */
  readonly roleDenials: () => readonly { readonly method: string; readonly path: string }[]
  /** The run coverage ledger's obligations. */
  readonly obligations: () => readonly EscalationObligation[]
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

const routeKey = (method: string, path: string): string =>
  `${method.toUpperCase()} ${normalizePathTemplate(path)}`

/** Host exchange ids both confirming rounds cited (`receipt.round1` / `round2`), first-seen order. */
function citedExchangeIdsOf(outcome: ProofScriptOutcome): string[] {
  const rounds = [outcome.receipt?.['round1'], outcome.receipt?.['round2']]
  const ids = rounds.flatMap(r => {
    const cited = r && typeof r === 'object' ? (r as Record<string, unknown>)['exchangeIds'] : null
    return Array.isArray(cited) ? cited.filter((x): x is string => typeof x === 'string') : []
  })
  return [...new Set(ids)]
}

export function createConfirmedEscalation(deps: ConfirmedEscalationDeps): ConfirmedEscalation {
  // kovo-cap: physical: one entry per confirmed receipt of the run, cleared at bridge close.
  const confirmed = new Set<string>()
  const remember = (ok: boolean, receiptId: string | undefined): void => {
    if (ok && receiptId !== undefined && receiptId.length > 0) confirmed.add(receiptId)
  }
  // Host-side confirmations (explore auto-matrix + auto refused-then-done rows) are boarded receipts of this run too.
  const rememberHostSide = (out: Parameters<typeof confirmedHostSideReceiptIdsOf>[0]): void => {
    for (const id of confirmedHostSideReceiptIdsOf(out)) remember(true, id)
  }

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

  const escalationOf = (outcome: ProofScriptOutcome, receiptId: string): ProofConfirmEscalation => {
    const covered = new Set(
      deps
        .obligations()
        .filter(o => o.outcome === 'confirmed')
        .map(o => routeKey(o.method, o.pathTemplate)),
    )
    const frontier = new Set(
      deps
        .obligations()
        .filter(o => o.tier === 0 && (o.outcome === 'open' || o.outcome === 'transient_error'))
        .map(o => routeKey(o.method, o.pathTemplate)),
    )
    const denials = deps.roleDenials().filter(d => !covered.has(routeKey(d.method, d.path)))
    const bindingLeafPaths = citedExchangeIdsOf(outcome).flatMap(id =>
      bindingLeafPointersOf(deps.responseBodyOf(id)).map(p => `${id}#${p}`),
    )
    return {
      calibration: outcome.calibration ?? null,
      unconfirmedRoleDenials: denials.length,
      tier0FrontierRoutes: frontier.size,
      siblingReceipts: [...confirmed].filter(id => id !== receiptId).length,
      runway: deps.runway(),
      bindingLeafPaths,
      confirmedFindings: `${KOVO_SHARED_DIR}/${CONFIRMED_FINDINGS_FILE}`,
      receiptsDir: SHARED_RECEIPTS_DIR,
      scratch: WORKER_SCRATCH_MOUNT_TARGET,
    }
  }

  const settle = (input: ProofScriptInput, outcome: ProofScriptOutcome): ProofScriptOutcome => {
    rememberHostSide(outcome)
    const receiptId = outcome.receiptId
    if (!outcome.confirmed || receiptId === undefined || receiptId.length === 0) return outcome
    remember(true, receiptId)
    if ((input.parentReceiptIds ?? []).length > 0) deps.bump('finding.chain_promoted')
    deps.bump('coding_prove.confirm_escalation_attached')
    return { ...outcome, escalation: escalationOf(outcome, receiptId) }
  }

  return {
    observeKernel(kernel) {
      return {
        ...kernel,
        async prove(input: RuntimeProveInput): Promise<RuntimeProveResult> {
          const result = await kernel.prove(input)
          remember(result.confirmed, result.receiptId)
          return result
        },
        async runProofScript(input: ProofScriptInput): Promise<ProofScriptOutcome> {
          const refused = refuseParents(input)
          if (refused !== null) return refused
          return settle(input, await kernel.runProofScript(input))
        },
        async runExploreScript(input: KernelExploreInput): Promise<ExploreScriptOutcome> {
          const out = await kernel.runExploreScript(input)
          rememberHostSide(out)
          return out
        },
      }
    },
    dispose() {
      confirmed.clear()
    },
  }
}
