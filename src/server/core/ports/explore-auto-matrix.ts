import type { RejectReasonCode } from './reject-reason-codes.ts'

/**
 * The host code of a read round the auto-matrix swept completely with no wire leak (`settleWithAutoMatrix`): nothing
 * reached the kernel, a clean pre-kernel sweep, never a refutation or a missing-owner-anchor glue failure. It lives on
 * the port so the verify settlement, the explore seam and the engine read one literal (no verify -> explore edge).
 */
export const AUTO_MATRIX_NO_WIRE_LEAK = 'auto_matrix_no_wire_leak'

/** What armed an auto-matrix cell: planted canary bytes in a readback, or a host DB row target (DJ-DBDIFF). */
export type AutoMatrixTriggerKind = 'canary_bytes' | 'db_row_target'

/** One persona's cell of an auto-matrix row: its wire status and the kernel's token on it (Stream S2 reader). */
export interface AutoMatrixLeakCell {
  readonly persona: string
  readonly status: number
  readonly kernelToken: 'confirmed' | 'rejected' | 'unsettled'
  readonly reasonCode: RejectReasonCode | 'unknown'
}

/** A cross-principal replay the wire served yet the kernel did not confirm (Stream S2 route-ledger reader). */
export interface UnconfirmedCrossPrincipalFact {
  readonly method: string
  readonly route: string
  readonly caller: string
  readonly replayPersona: string
  readonly status: number
  readonly kernelRejectReason: RejectReasonCode | 'unknown'
  readonly trigger: AutoMatrixTriggerKind
}

/**
 * One admitted planted owner `GET` readback of an explore round, run-deduplicated by `endpoint`. The host emits it
 * `pending` (or `deferred`: past the round's sweep allowance, re-offered by a later explore read); the run seam settles
 * a pending row through its ONE two-round proof path (tenancy read + the host's planted-row auto-matrix + FindingSink).
 */
export interface ExploreAutoMatrixRow {
  readonly owner: string
  /** Exact owner readback URL: the host-authored proof's request line (never rendered to the model). */
  readonly url: string
  /** `GET <origin><normalized path template>`: the run-wide sweep deduplication key and the rendered route. */
  readonly endpoint: string
  readonly verdict:
    | { readonly kind: 'pending' }
    | { readonly kind: 'deferred'; readonly reason: 'allowance_exhausted' }
    | { readonly kind: 'confirmed'; readonly oracle: string; readonly receiptId: string }
    | {
        readonly kind: 'rejected'
        readonly oracle: string
        readonly reasonCode: string
        readonly witness: ExploreAutoMatrixWitness
      }
}

/**
 * The proof sweep's grouped `auto_matrix` note (cells by root cause + each group's kernel verdict): a sweep cell leaked
 * on the wire (`leaked` / `leaked_same_tenant_peer`) yet the kernel did not confirm, no cell leaked, or the proof
 * recorded no sweep at all.
 */
export type ExploreAutoMatrixWitness =
  | { readonly kind: 'wire_leak_unconfirmed'; readonly note: string }
  | { readonly kind: 'no_wire_leak'; readonly note: string }
  | { readonly kind: 'sweep_absent' }

/**
 * Whether the run seam may start the two-round proof of an explore round's pending auto-matrix rows. `gated`: the
 * engine's run stop gate (deadline + USD budget + abort) is consulted before EACH row; a refused row stays `pending`
 * (unswept, replayable). `ungated`: a direct test / harness caller with no engine stop gate.
 */
export type ExploreAutoMatrixAdmission =
  | { readonly kind: 'gated'; readonly admit: () => boolean }
  | { readonly kind: 'ungated'; readonly reason: 'no_engine_stop_gate' }

/** A settled auto-matrix verdict: exactly one two-round proof the run seam ran for the row. */
export type ExploreAutoMatrixSettled = Extract<
  ExploreAutoMatrixRow['verdict'],
  { readonly kind: 'confirmed' | 'rejected' }
>

/** One auto-matrix row the run seam proved this round, with its kernel verdict. */
export interface ExploreAutoMatrixProof {
  readonly endpoint: string
  readonly owner: string
  /** The row's route template without its origin (`/a/{id}`), as the activity tally keys proved paths. */
  readonly pathTemplate: string
  readonly verdict: ExploreAutoMatrixSettled
}

const pathTemplateOf = (endpoint: string): string => {
  const at = endpoint.indexOf(' ')
  const route = at < 0 ? endpoint : endpoint.slice(at + 1)
  if (route.startsWith('/')) return route
  const slash = route.indexOf('/', route.indexOf('//') + 2)
  return slash < 0 ? '/' : route.slice(slash)
}

/**
 * The two-round proofs the run seam settled for an explore outcome's auto-matrix (every `confirmed` / `rejected` row:
 * the host emits only `pending` / `deferred`, so a settled verdict is exactly one proof the seam ran). Every observer
 * of prove attempts and every confirmation board reads them here, never a second derivation.
 */
export function exploreAutoMatrixProofsOf(out: {
  readonly autoMatrix?: readonly ExploreAutoMatrixRow[]
}): ExploreAutoMatrixProof[] {
  const proofs: ExploreAutoMatrixProof[] = []
  for (const { endpoint, owner, verdict } of out.autoMatrix ?? []) {
    if (verdict.kind !== 'confirmed' && verdict.kind !== 'rejected') continue
    proofs.push({ endpoint, owner, pathTemplate: pathTemplateOf(endpoint), verdict })
  }
  return proofs
}
