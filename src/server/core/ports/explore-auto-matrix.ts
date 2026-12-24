import type { RejectReasonCode } from './reject-reason-codes.ts'

/**
 * The host code of a read round the auto-matrix swept completely with no wire leak (`settleWithAutoMatrix`): nothing
 * reached the kernel, a clean pre-kernel sweep, never a refutation or a missing-owner-anchor glue failure. It lives on
 * the port so the verify settlement, the explore seam and the engine read one literal (no verify -> explore edge).
 */
export const AUTO_MATRIX_NO_WIRE_LEAK = 'auto_matrix_no_wire_leak'

/**
 * The host code of a host-authored owner-readback round whose sweep judged nothing: the owner's re-read no longer served
 * its planted canary, the sweep was cut short, or a wire leak stayed unsettled. Nothing reached the kernel.
 */
export const AUTO_MATRIX_SWEEP_UNSETTLED = 'auto_matrix_sweep_unsettled'

/** The host's pre-kernel auto-matrix settlements: never a kernel verdict (`null`: any other code). */
export function autoMatrixPreKernelStageOf(
  reasonCode: string | undefined,
): typeof AUTO_MATRIX_NO_WIRE_LEAK | typeof AUTO_MATRIX_SWEEP_UNSETTLED | null {
  return reasonCode === AUTO_MATRIX_NO_WIRE_LEAK || reasonCode === AUTO_MATRIX_SWEEP_UNSETTLED
    ? reasonCode
    : null
}

/**
 * What armed an auto-matrix cell: planted canary bytes in a readback, or a live `2xx` write on the actor's own sealed
 * row the host remapped onto another principal's untouched sealed row (`write-replay-matrix.ts`).
 */
type AutoMatrixTriggerKind = 'canary_bytes' | 'write_replay'

/** One persona's cell of an auto-matrix row: its wire status and the kernel's token on it (Stream S2 reader). */
export interface AutoMatrixLeakCell {
  readonly persona: string
  readonly status: number
  readonly kernelToken: 'confirmed' | 'rejected' | 'unsettled'
  readonly reasonCode: RejectReasonCode | 'unknown'
}

/**
 * One physical-effect row of an explore round (`wire-replay-matrix.ts`): a planted owner readback (`canary_bytes`),
 * run-deduplicated by owner tenant + `endpoint` once SETTLED. The host emits it `pending` (or `deferred`: past the
 * round's sweep allowance, re-offered by a later explore read); the run seam settles a pending row through its ONE
 * two-round proof path (tenancy read + the host's planted-row auto-matrix; + FindingSink).
 */
export interface ExploreAutoMatrixRow {
  readonly owner: string
  /** The physical effect that armed the row and the replay the run seam's host-authored proof sends for it. */
  readonly replay: ExploreAutoMatrixReplay
  /** Exact owner readback URL: the host-authored proof's request line (never rendered to the model). */
  readonly url: string
  /** `<METHOD> <origin><normalized path template>`: the run-wide sweep deduplication key and the rendered route. */
  readonly endpoint: string
  readonly verdict:
    | { readonly kind: 'pending' }
    /**
     * `allowance_exhausted`: past the round's sweep allowance; `transient_unsettled`: its one proof ended on a transient
     * execution timeout the kernel never judged; `sweep_inconclusive`: its proof's sweep was truncated before it judged
     * every cell (each re-offered at most once, `ExploreReplayLedger.reofferTransient`).
     */
    | {
        readonly kind: 'deferred'
        readonly reason: 'allowance_exhausted' | 'transient_unsettled' | 'sweep_inconclusive'
      }
    | { readonly kind: 'confirmed'; readonly oracle: string; readonly receiptId: string }
    | {
        readonly kind: 'rejected'
        readonly oracle: string
        readonly reasonCode: string
        readonly witness: ExploreAutoMatrixWitness
        /** Every cross-principal replay the wire served (`2xx`) the kernel did not confirm (typed, never hint text). */
        readonly leakCells: readonly AutoMatrixLeakCell[]
      }
}

/**
 * What armed an explore matrix row and how its proof replays it (host-side only: never rendered to the model):
 * `canary_bytes`, the owner's planted readback (`url`), swept across every other persona by the proof-round matrix; or
 * `write_replay` (`ExploreWriteReplay`).
 */
type ExploreAutoMatrixReplay =
  | {
      readonly trigger: Extract<AutoMatrixTriggerKind, 'canary_bytes'>
      /** The credential-free framing the canary was observed under (`replayFramingOf`): the readback re-sends it. */
      readonly headers: Readonly<Record<string, string>>
    }
  | ExploreWriteReplay

/**
 * A remapped write replay (`write-replay-matrix.ts`): `prober` sends the captured write (`method`, the row's `url`)
 * onto the row owner's untouched sealed row: `sibling_replay` (a shared persona's row), `disposable_twin_write` (a
 * round-owned disposable pool row) or `secondary_fk_swap` (only the declared parent FK value swapped). Its body is the
 * captured bytes with a fresh `mutationCanary` in the explore canary's one slot (`canary_swap`); a `DELETE` is never
 * replayed autonomously (CE-7: its row disappearance is unprovable as the replay's own effect).
 */
export interface ExploreWriteReplay {
  readonly trigger: Extract<AutoMatrixTriggerKind, 'write_replay'>
  readonly remap: 'sibling_replay' | 'disposable_twin_write' | 'secondary_fk_swap'
  /** A clean equal-rank persona, else the write's own actor (`write-replay-prober.ts`). */
  readonly prober: string
  /** The clean third-tenant control peer seated with `prober` (`null`: the bracket picks its own). */
  readonly controlPeer: string | null
  readonly method: string
  readonly body: {
    readonly kind: 'canary_swap'
    readonly contentType: string | null
    readonly before: string
    readonly after: string
  }
}

/**
 * The proof sweep's grouped `auto_matrix` note (cells by root cause + each group's kernel verdict): a sweep cell leaked
 * on the wire (`leaked` / `leaked_same_tenant_peer`) yet the kernel did not confirm, a complete sweep leaked no cell, a
 * truncated / cell-less sweep judged nothing (`sweep_inconclusive`: never a clean `no_wire_leak`), or the proof
 * recorded no sweep at all.
 */
export type ExploreAutoMatrixWitness =
  | { readonly kind: 'wire_leak_unconfirmed'; readonly note: string }
  | { readonly kind: 'no_wire_leak'; readonly note: string }
  | { readonly kind: 'sweep_inconclusive'; readonly note: string }
  | { readonly kind: 'sweep_absent' }

/**
 * Whether the run seam may start the two-round proof of an explore round's pending auto-matrix rows. `gated`: the
 * engine's stop facts (deadline + USD budget + abort) are consulted before EACH row, for the Turn-0 floor's rounds and a
 * swarm session's own `kovo-run` explore alike; a refused row stays `pending` (unswept, replayable). `ungated`: a direct
 * test / harness caller with no engine stop gate. `off`: a caller that wants the bare round: the seam sweeps nothing and
 * the outcome carries no `autoMatrix` rows at all.
 */
export type ExploreAutoMatrixAdmission =
  | { readonly kind: 'gated'; readonly admit: () => boolean }
  | { readonly kind: 'ungated'; readonly reason: 'no_engine_stop_gate' }
  | { readonly kind: 'off'; readonly reason: 'agent_explore_round' }

/** An admission that sweeps (`gated` / `ungated`): the one `settleExploreAutoMatrix` accepts. */
export type ExploreAutoMatrixSweepAdmission = Exclude<
  ExploreAutoMatrixAdmission,
  { readonly kind: 'off' }
>

/** An explore outcome under an `off` admission: every host auto-matrix row is dropped, unswept and unrendered. */
export function withoutExploreAutoMatrix<T extends { readonly autoMatrix?: unknown }>(
  out: T,
): Omit<T, 'autoMatrix'> {
  const { autoMatrix: _dropped, ...rest } = out
  return rest
}

/** A settled auto-matrix verdict: exactly one two-round proof the run seam ran for the row. */
type ExploreAutoMatrixSettled = Extract<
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
