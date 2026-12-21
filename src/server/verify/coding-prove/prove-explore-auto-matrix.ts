/**
 * Explore-round auto-matrix (`layer: verify`; selection + scheduling only, the untouched kernel judges).
 *
 * An explore round's physical-effect rows (`wire-replay-matrix.ts`: a planted owner readback or a foreign planted-seed
 * read, `canary_bytes`) are listed on the explore outcome; the run seam settles each through its ONE two-round proof
 * path, never a second settlement:
 *
 * - host (`withExploreAutoMatrixRows`): `collectPhysicalEffectRows` lists the round's rows, deduplicated run-wide by
 *   owner tenant + `<METHOD> <origin><path template>` against the SETTLED rows; rows past the round's request allowance
 *   stay `deferred`;
 * - seam (`settleExploreAutoMatrix`, settlement source `explore_auto_matrix`): one host-authored proof per pending
 *   row: a `canary_bytes` row is the owner readback only (`tenancy_canary` read: the proof-round auto-matrix sweeps
 *   every other persona plus the anonymous control and adopts only a same-endpoint representative the kernel
 *   confirmed). Both rounds must confirm; a settled row is marked in the run's `ExploreReplayLedger` (never at
 *   listing), and its typed `leakCells` carry every cross-principal `2xx` the kernel did not confirm.
 */
import type {
  AutoMatrixLeakCell,
  ExploreAutoMatrixAdmission,
  ExploreAutoMatrixRow,
} from '../../core/ports/explore-auto-matrix.ts'
import type {
  ExploreScriptOutcome,
  ProofScriptInput,
  ProofScriptOutcome,
} from '../../core/ports/kovo-scan-runtime.ts'
import { assertNever } from '../../run-status.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { RoundState } from './prove-round-state.ts'
import { collectPhysicalEffectRows, type ExploreReplayLedger } from './wire-replay-matrix.ts'

/** The oracle + mode a `canary_bytes` row settles under (the read matrix's own `tenancy_canary` read). */
const AUTO_MATRIX_PROOF = { oracle: 'tenancy_canary', mode: 'read' } as const

/** The `kovo-run` prove line that replays explore round `id` (its owner readback re-triggers the proof sweep). */
export const exploreAutoMatrixReplayOf = (id: string): string =>
  `kovo-run --prove ${AUTO_MATRIX_PROOF.oracle} --mode ${AUTO_MATRIX_PROOF.mode} --from ${id}`

/**
 * The explore outcome with its not-yet-settled physical-effect rows (`collectPhysicalEffectRows`): `pending` while the
 * round's allowance holds, else `deferred` (re-offered by a later explore round). `ledger`: the run's settled rows.
 */
export function withExploreAutoMatrixRows(
  core: ProveHostCore,
  state: RoundState | undefined,
  out: ExploreScriptOutcome,
  ledger: ExploreReplayLedger,
): ExploreScriptOutcome {
  if (state === undefined) return out
  const rows = collectPhysicalEffectRows(core, state, ledger.settledKeys)
  return rows.length === 0 ? out : { ...out, autoMatrix: rows }
}

/** The host-authored proof of one row: the owner's planted readback, stamped `explore_auto_matrix` (host provenance). */
function proofInputOf(row: ExploreAutoMatrixRow): ProofScriptInput {
  const read = `kovo.http(${JSON.stringify(row.owner)}, ${JSON.stringify(row.url)})`
  return {
    ...AUTO_MATRIX_PROOF,
    settlementSource: 'explore_auto_matrix',
    script: `kovo.bind({ victimSetup: await ${read} })`,
    hypothesis: `host auto-matrix: planted owner readback ${row.endpoint} read by another persona`,
  }
}

/**
 * The rejected row's unconfirmed cross-principal `2xx` cells: the read sweep's typed leak cells the kernel did not
 * confirm (never hint text).
 */
function leakCellsOf(outcome: ProofScriptOutcome): readonly AutoMatrixLeakCell[] {
  return (outcome.autoMatrixSweep?.leakCells ?? []).filter(c => c.kernelToken !== 'confirmed')
}

function verdictOf(
  row: ExploreAutoMatrixRow,
  outcome: ProofScriptOutcome,
): ExploreAutoMatrixRow['verdict'] {
  if (outcome.confirmed && outcome.receiptId !== undefined)
    return { kind: 'confirmed', oracle: outcome.oracle, receiptId: outcome.receiptId }
  // The proof outcome's typed sweep reading (never its hint text).
  const sweep = outcome.autoMatrixSweep
  const reasonCode = outcome.reasonCode ?? outcome.failedStage ?? 'not_confirmed'
  return {
    kind: 'rejected',
    oracle: outcome.oracle,
    reasonCode,
    witness:
      sweep === undefined
        ? { kind: 'sweep_absent' }
        : {
            kind: sweep.wire === 'wire_leak' ? 'wire_leak_unconfirmed' : 'no_wire_leak',
            note: sweep.summary,
          },
    leakCells: leakCellsOf(outcome),
  }
}

const admitterOf = (admission: ExploreAutoMatrixAdmission): (() => boolean) => {
  switch (admission.kind) {
    case 'gated':
      return admission.admit
    case 'ungated':
      return () => true
    default:
      return assertNever(admission, 'ExploreAutoMatrixAdmission')
  }
}

/**
 * Settle every pending row of an explore outcome through `prove` (the run seam's tracked two-round proof: kernel
 * verdict, FindingSink, verdict + coverage taps), one row at a time. A `gated` admission is consulted before each row:
 * a refused row stays `pending` (counted via `onUnadmitted`), never proved past the engine's stop gate. A settled row
 * is marked in `ledger` (the run-wide dedup: marked at settlement, never at listing).
 */
export async function settleExploreAutoMatrix(
  out: ExploreScriptOutcome,
  admission: ExploreAutoMatrixAdmission,
  prove: (input: ProofScriptInput) => Promise<ProofScriptOutcome>,
  onUnadmitted: () => void,
  ledger: ExploreReplayLedger,
): Promise<ExploreScriptOutcome> {
  if (out.autoMatrix === undefined) return out
  const admit = admitterOf(admission)
  const settled: ExploreAutoMatrixRow[] = []
  for (const row of out.autoMatrix) {
    switch (row.verdict.kind) {
      case 'pending':
        if (!admit()) {
          onUnadmitted()
          settled.push(row)
          break
        }
        settled.push({ ...row, verdict: verdictOf(row, await prove(proofInputOf(row))) })
        ledger.settle(row)
        break
      case 'deferred':
      case 'confirmed':
      case 'rejected':
        settled.push(row)
        break
      default:
        return assertNever(row.verdict, 'ExploreAutoMatrixVerdict')
    }
  }
  return { ...out, autoMatrix: settled }
}
