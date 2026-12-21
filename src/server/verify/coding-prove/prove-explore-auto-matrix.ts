/**
 * Explore-round auto-matrix (`layer: verify`; selection + scheduling only, the untouched kernel judges).
 *
 * An explore round's physical-effect rows (`wire-replay-matrix.ts`: a planted owner readback or a foreign planted-seed
 * read (`canary_bytes`), or a non-destructive owner write on a host-planted DB row (`db_row_target`)) are listed on the
 * explore outcome; the run seam settles each through its ONE two-round proof path, never a second settlement:
 *
 * - host (`withExploreAutoMatrixRows`): `collectPhysicalEffectRows` lists the round's rows, deduplicated run-wide by
 *   owner tenant + `<METHOD> <origin><path template>` against the SETTLED rows; rows past the round's request allowance
 *   stay `deferred`;
 * - seam (`settleExploreAutoMatrix`, settlement source `explore_auto_matrix`): one host-authored proof per pending
 *   row: a `canary_bytes` row is the owner readback only (`tenancy_canary` read: the proof-round auto-matrix sweeps
 *   every other persona plus the anonymous control and adopts only a same-endpoint representative the kernel
 *   confirmed); a `db_row_target` row re-sends the owner's captured write once as its admitted prober (`tenancy_canary`
 *   write: the host's DB row-diff bracket adds the anonymous and third-tenant controls). Both rounds must confirm; a
 *   settled row is marked in the run's `ExploreReplayLedger` (never at listing), and its typed `leakCells` carry every
 *   cross-principal `2xx` the kernel did not confirm.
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
import { isRejectReasonCode } from '../../core/ports/reject-reason-codes.ts'
import { assertNever } from '../../run-status.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { RoundState } from './prove-round-state.ts'
import { collectPhysicalEffectRows, type ExploreReplayLedger } from './wire-replay-matrix.ts'

/** The oracle + mode a `canary_bytes` row settles under (the read matrix's own `tenancy_canary` read). */
const AUTO_MATRIX_PROOF = { oracle: 'tenancy_canary', mode: 'read' } as const
/** The oracle + mode a `db_row_target` row settles under (the DB row-diff bracket's tenancy write plane). */
const WRITE_REPLAY_PROOF = { oracle: 'tenancy_canary', mode: 'write' } as const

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

/** The host-authored proof of one row: the owner's planted readback, or the owner's captured write as its prober. */
function proofInputOf(row: ExploreAutoMatrixRow): ProofScriptInput {
  const replay = row.replay
  switch (replay.trigger) {
    case 'canary_bytes': {
      const read = `kovo.http(${JSON.stringify(row.owner)}, ${JSON.stringify(row.url)})`
      return {
        ...AUTO_MATRIX_PROOF,
        script: `kovo.bind({ victimSetup: await ${read} })`,
        hypothesis: `host auto-matrix: planted owner readback ${row.endpoint} read by another persona`,
      }
    }
    case 'db_row_target': {
      const init = {
        method: replay.method,
        url: row.url,
        ...(replay.contentType === null ? {} : { headers: { 'content-type': replay.contentType } }),
        ...(replay.body === null ? {} : { body: replay.body }),
      }
      // The owner's own read of the row anchors the round's quiesce window before the bracket's `s0` snapshot.
      const anchor = `await kovo.http(${JSON.stringify(row.owner)}, ${JSON.stringify(row.url)})`
      const probe = `kovo.http(${JSON.stringify(replay.prober)}, ${JSON.stringify(init)})`
      return {
        ...WRITE_REPLAY_PROOF,
        script: `${anchor}\nawait kovo.diff({ probe: () => ${probe} })`,
        hypothesis: `host auto-matrix: ${replay.prober} replays ${row.owner}'s planted-row write ${row.endpoint}`,
      }
    }
    default:
      return assertNever(replay, 'ExploreAutoMatrixReplay')
  }
}

const reasonOf = (code: string): AutoMatrixLeakCell['reasonCode'] =>
  isRejectReasonCode(code) ? code : 'unknown'

/**
 * The rejected row's unconfirmed cross-principal `2xx` cells: the read sweep's typed leak cells the kernel did not
 * confirm, or the write prober's own served replays (the proof's recorded timeline; never hint text).
 */
function leakCellsOf(
  row: ExploreAutoMatrixRow,
  outcome: ProofScriptOutcome,
  reasonCode: string,
): readonly AutoMatrixLeakCell[] {
  const replay = row.replay
  switch (replay.trigger) {
    case 'canary_bytes':
      return (outcome.autoMatrixSweep?.leakCells ?? []).filter(c => c.kernelToken !== 'confirmed')
    case 'db_row_target':
      return (outcome.timeline ?? [])
        .filter(x => x.persona === replay.prober && x.method.toUpperCase() === replay.method)
        .filter(x => x.status >= 200 && x.status < 300)
        .map(x => ({
          persona: x.persona,
          status: x.status,
          kernelToken: 'rejected' as const,
          reasonCode: reasonOf(reasonCode),
        }))
    default:
      return assertNever(replay, 'ExploreAutoMatrixReplay')
  }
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
    leakCells: leakCellsOf(row, outcome, reasonCode),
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
