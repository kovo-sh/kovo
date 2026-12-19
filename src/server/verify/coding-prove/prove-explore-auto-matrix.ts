/**
 * Explore-round auto-matrix (`layer: verify`; selection + scheduling only, the untouched kernel judges).
 *
 * A plain explore read (a `kovo-run` round or the deterministic floor's Turn-0 bootstrap read) whose owner `GET`
 * readback carries that owner's planted grant-seed marker is the exact row the proof-round sweep
 * (`prove-auto-matrix.ts`) admits. The host lists those rows on the explore outcome; the run seam settles each through
 * its ONE two-round proof path, never a second settlement:
 *
 * - host (`withExploreAutoMatrixRows`): the sweep's own row admission (`explorePlantedRowsOf`: one or more owner
 *   markers in the response, none echoed in the request, `GET` only, rows an explicit `kovo.matrix` call reached are
 *   left to its `[matrix-hit]` cells), deduplicated run-wide by `GET <origin><path template>`; rows past the round's
 *   request allowance (`AUTO_MATRIX_ROUND_MAX_REQUESTS`, the sweep's worst-case row estimate) stay `deferred` and unswept;
 * - seam (`settleExploreAutoMatrix`): one host-authored `tenancy_canary` read proof per pending row (the owner readback
 *   only). Each round's own settlement rejects (no probe), the proof-round auto-matrix sweeps every other persona plus
 *   the anonymous control and adopts only a same-endpoint representative the untouched kernel confirmed; both rounds
 *   must confirm, and a confirmed proof is persisted by the seam's FindingSink like any model proof.
 */
import type {
  ExploreAutoMatrixAdmission,
  ExploreAutoMatrixRow,
} from '../../core/ports/explore-auto-matrix.ts'
import type {
  ExploreScriptOutcome,
  ProofScriptInput,
  ProofScriptOutcome,
} from '../../core/ports/kovo-scan-runtime.ts'
import { AUTO_MATRIX_ROUND_MAX_REQUESTS } from '../../run-safety-budgets.ts'
import { assertNever } from '../../run-status.ts'
import { explorePlantedRowsOf } from './prove-auto-matrix.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { RoundState } from './prove-round-state.ts'

/** The oracle + mode every explore auto-matrix row settles under (the read matrix's own `tenancy_canary` read). */
const AUTO_MATRIX_PROOF = { oracle: 'tenancy_canary', mode: 'read' } as const

/**
 * The host code of a read round the auto-matrix swept completely with no wire leak (`settleWithAutoMatrix`): nothing
 * reached the kernel, a clean pre-kernel sweep, never a refutation or a missing-victim-anchor glue failure.
 */
export const AUTO_MATRIX_NO_WIRE_LEAK = 'auto_matrix_no_wire_leak'

/** The `kovo-run` prove line that replays explore round `id` (its owner readback re-triggers the proof sweep). */
export const exploreAutoMatrixReplayOf = (id: string): string =>
  `kovo-run --prove ${AUTO_MATRIX_PROOF.oracle} --mode ${AUTO_MATRIX_PROOF.mode} --from ${id}`

/**
 * The explore outcome with its not-yet-swept planted rows: `pending` while the round's allowance holds (marked swept in
 * the run ledger `swept`), else `deferred` (left unswept: a later explore read of the route re-offers it).
 */
export function withExploreAutoMatrixRows(
  core: ProveHostCore,
  state: RoundState | undefined,
  out: ExploreScriptOutcome,
  swept: Set<string>,
): ExploreScriptOutcome {
  if (state === undefined) return out
  const rows: ExploreAutoMatrixRow[] = []
  let spent = 0
  for (const row of explorePlantedRowsOf(core, state, swept)) {
    const { owner, url, endpoint } = row
    // Worst case of one row in one proof round (the sweep's own estimate): owner admission + every probe + a control.
    const cost = row.probes + 2
    if (spent > 0 && spent + cost > AUTO_MATRIX_ROUND_MAX_REQUESTS) {
      core.onCounter?.('coding_prove.explore_auto_matrix.deferred')
      rows.push({
        owner,
        url,
        endpoint,
        verdict: { kind: 'deferred', reason: 'allowance_exhausted' },
      })
      continue
    }
    spent += cost
    swept.add(endpoint)
    core.onCounter?.('coding_prove.explore_auto_matrix.rows')
    rows.push({ owner, url, endpoint, verdict: { kind: 'pending' } })
  }
  return rows.length === 0 ? out : { ...out, autoMatrix: rows }
}

/** The host-authored proof of one row: the owner's planted readback, nothing the model wrote. */
function proofInputOf(row: ExploreAutoMatrixRow): ProofScriptInput {
  const read = `{ url: ${JSON.stringify(row.url)}, role: 'victimSetup' }`
  return {
    ...AUTO_MATRIX_PROOF,
    script: `await kovo.http(${JSON.stringify(row.owner)}, ${read})`,
    hypothesis: `host auto-matrix: planted owner readback ${row.endpoint} read by another persona`,
  }
}

function verdictOf(outcome: ProofScriptOutcome): ExploreAutoMatrixRow['verdict'] {
  if (outcome.confirmed && outcome.receiptId !== undefined)
    return { kind: 'confirmed', oracle: outcome.oracle, receiptId: outcome.receiptId }
  // The proof outcome's typed sweep reading (never its hint text).
  const sweep = outcome.autoMatrixSweep
  return {
    kind: 'rejected',
    oracle: outcome.oracle,
    reasonCode: outcome.reasonCode ?? outcome.failedStage ?? 'not_confirmed',
    witness:
      sweep === undefined
        ? { kind: 'sweep_absent' }
        : {
            kind: sweep.wire === 'wire_leak' ? 'wire_leak_unconfirmed' : 'no_wire_leak',
            note: sweep.summary,
          },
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
 * a refused row stays `pending` (counted via `onUnadmitted`), never proved past the engine's stop gate.
 */
export async function settleExploreAutoMatrix(
  out: ExploreScriptOutcome,
  admission: ExploreAutoMatrixAdmission,
  prove: (input: ProofScriptInput) => Promise<ProofScriptOutcome>,
  onUnadmitted: () => void,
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
        settled.push({ ...row, verdict: verdictOf(await prove(proofInputOf(row))) })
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
