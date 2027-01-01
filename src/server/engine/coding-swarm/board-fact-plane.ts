/**
 * The fact plane of a run's `SwarmBoard`: the in-memory vault scrub, the run counters and the durable mirror every shared
 * fact goes through (`SwarmBoard.postFact`).
 */
import { redactExactValues, type NamedSecret } from '../../redact.ts'
import type { FactEvidenceBasis } from './fact-evidence-basis.ts'
import type { LeadAnchor, SwarmBoardEvent } from './swarm-board.ts'

/** One posted shared fact as the durable mirror receives it (already exact-scrubbed and bounded by the board). */
export interface SwarmSharedFact extends LeadAnchor {
  readonly seq: number
  readonly workerId: string
  readonly basis: FactEvidenceBasis
  readonly text: string
}

/** Exact-value scrubber over Kovo-held values (vault, persona credentials, operator keys, minted values). */
export interface BoardVaultScrubber {
  /** Distinct exact values held when the scrubber was built (reported as `board.vault_scrubber_exact_values`). */
  readonly exactValues: number
  readonly scrub: (text: string) => string
}

/** `redactExactValues` over the given Kovo-held values: exact matches only, never a secret-name regex. Values are read per scrub. */
export function buildBoardVaultScrubber(secrets: () => readonly NamedSecret[]): BoardVaultScrubber {
  return {
    exactValues: new Set(secrets().map(s => s.value)).size,
    scrub: text => redactExactValues(text, secrets()),
  }
}

/** The REQUIRED fact plane of a run's board: in-memory vault scrub, run counters and the durable fact mirror. */
export interface SwarmBoardFactPlane {
  readonly scrubber: BoardVaultScrubber
  /** Run counter sink (`coding_swarm.board.fact_*`, `coding_swarm.board.vault_scrubber_*`). */
  readonly count: (name: string, delta?: number) => void
  /** Durable mirror of one posted fact (`/kovo-shared/shared-facts.jsonl`, full `redact()` applied there). */
  readonly mirror: (fact: SwarmSharedFact) => void
}

export type FactPlaneState =
  | { readonly kind: 'unbound' }
  | { readonly kind: 'bound'; readonly plane: SwarmBoardFactPlane }

/** `postFact` result; `refused`: its basis does not hold on the recorded wire, so nothing was posted. */
export type FactPost =
  | { readonly kind: 'posted'; readonly event: SwarmBoardEvent }
  | { readonly kind: 'duplicate' }
  | { readonly kind: 'refused'; readonly reason: string }
