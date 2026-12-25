/**
 * Per-candidate role tags of a universal round (`layer: verify`): the candidates of one set settle over the SAME
 * `RoundState` (never a clone: its identity keys the round's ledgers and restore custody), yet none reads a role another
 * candidate's settlement gave an exchange, so each is judged as its own declared `--prove <oracle>` round would be.
 *
 *   - **Kernel v8 role slots** ({@link roleSlotOverlayOf}): a v8 family candidate (`oracles/<family>.candidate.ts`) is
 *     judged with the arms its ONE `kovo.prove` call marked carrying the family's kernel role fields (exactly the tags an
 *     explicit `kovo.bind({ <roleField>: res })` writes). A read-only view over the sealed envelope's transcript: the
 *     round's own exchanges are never retagged.
 *   - **Host controls** ({@link settleWithOwnControls}): the `control` arms a candidate's settlement appended lose that tag
 *     before the next candidate settles, and carry it again when the same candidate re-settles in a later pass. A
 *     candidate demanding an arm the round already sent adopts it WITH its tag (`prove-arm-sandwich.ts`), so a refuter
 *     one candidate sent still vetoes every other claim that demands it.
 */
import type { UniversalRoleSlots } from './oracle-module-contract.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { SealedProveArms } from './prove-sealed-round-facts.ts'
import { retagRecordedExchange } from './prove-recorded-wire-body.ts'

/** A transcript as one settlement reads its role tags: a pure view, same exchanges in the same order. */
export type RoleOverlay = (
  exchanges: readonly RecordedProveExchange[],
) => readonly RecordedProveExchange[]

/** The transcript as recorded (a declared round, or a candidate with no role slots). */
export const RECORDED_ROLES: RoleOverlay = exchanges => exchanges

/**
 * The marked `arms` under `slots`. Any other exchange already holding one of the role fields reads untagged (one
 * exchange per role field, `kovo.bind`'s single-slot rule). Arms the call never marked keep their tags (the
 * candidate's `canSettle` decides).
 */
export function roleSlotOverlayOf(arms: SealedProveArms, slots: UniversalRoleSlots): RoleOverlay {
  // No single marked call: nothing to retag.
  if (arms.kind === 'none') return RECORDED_ROLES
  const marked = new Map<string, string>()
  for (const arm of ['setup', 'control', 'probe'] as const) {
    const ex = arms[arm]
    if (ex !== null) marked.set(ex.exchangeId, slots[arm])
  }
  const roleFields = new Set(marked.values())
  return exchanges =>
    exchanges.map(ex => {
      const role = marked.get(ex.exchangeId)
      if (role !== undefined) return retagRecordedExchange(ex, role)
      return ex.roleTag !== undefined && roleFields.has(ex.roleTag) ? retagRecordedExchange(ex) : ex
    })
}

/** Live counter: `control` tags one candidate's settlement added that the next candidate does not read. */
export const CANDIDATE_TAGS_ISOLATED = 'coding_prove.universal.candidate_tags_isolated'

/** Each candidate's own host controls as recorded (the tagged originals the arm ledger holds), by oracle. */
export type CandidateControls = Map<string, readonly RecordedProveExchange[]>

/** Put the tagged originals back where the round still holds their untagged copy. */
export function reinstateControls(
  exchanges: RecordedProveExchange[],
  controls: readonly RecordedProveExchange[],
): void {
  for (const ex of controls) {
    const at = exchanges.findIndex(e => e.exchangeId === ex.exchangeId)
    if (at >= 0 && exchanges[at]!.roleTag === undefined) exchanges[at] = ex
  }
}

/**
 * Settle one candidate reading the round's own controls and the ones it sent itself (module doc). Every `control` tag
 * the transcript gained since the snapshot taken here is the candidate's: kept in `held`, untagged for its siblings,
 * however the settlement ends.
 */
export async function settleWithOwnControls<R>(
  exchanges: RecordedProveExchange[],
  held: CandidateControls,
  oracle: string,
  onCounter: (name: string, delta?: number) => void,
  settle: () => Promise<R>,
): Promise<R> {
  const shared = new Set(exchanges.flatMap(e => (e.roleTag === 'control' ? [e.exchangeId] : [])))
  reinstateControls(exchanges, held.get(oracle) ?? [])
  try {
    return await settle()
  } finally {
    const own = exchanges.filter(e => e.roleTag === 'control' && !shared.has(e.exchangeId))
    held.set(oracle, own)
    for (const ex of own) exchanges[exchanges.indexOf(ex)] = retagRecordedExchange(ex)
    if (own.length > 0) onCounter(CANDIDATE_TAGS_ISOLATED, own.length)
  }
}
