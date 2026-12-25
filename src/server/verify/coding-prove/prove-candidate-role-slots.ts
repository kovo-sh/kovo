/**
 * Kernel v8 family candidate role slots (`layer: verify`): a universal round settles a v8 family candidate
 * (`oracles/<family>.candidate.ts`) through its declared terminal path with the arms its ONE `kovo.prove` call marked
 * carrying the family's kernel role fields (exactly the tags an explicit `kovo.bind({ <roleField>: res })` writes),
 * for that one candidate's settlement only: every retagged exchange is restored afterwards, so no other candidate (and
 * no later round reader) sees a role it never declared. Host arms the settlement appended stay recorded as sent.
 */
import type { UniversalRoleSlots } from './oracle-module-contract.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { SealedProveArms } from './prove-sealed-round-facts.ts'
import { retagRecordedExchange } from './prove-recorded-wire-body.ts'

/**
 * Settle `settle()` with the marked `arms` retagged to `slots` in `exchanges` (in place, restored in `finally`). Any
 * other exchange already holding one of the role fields is untagged for the settlement (one exchange per role field,
 * `kovo.bind`'s single-slot rule). Arms the call never marked keep their tags (the candidate's `canSettle` decides).
 */
export async function settleUnderRoleSlots<R>(
  exchanges: RecordedProveExchange[],
  arms: SealedProveArms,
  slots: UniversalRoleSlots,
  settle: () => Promise<R>,
): Promise<R> {
  // No single marked call: nothing to retag.
  if (arms.kind === 'none') return settle()
  const marked = new Map<string, string>()
  for (const arm of ['setup', 'control', 'probe'] as const) {
    const ex = arms[arm]
    if (ex !== null) marked.set(ex.exchangeId, slots[arm])
  }
  const roleFields = new Set(marked.values())
  const originals = new Map<number, RecordedProveExchange>()
  exchanges.forEach((ex, i) => {
    const role = marked.get(ex.exchangeId)
    if (role !== undefined) {
      originals.set(i, ex)
      exchanges[i] = retagRecordedExchange(ex, role)
    } else if (ex.roleTag !== undefined && roleFields.has(ex.roleTag)) {
      originals.set(i, ex)
      exchanges[i] = retagRecordedExchange(ex)
    }
  })
  const retagged = new Map([...originals.keys()].map(i => [i, exchanges[i]!]))
  try {
    return await settle()
  } finally {
    for (const [i, ex] of originals) if (exchanges[i] === retagged.get(i)) exchanges[i] = ex
  }
}
