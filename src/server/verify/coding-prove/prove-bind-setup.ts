/**
 * `kovo.bind({ setup: res })` (`layer: verify`, selection only): the in-bind spelling of `kovo.prove`'s / `kovo.diff`'s
 * ONE setup rule. A recorded owner canary-planting write (`kovo.mint.canary({ kind: 'owner' })`) binds the host
 * `victimSetup` custody slot; any other recorded preparation stays unbound (the round ledger already holds it). The
 * id must be a recorded exchange of this round, and a `victimSetup` beside it must name the same exchange, else the
 * call fails closed (`ProveSandboxApiMisuseError`) before any slot binds. The kernel still judges every binding.
 */
import { exchangeIdOf, indexOfRecorded, KOVO_BIND_USAGE } from './prove-explicit-bindings.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'

const SETUP_KEY = 'setup'
const VICTIM_SETUP_SLOT = 'victimSetup'
const WHERE = 'kovo.bind setup'

/** The `kovo.bind` call with its `setup` key resolved to `victimSetup` (owner canary planted) or dropped. */
export function resolveBindSetup(
  raw: unknown,
  exchanges: readonly RecordedProveExchange[],
  isOwnerCanary: (handle: string) => boolean,
): unknown {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return raw
  const { [SETUP_KEY]: setupRaw, ...rest } = raw as Record<string, unknown>
  if (setupRaw === undefined) return raw
  const id = exchangeIdOf(setupRaw, WHERE, KOVO_BIND_USAGE)
  const ex = exchanges[indexOfRecorded(exchanges, id, WHERE, KOVO_BIND_USAGE)]!
  if (!ex.usedHandles.some(isOwnerCanary)) return rest
  const named = rest[VICTIM_SETUP_SLOT]
  if (
    named !== undefined &&
    exchangeIdOf(named, `kovo.bind ${VICTIM_SETUP_SLOT}`, KOVO_BIND_USAGE) !== id
  )
    throw new ProveSandboxApiMisuseError(
      `${WHERE}: ${id} and victimSetup name different owner setup writes: pass one`,
      KOVO_BIND_USAGE,
    )
  return { ...rest, [VICTIM_SETUP_SLOT]: id }
}
